#nullable enable

using System.Numerics;
using System.Security.Cryptography;

namespace InfinityOfficialNetwork.Utilities.DnsServer.Dnssec;

/// <summary>
/// Pure first-party BCL implementation of RFC 8032 §5.1.7 Ed25519 signature verification using
/// <see cref="SHA512"/> and <see cref="BigInteger"/> modular arithmetic over Curve25519, enabling DNSSEC Algorithm 15
/// (<c>ED25519</c>, RFC 8080) validation on .NET 10 without external packages or certificate stores.
/// </summary>
/// <remarks>
/// <para>
/// <b>Purpose:</b> Bridges the absence of a standalone <c>Ed25519</c> primitive in .NET 10's <see cref="System.Security.Cryptography"/>
/// using strictly first-party runtime primitives.
/// </para>
/// <para>
/// <b>Contract:</b> Validates 32-byte compressed Edwards public keys and 64-byte signatures against RFC 8032 §5.1.7
/// (<c>8 * S * B == 8 * R + 8 * k * A</c> using cofactor-cleared check or canonical <c>[S]B == R + [k]A</c>), rejecting
/// malformed encodings and non-canonical <c>S &gt;= L</c> signatures cleanly.
/// </para>
/// </remarks>
internal static class Ed25519Verifier
{
    // Field prime p = 2^255 - 19.
    private static readonly BigInteger P = (BigInteger.One << 255) - 19;

    // Subgroup prime order L = 2^252 + 27742317777372353535851937790883648493.
    private static readonly BigInteger L = (BigInteger.One << 252) + BigInteger.Parse("27742317777372353535851937790883648493");

    // Edwards curve constant d = -121665 / 121666 mod p.
    private static readonly BigInteger D = Mod(BigInteger.Parse("-121665") * ModInverse(121666));

    // Constant sqrt(-1) mod p = 2^((p - 1) / 4) mod p.
    private static readonly BigInteger SqrtMinus1 = BigInteger.ModPow(2, (P - 1) >> 2, P);

    // Base point B = (Bx, By) in extended homogeneous coordinates (X, Y, Z, T) where X/Z=Bx, Y/Z=By, T=X*Y/Z.
    private static readonly ExtPoint BasePoint = BuildBasePoint();

    /// <summary>
    /// Verifies an Ed25519 signature over <paramref name="message"/> against a 32-byte public key per RFC 8032 §5.1.7.
    /// </summary>
    /// <param name="publicKey">32-byte compressed Curve25519 Edwards public key (<c>A</c>).</param>
    /// <param name="message">Signed message octets.</param>
    /// <param name="signature">64-byte signature (<c>R[0..32] || S[32..64]</c>).</param>
    /// <returns><see langword="true"/> if cryptographically valid; otherwise <see langword="false"/>.</returns>
    public static bool Verify(ReadOnlySpan<byte> publicKey, ReadOnlySpan<byte> message, ReadOnlySpan<byte> signature)
    {
        // Enforce exact RFC 8032 / RFC 8080 key (32B) and signature (64B) wire lengths.
        if (publicKey.Length != 32 || signature.Length != 64)
        {
            return false;
        }

        // Decode compressed points A and R; reject out-of-range coordinates, off-curve points, and small-order torsion points.
        if (!TryDecompressPoint(publicKey, out ExtPoint pointA) || IsSmallOrder(in pointA))
        {
            return false;
        }

        ReadOnlySpan<byte> rBytes = signature[..32];
        if (!TryDecompressPoint(rBytes, out ExtPoint pointR) || IsSmallOrder(in pointR))
        {
            return false;
        }

        // Decode little-endian 256-bit unsigned scalar S and enforce canonical range 0 <= S < L (RFC 8032 §5.1.7).
        var s = new BigInteger(signature[32..], isUnsigned: true, isBigEndian: false);
        if (s >= L)
        {
            return false;
        }

        // Compute k = SHA-512(R || A || M) mod L.
        byte[] hashInput = new byte[32 + 32 + message.Length];
        rBytes.CopyTo(hashInput.AsSpan(0, 32));
        publicKey.CopyTo(hashInput.AsSpan(32, 32));
        message.CopyTo(hashInput.AsSpan(64));

        byte[] hRam = SHA512.HashData(hashInput);
        BigInteger k = new BigInteger(hRam, isUnsigned: true, isBigEndian: false) % L;

        // Verify cofactor-cleared RFC 8032 equation: [8]([S]B - R - [k]A) == Identity (equivalent to [8*S]B == [8]R + [8*k]A).
        ExtPoint lhs = ScalarMultiply(BasePoint, s);
        ExtPoint kA = ScalarMultiply(pointA, k);
        ExtPoint rhs = AddPoints(pointR, kA);

        ExtPoint diff = AddPoints(lhs, NegatePoint(rhs));
        ExtPoint eightDiff = DoublePoint(DoublePoint(DoublePoint(diff)));

        return IsIdentityPoint(in eightDiff);
    }

    private static bool IsIdentityPoint(in ExtPoint p) =>
        !p.Z.IsZero && Mod(p.X).IsZero && Mod(p.Y - p.Z).IsZero;

    private static bool IsSmallOrder(in ExtPoint p)
    {
        ExtPoint eightP = DoublePoint(DoublePoint(DoublePoint(in p)));
        return IsIdentityPoint(in eightP);
    }

    /// <summary>Constructs the RFC 8032 base point <c>B</c> from <c>By = 4/5 mod p</c>.</summary>
    /// <returns>Base point <see cref="ExtPoint"/> on Curve25519.</returns>
    private static ExtPoint BuildBasePoint()
    {
        BigInteger by = Mod(4 * ModInverse(5));
        byte[] encoded = new byte[32];
        byte[] little = by.ToByteArray(isUnsigned: true, isBigEndian: false);
        Array.Copy(little, encoded, Math.Min(little.Length, 32));

        // Base point Bx is positive (even, bit 0 == 0).
        if (!TryDecompressPoint(encoded, out ExtPoint bp))
        {
            throw new InvalidOperationException("Failed to initialize Ed25519 base point.");
        }
        return bp;
    }

    /// <summary>
    /// Decodes a 32-byte RFC 8032 §5.1.3 compressed Edwards curve point <c>(y, x_0)</c>.
    /// </summary>
    /// <param name="encoded">32-byte little-endian y coordinate with x parity bit in MSB.</param>
    /// <param name="point">Receives extended point <c>(X, Y, 1, X*Y)</c> if valid.</param>
    /// <returns><see langword="true"/> if canonical and on Curve25519; otherwise <see langword="false"/>.</returns>
    private static bool TryDecompressPoint(ReadOnlySpan<byte> encoded, out ExtPoint point)
    {
        byte[] yBytes = encoded.ToArray();
        int signBit = (yBytes[31] & 0x80) >> 7;
        yBytes[31] &= 0x7F;

        var y = new BigInteger(yBytes, isUnsigned: true, isBigEndian: false);
        if (y >= P)
        {
            point = default;
            return false;
        }

        // Recover x^2 = (y^2 - 1) / (d*y^2 + 1) mod p.
        BigInteger y2 = Mod(y * y);
        BigInteger u = Mod(y2 - 1);
        BigInteger v = Mod((D * y2) + 1);
        BigInteger uDivV = Mod(u * ModInverse(v));

        // Candidate square root x = (u / v)^((p + 3) / 8) mod p per RFC 8032 §5.1.3.
        BigInteger x = BigInteger.ModPow(uDivV, (P + 3) >> 3, P);
        BigInteger vx2 = Mod(v * Mod(x * x));

        if (vx2 != u)
        {
            if (vx2 == Mod(-u))
            {
                x = Mod(x * SqrtMinus1);
            }
            else
            {
                point = default;
                return false;
            }
        }

        // Reject x == 0 when signBit == 1 (non-canonical negative zero).
        if (x.IsZero && signBit == 1)
        {
            point = default;
            return false;
        }

        if ((int)(x & 1) != signBit)
        {
            x = Mod(-x);
        }

        point = new ExtPoint(x, y, BigInteger.One, Mod(x * y));
        return true;
    }

    /// <summary>Negates an Edwards point <c>(X, Y, Z, T) -&gt; (-X, Y, Z, -T)</c>.</summary>
    /// <param name="a">Input point.</param>
    /// <returns>Negated point.</returns>
    private static ExtPoint NegatePoint(in ExtPoint a) =>
        new(Mod(-a.X), a.Y, a.Z, Mod(-a.T));

    /// <summary>
    /// Adds two extended homogeneous Edwards points per Hisil et al. (2008) unified addition formulas.
    /// </summary>
    /// <param name="p1">First point.</param>
    /// <param name="p2">Second point.</param>
    /// <returns>Sum <c>p1 + p2</c>.</returns>
    private static ExtPoint AddPoints(in ExtPoint p1, in ExtPoint p2)
    {
        BigInteger a = Mod((p1.Y - p1.X) * (p2.Y - p2.X));
        BigInteger b = Mod((p1.Y + p1.X) * (p2.Y + p2.X));
        BigInteger c = Mod(2 * D * p1.T * p2.T);
        BigInteger d = Mod(2 * p1.Z * p2.Z);
        BigInteger e = Mod(b - a);
        BigInteger f = Mod(d - c);
        BigInteger g = Mod(d + c);
        BigInteger h = Mod(b + a);

        BigInteger x3 = Mod(e * f);
        BigInteger y3 = Mod(g * h);
        BigInteger t3 = Mod(e * h);
        BigInteger z3 = Mod(f * g);
        return new ExtPoint(x3, y3, z3, t3);
    }

    /// <summary>Doubles an extended Edwards point <c>p + p</c>.</summary>
    /// <param name="p">Input point.</param>
    /// <returns>Doubled point <c>2*p</c>.</returns>
    private static ExtPoint DoublePoint(in ExtPoint p) => AddPoints(in p, in p);

    /// <summary>Computes scalar multiplication <c>[k]P</c> using double-and-add over bits of <paramref name="scalar"/>.</summary>
    /// <param name="p">Curve point.</param>
    /// <param name="scalar">Non-negative scalar multiplier.</param>
    /// <returns>Result point <c>[scalar]P</c>.</returns>
    private static ExtPoint ScalarMultiply(ExtPoint p, BigInteger scalar)
    {
        var acc = new ExtPoint(BigInteger.Zero, BigInteger.One, BigInteger.One, BigInteger.Zero);
        ExtPoint addend = p;
        BigInteger s = scalar;

        while (s > BigInteger.Zero)
        {
            if ((s & BigInteger.One) != BigInteger.Zero)
            {
                acc = AddPoints(in acc, in addend);
            }
            addend = DoublePoint(in addend);
            s >>= 1;
        }

        return acc;
    }

    /// <summary>Reduces <paramref name="value"/> into canonical <c>[0, P - 1]</c> range.</summary>
    /// <param name="value">Arbitrary integer.</param>
    /// <returns>Least non-negative residue modulo <see cref="P"/>.</returns>
    private static BigInteger Mod(BigInteger value)
    {
        BigInteger r = value % P;
        return r.Sign < 0 ? r + P : r;
    }

    /// <summary>Computes modular multiplicative inverse <c>value^(p - 2) mod p</c> via Fermat's Little Theorem.</summary>
    /// <param name="value">Non-zero integer modulo <see cref="P"/>.</param>
    /// <returns>Modular inverse modulo <see cref="P"/>.</returns>
    private static BigInteger ModInverse(BigInteger value) =>
        BigInteger.ModPow(Mod(value), P - 2, P);

    /// <summary>Extended homogeneous twisted Edwards coordinate tuple <c>(X, Y, Z, T)</c>.</summary>
    private readonly record struct ExtPoint(BigInteger X, BigInteger Y, BigInteger Z, BigInteger T);
}
