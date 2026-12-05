# Codebase Audit Report — Iteration 3 (`PROBLEMS-8-3.md`)

This report documents critical service-breaking bugs, escaping exceptions, unbounded cache growth, DNSSEC RFC 5155 / cryptographic edge-case flaws, and DNS wire encoding defects identified during Iteration 3 across `Dnssec/`, `Protocol/`, `Models/`, and cross-cutting codebase checks.

---

## Findings Index

| ID | Severity | Component | Summary | Status |
|---|---|---|---|---|
| **P8-3-01** | Critical | `Dnssec/DnssecValidator.cs` | Unhandled `OperationCanceledException` / unexpected faults in SingleFlight zone-trust tasks (`ComputeAndCacheRootTrustAsync` / `ComputeAndCacheChildStepAsync`), non-identity `_inFlightZoneChecks.TryRemove` race, `Math.Clamp(..., 60u, max)` `ArgumentException` crash when `MaxPositiveTtlSeconds`/`MaxNegativeTtlSeconds < 60`, missing `Header18.Length` guards, and unbounded `_zoneTrustCache` growth. | Fixed |
| **P8-3-02** | High | `Dnssec/DnssecValidator.cs`, `Dnssec/DnssecCanonicalizer.cs`, `Dnssec/DnssecCryptoVerifier.cs` | RFC 5155 §9.2 Opt-Out false-`AD=1` defect on `NSEC3` `NXDOMAIN` and non-`DS` `NODATA` proofs; `TryDecodeBase32Hex` accepts stray trailing pad bits; missing `Header18` length guards in `DnssecCanonicalizer`; `VerifyRsa` / `VerifyEcdsa` allow `ArgumentException` escapes or `< 512`-bit RFC 3110 RSA keys. | Fixed |
| **P8-3-03** | High | `Protocol/DnsWireProtocol.cs`, `Protocol/DnsTypes.cs` | `BuildWireResponse` turns extended RCODEs (`> 15`, e.g. `BADVERS=16`) into `NOERROR` (`0`) for non-EDNS clients; `DnsPacketWriter` lacks `Header18` / NAPTR char-string length bounds and `tcpKeepaliveSeconds * 10` overflow clamp; `DnsTypes.TryParseRecordType` accepts invalid RR type `0` (`"0"` / `"TYPE0"`). | Fixed |

---

## Detailed Root Causes & Implemented Solutions

### P8-3-01: `DnssecValidator` SingleFlight Fault Propagation, Race, Clamp Crash & Unbounded Cache
- **Root Cause**:
  1. `ComputeAndCacheRootTrustAsync` and `ComputeAndCacheChildStepAsync` had no `catch` blocks around `fetchRecordAsync(...)`, allowing `OperationCanceledException` (from the 15-second internal timeout `CancellationTokenSource`) or unexpected exceptions to fault the shared `Lazy<Task<ZoneTrustEntry>>` and rethrow directly out of `ValidateMessageAsync` to waiting callers.
  2. Both methods performed unconditional `_inFlightZoneChecks.TryRemove(key, out _)` in `finally`, risking eviction of a newer concurrent SingleFlight entry if a stall or race overlapped.
  3. Lines 1014, 1152, 1208, 1220, and 1239 executed `Math.Clamp(ttl, 60u, _options.Cache.MaxPositiveTtlSeconds / MaxNegativeTtlSeconds)`. Since `DnsServerOptionsValidator` permits values below `60` (including `0`), any DNSSEC validation with a small configured max TTL immediately threw `ArgumentException`.
  4. `_zoneTrustCache` cached every intra-zone subdomain lookup without a capacity cap, enabling unbounded memory growth between scrubber sweeps under random-subdomain floods targeting signed zones.
  5. Inline `RrsigRecordData.Header18.AsSpan(0, 2)` filters did not guard `Header18.Length == 18`.
- **Solution**:
  - Added deterministic SingleFlight wrapper `RunSingleFlightZoneCheckAsync` using `Lazy<Task<ZoneTrustEntry>>` identity-matched removal (`TryRemove(new KeyValuePair<...>(key, created))`).
  - Added explicit `catch (OperationCanceledException)` and `catch (Exception ex)` handlers returning `DnssecStatus.Indeterminate` cleanly without faulting SingleFlight tasks.
  - Replaced `Math.Clamp(ttl, 60u, max)` with `ClampTrustTtlSeconds(ttl, max)` and `AddTickDurationClamped` so configured max TTLs `< 60` never throw.
  - Bounded `_zoneTrustCache` at `20,000` entries via `StoreZoneTrustEntry` (evicting expired entries first, then non-root entries while always preserving `"."`).
  - Added safe helper `TryGetRrsigTypeCovered(DnsResourceRecord, out ushort)` checking `Header18.Length == 18`.

### P8-3-02: DNSSEC NSEC3 Opt-Out `AD=1` Security Defect & Crypto/Canonicalizer Hardening
- **Root Cause**:
  1. In `TryVerifyNsec3DenialProof`, when an NSEC3 Opt-Out span (`Flags & 0x01 != 0`) covered the next-closer name in `NXDOMAIN` or non-`DS` `NODATA` proofs, the validator returned `Secure` (`isOptOutInsecure = false`) instead of `Insecure` (`isOptOutInsecure = true`), violating RFC 5155 §7.2.2/§7.2.4/§9.2 and allowing replayed Opt-Out spans covering unsigned delegations to falsely assert `AD=1`.
  2. `DnssecCanonicalizer.TryDecodeBase32Hex` returned `true` even when unpadded Base32Hex labels carried non-zero or excess trailing bits; `IsWithinValidityWindow` and `BuildCanonicalRData(RrsigRecordData)` did not verify `Header18.Length == 18`.
  3. `DnssecCryptoVerifier.VerifyRsa` only enforced `modulus.Length >= 64` before trimming leading zero bytes rather than after trimming, and both `VerifyRsa`/`VerifyEcdsa` only caught `CryptographicException`, risking `ArgumentException` escapes on malformed key blobs.
- **Solution**:
  - Updated `TryVerifyNsec3DenialProof` to set `isOptOutInsecure = true` whenever an Opt-Out covering NSEC3 RR backs `NODATA` (next-closer match) or `NXDOMAIN` (next-closer or wildcard coverage), ensuring `Insecure` (`AD=0`) per RFC 5155 §9.2.
  - Hardened `DnssecCanonicalizer.TryDecodeBase32Hex` to reject trailing non-zero pad bits or excess remainder bits (`>= 5`), and added `Header18.Length == 18` guards in `IsWithinValidityWindow` and `BuildCanonicalRData`.
  - Enforced post-trim RFC 3110 RSA constraints (`modulus.Length >= 64` and non-zero exponent) and caught `(CryptographicException | ArgumentException)` safely in `VerifyRsa` and `VerifyEcdsa`.

### P8-3-03: DNS Wire Extended RCODE Corruption, Packet Writer Bounds & `TYPE0` Rejection
- **Root Cause**:
  1. In `DnsWireProtocol.BuildWireResponse`, when the client did not send EDNS0 (`request.Edns == null`) and `resolved.EffectiveResponseCode > 15` (e.g., `16` = BADVERS), `lowRcode = (byte)(resolved.EffectiveResponseCode & 0x0F)` silently downgraded `16` to `0` (`NOERROR`).
  2. `DnsPacketWriter.WriteRrsig`, `WriteNaptr`, and `tcpKeepaliveSeconds * 10` omitted `Header18.Length == 18`, character-string `<= 255`, and 16-bit integer overflow guards.
  3. `DnsTypes.TryParseRecordType` accepted `"0"` and `"TYPE0"` as `true` with `rrType = 0`, contradicting RFC 3597 reserved type 0 semantics.
- **Solution**:
  - Mapped unrepresentable extended RCODEs (`> 15`) to `SERVFAIL` (`2`) when `request.Edns == null` (`!includeClientOpt`).
  - Added length/overflow guards in `WriteRrsig`, `WriteNaptr`, and `tcpKeepaliveSeconds * 10`.
  - Updated `DnsTypes.TryParseRecordType` to reject `rrType == 0`.
