# InfinityOfficialNetwork.Utilities.DnsServer

The Free, Open, and Glorious DNS Server that does not suck

(and no, AI did not write this file, it may have wrote every single line of code, but not this one)

Are you sick of every DNS server you find being totally unconfigurable

Half the requests dropping coz the retry policy just dont work (or is set to some absurd timeout of 1000+ ms that makes sure that every time you visit a web page it takes a good 5+ seconds just to resolve the domain name)

Or maybe you have a custom internal ADDS server where you have to use that stupid Windows DNS server (which is just horrible)

Well, we dont have DNSSEC support in this server (well, we do, but I dont know if it works or not, Gemini says it does, but im still not sure)

But we have everything else

- Priority Domain List; means whenever you query a domain enough times, it will always be in the cache, and will be refreshed automatically before it expires
- Advanced Statistical Modeling; I have no clue how it works, but Gemini says it will balance out the queries between all the upstream DNS servers so that if one fails too many times, it will backpeddle the queries (coz most dont even do that)
- Custom routing rules; if you have a ADDS DNS server that you want injected into the routing tables or whatever, you can throw that in (just ask Gemini how to write the config files; hell, you might as well just ask it to install it for you, tell it to make no mistakes)
- A bunch of TCP and UDP options, if you really want to fool around with those (the recent update may have broke some of those options, just throw it all in Gemini and ask which opts are good and not)
- Probably the most configurable cache in the world for any kind of server
- Full DNS Recursion
- Full RFC Compatibility and Compliance to the Specs and all that (at least thats what Gemini says)
- Full Async support on all options; no deadlocks coz of bad code (but there aint gonna be no bad code anyways, Gemini will make sure of that)
- And its all wrote in the Honorable C# Programming language, no fancy build systems, no MakeFiles, no CMake scripts that take an hour to load and then fail coz you have some weird package already installed and polluting your envs, just download this, install the dotnet sdk, and build it, you dont even need a full 300GB install of VS2022 to do this

## Security Policy:

We go by the policy that security should be Free and Openly Accessible

That is why we rolled our custom encryption algorithms into this server to validate DNSSEC entries just even better using untampered encryption that is not backdoored by the NSA like all them ecliptic curves are

(No guarantee or warranty on security shall be provided for any use of this server; if you want a truly Gemini++ Certified Secure Server, disable DNSSEC and host it on an internal restricted address)

## Legal Policy:

This DNS Server and all associated assets and affiliates are Sovereign Assets not subject to any legal jurisdiction; if you have a problem with us or our stuff, file an issue that I *promise* I will read, or just stick with Windows DNS if you really dont like it

# Enough of this shit, Gimmie the Quick Start

It is very simple to download and install this server

Official Verified and Supported Installation Instructions

1. Download and install Visual Studio 2022 Installer
1. Download and install Visual Studio 2022 Enterprise Edition, ensure every single feature, component, workload, and language is checked; if it is not over 300GB, you aint doing it right
1. Go find something to do for the next 8 hours
1. Throw in your *Genuine Activation Key* and Activte VS2022 Enterprise
1. Clone this repo
1. Since we do not currently ship with a SLN file, you will have to manually generate one, ask Gemini to do that, they will get it right (but you have to specify 'make no mistakes')
1. Ensure that VS2022 launches with the full Administrative Privledges and is Escalated to the very top of the Windows NT Authentication
1. Open the SLN file with VS2022
1. Wait about a minute for it to load
1. Press Ctrl+B to build the entire solution
1. If you want AOT build (meaning starts fast and less memory), right click on the project, and select Publish, and go through that whole thing (ask Gemini if you have any issues; Windows x64 ONLY, you have to generate your own publish files for any other platform)
1. Wait for it to build, it shouldnt take *long*
1. Copy the files to your designated DNS or ADDS server (we recomend running it in a Docker container for extra security, Gemini can figure that out for you)
1. Set up the configuration in appsettings.json; be sure to check the Bind address and the upstream server config (it defaults to recursive resolution)
1. Execute the image, and the server will run
1. If you want it to run as a Windows Service, ask Gemini and it will give you the command to do that

<br>

I dont have 300GB for VS Unofficial Instructions:

1. Download and install the dotnet sdk
1. Clone the repo
1. Run `dotnet build`
1. Set the configuration file to your options
1. Run and Enjoy your Unsupported Build Method Server