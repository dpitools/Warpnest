# Warpnest — one binary

[![Go CI](https://github.com/dpitools/Warpnest/actions/workflows/ci.yml/badge.svg?branch=main)](https://github.com/dpitools/Warpnest/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/License-MIT-blue.svg)](LICENSE)

## Status and scope

Warpnest is an experimental, multi-engine connectivity client, not a single VPN
protocol or a promise that every engine works on every network.

- **Works today:** the repository includes network-free Go tests for protocol,
  profile, proxy, and SSTP behavior. Run `go test ./...` before using a change.
- **Experimental:** live engine connections depend on upstream providers,
  credentials, and network conditions. Test output and one-device measurements
  do not establish broad availability or performance.
- **Planned:** no public roadmap or stable tagged release is currently published.
  Treat provider-specific integrations as experimental until release notes say
  otherwise.

MS-SSTP is built into the same executable as the WARP engines. See
`HOW-TO-RUN.md` for the current build and connection instructions. Use
`-sstp-list` to find a current VPN Gate relay, then select MS-SSTP in the GUI
or run `warpnest -proxy -engine sstp -sstp-host <hostname>`. SSTP needs no WARP key.

> **2026-12-07 — TLS fingerprints + CDN fronting, and why the tunnel was being
> rejected.** The WARP edge answers **400 in 26 ms** to Go's own ClientHello and
> accepts a **chrome/firefox/safari/ios/random** one on the same device and
> endpoint (`-fingerprint`, now the difference between working and not). Added
> `-cdn vercel|netlify|fastly|cloudflare` and `-cdn-config` to print the
> deployment file. Details: `../lantern-architecture.md`.

> **2026-12-07 — Lantern engine added.** `-engine lantern` runs the official
> `lantern-headless` client and sends your traffic through Lantern's own servers.
> It needs no WARP key and no endpoint. Get the client with
> `go run . -lantern-install`, then `go run . -proxy -engine lantern`.
> Details and evidence: `../lantern-engine.md`.

> **2026-12-07 — security and reliability pass.** All 35 findings from the bug
> audit are fixed; see `../audit-fixes.md` for what changed and the runtime
> evidence. Two things changed visibly: the GUI API now requires a per-run token
> (the page sends it, `curl` must add `-H "X-Warpnest-Token: …"`), and a failed
> identity check no longer replaces a working device.


`main.go` and `sstp.go` build into one program: WARP registration (MASQUE **and** WireGuard),
endpoint scan, data-plane validation, seven engines including MS-SSTP, exit-country detection,
SOCKS5 + HTTP proxy with UDP ASSOCIATE, DNS over HTTPS (26 built-in resolvers,
optional local DNS listener), TUN mode, and the browser GUI.

## First run: the setup wizard (once)

The GUI now opens with **00 Set up — once**, which runs the six steps in order and
then never asks again:

| Step | What happens |
|---|---|
| **1 Key** | loads `config.json` if a key exists; generates one **only** if none does. `warp` needs a WireGuard key, so it is minted alongside the MASQUE one on the same device |
| **2 Protocol** | `masque` · `masque in masque` · `warp` |
| **3 Psiphon?** | *no* → straight to Cloudflare. *yes* → **Psiphon is the outer hop and MASQUE/WARP rides inside it** (region in `loc`). The reverse order is rejected: it is not a thing |
| **4 Search** | probes all 22 edges, prefers one that presents *this device's* key, picks the fastest — the step Start used to skip |
| **5 Validate** | starts the tunnel for real and completes an HTTP request through it |
| **6 Save** | writes the whole thing as a profile (`masque-direct`, `warp-psiphon-de`, …) |

After that you **Load** the profile and press **Start**. Same thing from a shell:

```bash
warpnest -setup -data ~/.warpnest -protocol masque        # straight to Cloudflare
warpnest -setup -protocol masque -psiphon-first -loc DE    # MASQUE inside Psiphon
warpnest -setup -protocol warp                             # wireguard
warpnest -setup -protocol masque-in-masque
```

Example (measured, key generated on the first run):

```
ok   key       no key yet: generating one (this happens once)
ok   protocol  masque, carried by direct
ok   carrier   straight to Cloudflare, no Psiphon
ok   search    20 of 22 reachable (11 pinned); chose 162.159.198.3 in 27ms (pinned)
ok   validate  the tunnel carried real traffic on 162.159.198.3 and was stopped again
ok   save      saved as profile "masque-direct" — next time: pick it and press Start
```

A second run in the same directory prints
`ok key existing key loaded (…) — not generating another` and the device id is
unchanged: the key is created once, ever.

`warp` (WireGuard) needs **UDP** to the edge's port 2408. If a network blocks UDP,
step 5 says so and tells you to use `masque` (which runs over TCP/443).

## Profiles — pick once, start every time

The flow the app is built around, and the section that makes it usable:

1. **Key.** If `config.json` already has a device, it is loaded. **Generate WARP key**
   only mints one when none is saved (it says so, and asks before spending a
   replacement). You should only ever do this once.
2. **Protocol.** `masque` (Cloudflare edge, HTTP/2 or HTTP/3) · `wg` · `mim` ·
   `psiphon` · `psiphon-rev` · `lantern`.
3. **Psiphon?** Off → straight to Cloudflare. On → the Psiphon client runs and is the
   exit, with MASQUE carrying its own connection. Region (e.g. `DE`) is part of the
   profile.
4. **Save it as a profile.** Everything on the page — engine, protocol, endpoint,
   fingerprint, CDN, ports, mode, DoH — is one named profile. Next time: pick the
   profile, press Start.

Storage: `<data-dir>/profiles.json`. There is one WARP device per data directory and
it is **not** stored in a profile, so a profile can be copied between machines
without carrying a key, and the Lantern password is never written (it is excluded
from the serialised options).

| Where | How |
|---|---|
| GUI | **Profiles** card: pick → *Load*, or *Save as…*, or *Delete* |
| CLI | `-profile home-masque` (fills in everything not given explicitly) |
| CLI | `-profile-save home-masque -engine masque -fingerprint chrome` |
| CLI | `-profile-list`, `-profile-delete <name>` |

### Saved configurations (Aether / Xray / v2rayNG / sing-box)

A profile covers *warpnest's* engines. The other thing people re-paste every run is
a **complete proxy-client config**, which warpnest does not speak — so it stores
them **verbatim** and never rewrites them.

**The "+" button.** In the GUI, *Saved configurations* → **+ Add** opens a paste box;
**+ File…** takes a `.json`/`.txt` upload. In both cases the app splits whatever you
give it into individual configs by itself:

| You paste / upload | What happens |
|---|---|
| one Aether or Xray/sing-box JSON | stored whole, named from its `aetherCommand` or `remarks` |
| `1. {…}` `2. {…}` `3. {…}` | **each config stored separately**, list numbers dropped |
| `[ {…}, {…} ]` (JSON array) | one record per element |
| v2rayN / v2rayNG profile JSON | stored whole; label shows its remarks and outbound protocols |
| `vmess://` `vless://` `trojan://` `ss://` lines | one record per link, saved as `.txt`, label shows `name · host:port` |
| prose, HTML, a truncated config | reported as skipped — never silently eaten |

Names come from what the config actually does, so six similar configs stay
distinguishable: `aether-masque-psiphon-US`, `aether-wg-psiphon-noize`,
`v2rayng-vless-My-Node-example-com-443`. **Nothing is overwritten**: a clashing name
becomes `-2`, `-3`, …

| Where | How |
|---|---|
| GUI | paste box (**+ Add**) or file picker (**+ File…**), then *Show* / *Delete* |
| CLI | `-flow-import auto -flow-file <path\|- >` — `auto` derives all names |
| CLI | `-flow-save <name> -flow-file <path>` (single config, explicit name) |
| CLI | `-flow-list`, `-flow-get <name>` (prints the file byte-for-byte) |

The six configurations from `6 configs.txt` are kept in `flows/`, byte-identical to
the upload, and are what the GUI shows after import:

| File | Command summary |
|---|---|
| `flows/aether-wg-direct.json` | `--protocol wg`, no Psiphon, bind :10819 |
| `flows/aether-masque-direct.json` | `--protocol masque --h2`, TLS profile, peer 162.159.198.186:443, no Psiphon |
| `flows/aether-masque-psiphon-us.json` | masque `--h2`, peer 162.159.198.232:443, `--psiphon-region US` |
| `flows/aether-masque-psiphon-de.json` | masque `--h2`, peer 162.159.198.178:443, `--psiphon-region DE` |
| `flows/aether-wg-psiphon-noize.json` | wg `--noize aggressive --peer 188.114.99.251:988`, Psiphon (auto region) |
| `flows/aether-mim-psiphon.json` | `--protocol mim --h2 --mim-outer 162.159.199.154:443`, Psiphon (auto region) |

`6 configs.txt` numbered six entries but **#3 and #6 are byte-identical** (same peer
`162.159.198.232:443`, same US region), so the import stores five distinct configs
plus the duplicate under an `-2` name — nothing is dropped.

A stored config is a *reference*, not something warpnest executes: it runs its own
engines. `-flow-get <name>` prints the exact file so you can hand it to the client
that does understand it.

## When it does not work: diagnose, then fix the right thing

Press **Diagnose** in the GUI (or run `warpnest -doctor`). It checks the four
things that fail for different reasons and tells you which one it is:

```
  ok   device   none in ... yet — press Generate WARP key when you want to connect
  ok   api      https://api.cloudflareclient.com answered in 55ms
  ok   edge     20 of 22 reachable, best 162.159.199.1:443 (17ms, alpn h2)
  ok   dns      system resolver works
  ok   dns-doh  DoH works (4 address(es))
```

| Symptom | Cause | Fix |
|---|---|---|
| no key / `POST /reg` timeout | `api.cloudflareclient.com` filtered — **the scan does not need it, the key does** | set **Upstream** (or `WARPNEST_UPSTREAM=socks5://127.0.0.1:10808`) and press Generate again |
| 0 of 22 endpoints | TLS/443 to Cloudflare's ranges blocked, or no internet | check `-doctor`'s `edge` line; a local proxy in Upstream makes the scan go through it |
| endpoints fine, tunnel 400 / no traffic | identity rate-limited or killed | Generate a new key; `edge 4c9b… is a previously seen key` in the log is normal |
| `pin FAIL` | the edge no longer presents this device's key | the device is stale — Generate a new key |
| nothing resolves inside the tunnel | plain DNS blocked | leave DoH on (`-doh auto`) |

Scanning **no longer requires a device**: every probe mints a throwaway identity
and only reads the endpoint's certificate, so endpoints can be listed before any
key exists. (This was the "it cannot even search endpoints" bug: the reachability
test was gated on the registration that a censored network blocks first.)

The **Upstream** field is not just for the tunnel: it is used for the API call,
the endpoint scan, and the tunnel itself.

## Add to startup

The **Mode** card has **Add to startup…**. It writes a launcher into the data
directory and registers it with the OS:

| OS | Registered as |
|---|---|
| Windows | `warpnest-startup.cmd` + `HKCU\...\CurrentVersion\Run\warpnest` |
| macOS | `warpnest-startup.command` + `~/Library/LaunchAgents/com.warpnest.gui.plist` |
| Linux | `warpnest-startup.sh` + `~/.config/autostart/warpnest.desktop` |

Choose *GUI + tunnel* (the next login starts the proxy on your chosen ports) or
*GUI only* (press Start yourself). The launcher is plain text — read it, edit it,
delete it.

## Android

There is no Android build, and it is not a packaging problem. The tunnel is a
userspace network stack bound to a local SOCKS/HTTP port; on Android it would
need a `VpnService` `establish()` call and a TUN file descriptor, and the app
would have to be rewritten against the Android SDK (a Windows binary will not
run on a phone). The two portable pieces are already usable there: the
**Saved configurations** card holds your Aether/v2rayNG configs, and
`-flow-get <name>` prints any of them back byte-for-byte for import into
v2rayNG or Aether.

## Running it: one package, any OS

Keep **`main.go` and `sstp.go`** together with the supplied
`go.mod` and `go.sum`, and build the directory:

```
warpnest-single/
├── main.go
├── sstp.go
├── go.mod
└── go.sum

cd warpnest-single
go run .
```

That works the same on Windows, Ubuntu, macOS and any other Go target. First run
downloads the dependencies listed in `go.mod` once (needs Go 1.25+ and network);
after that it is offline.

`go build .` compiles both source files into one binary. Building or running `main.go` alone omits SSTP and fails.

Then press **Generate WARP key** in the GUI it opens, and **Start**.

**Linux specifics that are handled for you**

| Thing | What happens |
|---|---|
| state directory | `~/.warpnest` (Windows uses `%APPDATA%\warpnest`) |
| browser | `xdg-open`; if the machine is headless it prints the URL and keeps serving |
| local DoH DNS listener | defaults to `127.0.0.1:5353`, because binding `:53` needs root and would only log a failure. `-doh-listen 127.0.0.1:53` if you have `CAP_NET_BIND_SERVICE` or are root |
| `/etc/resolv.conf` | never touched. Point a client at the listener instead: `dig @127.0.0.1 -p 5353 example.com` |
| TUN mode | needs root and `/dev/net/tun` (`sudo go run . -tun`). Without them, use the proxy mode — it needs no privileges at all |

```
# proxy, no root needed
go run . -proxy -socks 127.0.0.1:1080 -http 127.0.0.1:8080

# TUN with root
sudo -E go run . -tun -iface warpnest -mtu 1280

# no GUI, scripted
go build -o warpnest .        # builds the complete package
./warpnest -register
./warpnest -proxy -doh auto -doh-listen 127.0.0.1:5353
```

## Windows: three ways, easiest first

### 1. Just run the .exe (no Go installed)

```
warpnest-windows-amd64.exe
```

Double-click it. The GUI opens on <http://127.0.0.1:8787>. TUN mode needs
`wintun.dll` beside the exe and Administrator; the default Local proxy mode
needs nothing.

Checksums for the sources, scripts and rebuilt binaries are in `SHA256SUMS.txt`.

Unsigned, so SmartScreen shows *"Windows protected your PC"* → **More info →
Run anyway**. A fresh unsigned binary that opens a tunnel will also trip
antivirus; that is the category, not a defect.

### 2. The setup script (Go installed, PowerShell 5.1)

```
powershell -ExecutionPolicy Bypass -File .\warpnest-windows-setup.ps1
```

Copies both source files and the supplied module lock files into `warpnest-build`, builds the package, and runs it.
`-NoRun` just produces `warpnest.exe`.

### 3. Manually

Keep the complete downloaded folder together, including both source files and the module lock files.
From that directory:

```powershell
cd C:\path\to\warpnest-single
go build -mod=readonly -o warpnest.exe .
.\warpnest.exe
```

Requires Go 1.25+. See `HOW-TO-RUN.md` for SSTP, profiles and cross builds.

## The WARP key is created once

Pressing **Generate WARP key** does not register anything if a device is already
saved. It *validates* the saved key and tells you whether it still works:

```
a device is already saved (73bee79b...). Checking it instead of spending a new one...
the saved key WORKS (exit US, United States). Reusing it — no new device was created.
```

Only **New device** (or `-register` in a fresh data directory) spends a new one,
and it asks first. This matters: Cloudflare rate-limits `/reg` and starts
answering `400` to the *tunnel* as well once you have created too many.

If the saved key genuinely stops working, warpnest says so and registers a
replacement rather than leaving you stuck.

## Exit country — what is and is not possible

Pick a country, press **Reach country**. It walks the endpoints, and for each
one reports the country `cdn-cgi/trace` assigns to the WARP exit:

```
$ warpnest -country US
wanted   : US
  162.159.198.1      dead ()
  162.159.198.2      dead ()
  162.159.198.3      United States          exit US (SEA)
reached  : United States (US) via SEA, exit 2a09:bac1:76a0:dba8::21f:103, 262ms
```

**An endpoint address cannot choose the country.** Consumer WARP assigns the
egress by the datacentre the tunnel lands in, and `162.159.x` is announced by
every Cloudflare datacentre, so the route always collapses to the nearest one.
Measured from this host, every single working endpoint — .3, .6, .7, .8, .10,
.12, .16, .20, .24, 199.2, 199.3 — returned the **same** exit country, and
MASQUE-in-MASQUE returned it too (`loc=US` via `colo=SEA`).

So asking for `-country DE` from a connection that lands in the US exits 1 with:

> no endpoint exits in DE from here. … What works: chain through something
> already in that country (-upstream socks5://host:port) or use the mim engine.

That is deliberate. A GUI that quietly showed "Germany" when the traffic left
from the US would be lying to you.

**What actually moves the exit country:**

| Route | How |
|---|---|
| A proxy already in that country | `-upstream socks5://host:port` |
| A VPN/Tor exit in that country | `-upstream` at the SOCKS endpoint |
| Zero Trust / WARP+ with a chosen location | not implemented here (needs an account JWT) |

If you run a client from Germany or France, the country you get *is* DE/FR —
it is your own network's nearest datacentre that decides, not the tool.

## Engines

| `-engine` | What carries your packets | Verified |
|---|---|---|
| `masque` | WARP over MASQUE CONNECT-IP, HTTP/3 or HTTP/2 | ✅ `warp=on` |
| `mim` | MASQUE inside MASQUE — a second WARP exit | ✅ different IP, same country |
| `wg` | WARP over WireGuard, userspace, in-memory device | ✅ `warp=on`, verified |
| `psiphon` | Psiphon exit, its own link carried by MASQUE | ✅ **verified against the real network** |
| `psiphon-rev` | MASQUE first, Psiphon's egress inside the tunnel | ⚠️ bootstraps and passes an end-to-end check, then degrades (see below) |

## Measured (2026-12-08, this build)

```
masque h2        ip=2a09:bac1:7680:dba8::2db:3b   warp=on
masque h3        ip=2a09:bac5:b047:154b::21f:e2   warp=on
mim (h3)         ip=104.28.237.251  loc=US        warp=on   <- IPv4, different exit
wg               ip=104.28.205.253  loc=US        warp=on   <- 3.5 min continuous
country sweep    US reached via .2/.3 (SEA), ~5s for one hit, 26s for the full sweep
country sweep    DE unreachable from this host (17 edges tried, all US or dead)
validate         162.159.198.2 usable, exit 2a09:bac5:b044:154b::21f:bc
scan             13-14 of 16 reachable

psiphon DE       ip=217.160.153.136  Karlsruhe, DE (IONOS), through -engine psiphon
DoH auto         example.com in 96ms, 94.140.15.16 answered, chosen automatically
DoH local DNS    udp 127.0.0.1:53 -> 2 answers for example.com in 96ms
proxy            HTTP CONNECT exit 104.28.205.253 warp=on, 116-125ms once warm
```

### Session length

Measured on a real device, `-engine masque -h2`, polling every 40 s:

```
640 s   same exit IP the whole way, zero drops
300 s   same exit IP, zero drops
cold start: one false strike 30-80 s in, then stable
```

h2 does **not** have a short session limit. An earlier version of this README
claimed a 2-4 minute ceiling on the free tier. That was wrong, and the cause was
a bug in this program, not in Cloudflare:

> `connectip.DialH2` returns the response body *as the datagram stream*. A
> keepalive goroutine was reading that same body to notice when the carrier
> died. A second reader steals arbitrary chunks and the capsule framing
> desynchronises, so the tunnel goes quiet. The "carrier died" signal was
> manufacturing its own failures.

Removing that second reader turned a tunnel that never survived 90 seconds into
one that runs for 10+ minutes.

The one real remaining limitation is at **cold start**: the first probe fires
while the stack's route and DNS are still settling, so it can produce one false
strike 30-80 s in. If three land together the keepalive rebuilds a healthy
tunnel. A 20 s warm-up grace is in place but does not fully eliminate it, so you
may see one reconnect shortly after starting. After that the session is stable.

## Psiphon

Needs the real console client, built from psiphon-tunnel-core
(`bin/windows/psiphon-tunnel-core-x86_64.exe`, or `go build ./ConsoleClient`).

```
warpnest -proxy -engine psiphon -psiphon C:\psiphon\psiphon.exe ^
         -psiphon-data C:\psiphon-data -region DE -h2 -socks 127.0.0.1:1080
```

**Measured against the real Psiphon network**, not a stand-in:

```
-region DE   ip=167.99.143.129   loc=DE   exit DE
(no region)  ip=192.241.218.209  loc=US   exit US
direct host  ip=136.67.3.20               for comparison
```

Seven bugs had to be fixed before a single byte went through:

| Bug | What was wrong |
|---|---|
| wrong process contract | `-b/-p/-c/-mp/-pm` do not exist in psiphon-tunnel-core; the client exited with `flag provided but not defined: b`. It takes `-config <json>` and nothing else |
| placeholder IDs | `FFFFFFFFFFFFFFFF` is accepted by the config loader but the network refuses every server entry, so `Tunnels` stayed 0 forever. Real IDs live in psiphon-tunnel-core's own README |
| no server entries at all | a fresh client has none, so it listens and does nothing. warpnest now fetches the official list, decompresses it, and writes it as `-serverList` |
| wrong entry encoding | the list's `data` field is hex of a blob, and **each line must be hex again**; the importer is a `bufio.Scanner` over hex lines and one bad line aborts the whole import |
| newlines inside the hex | `encoding/hex` rejected the raw field (`invalid byte: U+000A`); whitespace is stripped now |
| readiness was a lie | a listening SOCKS port is not a tunnel. The client answers `reply 1` until it has one, so readiness now does a real SOCKS CONNECT |
| traffic bypassed Psiphon | `-engine psiphon` logged "psiphon exit via ..." then fell through to the MASQUE stack |

`AvailableEgressRegions` from a live client: AT AU BE CA CH CZ **DE** DK ES FI
**FR** GB ID IE IN IT JP LT **NL** NO PL RO RS SE SG **US** — so `-region` gives
you a real European exit, which the WARP endpoint trick could never do.

### `psiphon-rev` — honest status

It now **bootstraps**: the client reaches its servers through the MASQUE relay
(427 entries fetched, `Tunnels {"count":1}`, `ConnectedServerRegion {"serverRegion":"US"}`)
and warpnest's end-to-end check passes (`HTTP/1.1 301` fetched through the
client). Four bugs had to be fixed to get that far:

| Bug | What was wrong |
|---|---|
| relay lifetime | the egress relay was derived from the *dial-attempt* context, so it died the instant the engine came up and every request got `reply 1`. It lives with the client now |
| child killed after start | the per-attempt 45 s timeout was the parent of the client's context, so a slow bootstrap cancelled its own process. The engine gets its own context |
| port reuse on restart | a restarted client was pointed at the previous run's data directory, whose bolt database is still locked, and exited with status 1 and no output. Each relaunch gets `run-N/` |
| no fallback | one endpoint answering `400` killed the engine before Psiphon ever started. It walks up to six pool candidates |

**What still fails:** once up, user traffic through `psiphon-rev` does not flow.
Measured repeatedly: the client's SOCKS port accepts `CONNECT`, then answers
`reply 1`, and the client's own log shows `Tunnels {"count":0}` — the tunnel it
formed moments earlier is gone. The cause is structural: Psiphon's link is
carried by a MASQUE tunnel that is itself barely forwarding at cold start (see
the warm-up note above), so Psiphon's own rekey/keepalive traffic is lost and it
drops the tunnel. `-engine psiphon` avoids this entirely because Psiphon runs on
the host network and *then* MASQUE rides **its** SOCKS port — that path is
verified end to end:

```
-engine psiphon -region DE   ip=217.160.153.136  Karlsruhe, DE  (AS8560 IONOS)
                             direct host        136.67.3.20
```

Use `-engine psiphon`. `psiphon-rev` is kept, marked as experimental, and it
says so in the log rather than silently answering `reply 1`.

## Ports: WireGuard is not only 2408

The WireGuard engine used to glue `:2408` onto every endpoint, so passing a port
was impossible. Fixed — the port in the endpoint is now respected, and
`-wgport` is only the fallback when none is given.

Measured with a real device (all `warp=on`, egress `104.28.205.253`):

```
162.159.192.1:2408    usable, carries traffic
188.114.99.251:988    usable, carries traffic     <- nonstandard port
188.114.96.225:1018   usable, carries traffic     <- nonstandard port
```

The free WARP edge listens for WireGuard on far more than UDP 2408. When 2408 is
blocked from your network, try 988, 1018, 880, 1701, 443, 500, 4500:

```
warpnest -proxy -engine wg -endpoint 188.114.99.251:988
warpnest -validate -engine wg -endpoint 188.114.96.225:1018
```

## Endpoint pool

The built-in pool is now 22 edges: `162.159.198.{1,2,3,6,7,8,10,12,16,20,24,186}`
and `162.159.199.{1,2,3,46,139,152,154,174}`. Measured reachability from one
network: **20 of 22**. Which specific address is reachable varies by network, so
a spread beats three hand-picked ones.

## Bugs fixed while adding the above

| Symptom | Cause |
|---|---|
| whole GUI hung, every request timed out | `status()` locked `a.mu` a second time inside itself |
| `already running` forever after a failed start | a dead attempt never cleared the flag; now a generation counter |
| `context canceled` a second into a connection | handlers used the HTTP request context, cancelled when the response was written |
| registering on every click | no reuse check; now validates the saved key instead |
| `-register-wg` wiped the MASQUE device | WG keys went into the same config; now a separate `wireguard.json` |
| GUI text and buttons nearly invisible | CSS variables / `flex gap` / modern JS dropped by an older browser; rewritten as ES5 with plain CSS |
| **`-engine wg` carried nothing** | the write/read directions of the in-memory TUN were inverted: to a netstack `Read` *sends*, to WireGuard `Read` *encrypts and sends*. Rewritten as explicit `outbound`/`inbound` queues |
| **Psiphon never launched at all** | the code passed `-b/-p/-c/-mp`, which do not exist in psiphon-tunnel-core. The client printed `flag provided but not defined: b` and exited. It now writes a real `-config` JSON |
| **`-engine psiphon` routed past Psiphon** | it logged "psiphon exit via ..." then fell through to the MASQUE stack, so user traffic never touched Psiphon. Flows now go to Psiphon's SOCKS port |
| **Psiphon child killed on arrival** | it was started with the dial-attempt context, which is cancelled as soon as the engine is up — so the client died the moment it became ready. Twice |
| **`psiphon-rev` had no HTTP proxy** | `serveVia` only started SOCKS, so a browser on 8080 got nothing |
| **`-validate` ignored `-engine`** | it always probed MASQUE, so every "WireGuard fails on port X" conclusion drawn from it was meaningless. It now brings up the engine it was asked for |
| **`-engine wg` could not take a port** | `:2408` was glued onto the endpoint unconditionally, so `host:988` became `ParseAddr("host:988"):2408`. Nonstandard WireGuard ports now work |
| **trace probe read a redirect as success** | `1.1.1.1/cdn-cgi/trace` now 301s to HTTPS; a plain HTTP/1.1 client saw an empty body and the code counted it as working. The probe speaks TLS inside the tunnel and requires a real `ip=` line before reporting success |
| **`validateOver` hung** | same gVisor problem as `validate`: no watchdog, so a parked read blocked forever. Bounded and abandonable |
| **"h2 drops after a couple of minutes" (it does not)** | my own keepalive read `resp.Body`, which for `connectip.DialH2` *is* the datagram stream. A second reader desynchronised the capsule framing and killed the tunnel. Removed; h2 now holds one exit IP for 640 s+ |
| **WireGuard key never reloaded** | `-register-wg` wrote `wireguard.json` but nothing ever read it back, so `-engine wg` only worked in the process that minted the key. Now merged into the config on load |
| **CLI and GUI drifted apart** | the command line had its own copy of the proxy, failover and keepalive code. It now drives the same `app` object as the browser UI, so a fix lands in both |
| **"reconnected" restored nothing** | the reconnect swapped the transport pointer but the running stack kept pumping into the dead one. `Stack.startPumps` re-points it, and the old carrier is closed |
| **tunnel died and never came back** | no keepalive at all. Added a 5s probe (by IP, so tunnel DNS is off the critical path) with two independent death signals: the transport's own carrier state, and a probe that overran its budget |
| **country sweep hung the UI** | edges that swallow the SYN blocked `validate` past every timeout. A hard 30s ceiling abandons the probe; the sweep now runs 4 probes at a time (26s for all 17 edges, was minutes or never) |
| **rate limit made everything worse** | a `400` means the whole identity is throttled, so walking 17 edges hammered it. The walk now stops on the first `400` and reconnect backs off 3→6→12s |
| **SOCKS/HTTP flows leaked** | abandoned clients held two goroutines and a tunnel socket forever. 30-minute cap on a proxied flow |
| **UDP relay grew without limit** | the per-destination flow map was never reaped and had no ceiling. Now 256 flows max, idle flows dropped after 5 min |
| **`httpGet` hung forever** | no deadline when the caller's context had none, and gVisor sockets ignore `SetDeadline` while parked. Default 15s deadline plus a watchdog that closes the connection on cancellation |
| **TUN pumps leaked on Ctrl-C** | `runTUN` returned while both pumps sat in a blocking read, pinning the device. The device is closed first and both pumps joined |
| **Start failed silently** | a failed connect left the phase at `starting` and the CLI printed `SOCKS5 on , HTTP on `. Now sets an error phase, exits non-zero, and prints a real message |
| **a `0`-length SOCKS domain was accepted** | a malformed handshake reached the dialer; rejected now |

### Probes now speak HTTPS

Every health and warm-up probe used plain `http://…/generate_204` on port 80.
Through WARP, port 80 is unreliable: the request hangs even when HTTPS on the
same tunnel answers in 120 ms. That made a healthy tunnel look dead, triggered
needless reconnects, and left the first page of a session waiting. All probes
are now `https://www.cloudflare.com/cdn-cgi/trace` and
`https://connectivitycheck.gstatic.com/generate_204`.

Flows also retry now: inside the userspace stack a lost SYN is not an error,
gVisor retransmits for ~40 s, so one unlucky connection could hold a browser tab
for most of a minute while the next one completed in 125 ms (measured). A slow
connect is abandoned after 6 s and redialled, up to three times.

## DNS over HTTPS

Twenty-six resolvers are built in (AdGuard, DNS.SB, Quad9, Cloudflare, Mullvad,
FFMUC, dnscry DUS/FRA, kernel-error.de, and the list from your own benchmark
file) and reachable three ways:

| Where | How |
|---|---|
| Every name the proxy resolves | SOCKS `--socks5-hostname` and HTTP CONNECT names go through the resolver, tunnel DNS first, DoH as the fallback |
| Any application, plain DNS | `-doh-listen 127.0.0.1:53` answers classic UDP DNS out of DoH |
| TUN | the adapter's DNS is carried by the tunnel; DoH can also front it |

```
warpnest -proxy -doh auto            -doh-listen 127.0.0.1:53
warpnest -proxy -doh https://94.140.15.16/dns-query
warpnest -proxy -doh off             # plain DNS in the tunnel
warpnest -doh-servers                # print the built-in list
```

Measured (`-doh auto`, host transport, 200 ms RTT country):

```
example.com    A 2 answers   96 ms
github.com     A 1 answer   100 ms
94.140.15.16   answered in 110-208 ms, chosen automatically
```

`-doh-via tunnel` sends the DoH queries through the tunnel as well. It works,
but the tunnel's single CONNECT-IP flow is shared with your traffic, and a
query that has to wait behind a stalled flow starves the packet pumps. That is
why **host is the default**: still encrypted, just not competing with your data.

Three bugs in this code are worth knowing about, because they all looked like
"the network is broken":

| Bug | What was wrong |
|---|---|
| recursion | resolving a DoH server's own host name went *through* the DoH resolver → resolve → DoH → resolve. It ate 1 GB of RAM in under two seconds. The bootstrap now uses the tunnel's plain resolver, or an IP-literal DoH server |
| dropped transaction IDs | the resolver pipe zeroed the DNS ID, and `net.Resolver` silently discards any answer whose ID does not match, then waits out its timeout. "server misbehaving" was this |
| abandoned dials | giving up on a connect inside the userspace stack left a half-open TCP session behind, and enough of them wedged the stack. Attempts are now strictly sequential with 3 s budgets, and a server that fails twice is skipped for five minutes |

## Still not working

- **`psiphon-rev`** carries an end-to-end check but not sustained traffic; see
  above. `-engine psiphon` is the working chain.
- **Chosen exit country**: see above — needs an in-country upstream.
- **Cold start on a fresh CONNECT-IP session**: the edge does not forward for
  roughly the first minute (SYNs unanswered, then retransmitted). warpnest logs
  `tunnel is up; the edge is not forwarding yet` and keeps probing; the first
  page opened inside that window is slow.

## TLS fingerprint and CDN fronting — and why only Lantern connects

Two things make a client work from a filtered network that another client cannot,
regardless of protocol:

**1. The ClientHello.** Cloudflare's edge rejects a `400` in ~26 ms when the TLS
handshake looks like Go's default (a bare, alphabetically-ordered cipher list with
no HTTP/2 settings extension and no GREASE). The same request with a browser's
shape succeeds. Measured on one device, in the same minute:

| `-fingerprint` | result |
|---|---|
| `off` (plain Go) | `400` in 26 ms; `-validate` usable **0/3** |
| `chrome` | WARP on, usable **true**, 659 ms |
| matrix (2 runs each) | chrome 2/2, safari 2/2, ios 2/2, random 2/2, firefox 1/2, edge 1/2 |

So `-fingerprint chrome` is not cosmetic here; without it, this build cannot open
a MASQUE session from this network at all. Default is still `off` so nothing
changes underneath you; in a filtered network, turn it on. The GUI has a
dropdown, and `-frag` now applies to the uTLS path too (it did not, before the
fix above).

**2. Fronting.** `-cdn vercel|netlify|fastly -cdn-dest <origin>` rewrites a
CDN hostname you own to the real WARP endpoint, so the SNI/DNS name you dial is
one the censor has no reason to block. `-cdn-config` prints the exact config file
for that CDN. Honest limits, unchanged: a CDN only forwards HTTP(S), so it cannot
carry a raw CONNECT-IP tunnel — it fronts the *registration and DoH* calls, which
is where the fingerprint and the blockable hostname matter. **And a CDN never
changes your exit country**: the exit is the WARP colo that accepts the tunnel,
not the CDN edge. That is why `-engine lantern` still gives the exits it does
(NL/DE today) and WARP gives the colo nearest your endpoint.

**Why Lantern connects when this does not, even with the same fingerprint.**
Lantern is a whole anti-censorship system, not a protocol: it ships a *rotation*
of browser fingerprints, races dials to several endpoints at once, uses fronted
and obfuscated transports (`tlsmask`, `conjure`, domain fronting), resolves DoH by
IP literal, and gets a signed config naming what currently works. WARP has one
fixed ClientHello per session and one endpoint family. warpnest copies the
protocol-independent parts — the browser-shaped hello, the fronting helper, the
DoH-by-IP fallback, the retry races — and none of them can give WARP the
flexibility it does not have. Lantern will still win on a hard network; that is
the point of it.

## Bug sweep (2026-12-09)

`go vet` clean, `gofmt` clean, `go test .` **10/10 pass**, four binaries rebuilt
and `sha256sum -c` verified. Full detail in `/home/user/bugfix-pass.md`.

Fixed: an empty `ClientHelloSpec` that broke any `-frag` + fingerprint run and was
dead code on the uTLS path; `-fingerprint ""` aborting `-validate`; a chatty
client scrolling the Lantern readiness banner out of the log ring; `hostPort`
accepting `example.com:abc`; `gonsUDP.pumpBack` evicting a *reconnected* flow by
key. Added: `idleConn.watchStall` — a flow that moved data then went silent for
two minutes is closed so the client retries, instead of hanging forever; and a
plain-language log line when a session has never forwarded (Cloudflare throttling
one identity, i.e. generate a fresh WARP key).

The old "1 MB stalls at 57,913 bytes" was re-measured through this proxy's real
path on the Lantern engine: 59 KB/0.96 s, 121 KB/1.48 s, 501 KB/1.42 s,
1 MB/4.21 s, 3 MB/28.85 s — no stall. It was the MASQUE tunnel's own send window
filling behind a dead CONNECT-IP carrier, not the proxy. The stall guard above is
therefore a mitigation for an edge behaviour, not a root-cause fix, and I cannot
claim it gone on MASQUE until a forwarding session is available to test on.

## Tests

`main_test.go` holds 10 network-free tests (DoH cache txid rewrite, RD bit,
`hostPort`, SOCKS UDP header/fragment handling, dead-identity classification,
rune-safe truncation, CDN preset and config generation, uTLS hello IDs,
half-close detection). `go test .` runs them; `go run .` and `go build .`
never compile the file, so the deliverable is still one file.
