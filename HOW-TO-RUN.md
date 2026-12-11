# How to run Warpnest (with MS-SSTP / VPN Gate)

Warpnest is one Go program. The same binary is the CLI **and** the web GUI — there is
no Go installation needed to run the Windows executables. Building from source requires Go 1.25+.

Source files in this folder:

| File | What it is |
|---|---|
| `main.go` | the program (engines, TUN, GUI, profiles, wizard) |
| `sstp.go` | the MS-SSTP client (new file, same package — still one binary) |
| `*_test.go` | tests (`_test.go` only, never compiled into the binary) |
| `warpnest-windows-amd64.exe`, `warpnest-windows-arm64.exe` | **ready to run on Windows** — no Go needed |
| `run-windows.ps1` | **start here on Windows from source** — builds the whole package and runs it |
| `warpnest-windows-setup.ps1` | older Windows bootstrap script |
| `SHA256SUMS.txt` | checksums of the sources and scripts |

> Only the two Windows `.exe` files are shipped (15 MB each) — that is what the
> workspace budget allows. Linux/macOS builds are one command (section 4); a stale
> binary is worse than none, so they are built on demand.

---

## 0. The one mistake everyone makes first

`main.go` and `sstp.go` are **one package**. Build the *directory*, never a single file:

| Command | Result |
|---|---|
| `go run main.go` | `undefined: sstpConfig`, `undefined: doctorSSTP`, … |
| `go run sstp.go` | `function main is undeclared in the main package` |
| **`go run .`** | **works** |
| **`go build .`** → `warpnest.exe` | **works** |

On Windows, easiest is the launcher (it does the `go.mod` pinning, the build and
the run in one go):

```powershell
.\run-windows.ps1                 # GUI on http://127.0.0.1:8787/
.\run-windows.ps1 -Sstp           # GUI with the MS-SSTP panel selected
.\run-windows.ps1 -Doctor         # dial VPN Gate once, print the result, exit
.\run-windows.ps1 -ArgList "-sstp-list"
```

## 1. Run the GUI (this is the app the preview shows)

```bash
go run . -data ~/.warpnest -listen 127.0.0.1:8787
# then open http://127.0.0.1:8787/
```

With a binary you built yourself:

```bash
go build -o warpnest . && ./warpnest -data ~/.warpnest -listen 127.0.0.1:8787
```

On Windows, either of these works with no Go installed:

```powershell
.\warpnest-windows-amd64.exe                 # GUI on http://127.0.0.1:8787/
.\warpnest-windows-amd64.exe -sstp-list
.\run-windows.ps1 -Exe                       # same thing, with sensible flags
```

Options that matter:

* `-listen 0.0.0.0:8787` — reachable from other machines (needed inside a container/sandbox).
* `-open=false` — do not try to launch a browser.
* `-data <dir>` — where `config.json`, profiles and logs live. Keep it inside your
  project if you want it to survive (e.g. `-data ./warpnest-data`).

First launch opens a **setup-once wizard** (no device yet → `run with -register`).
After that the GUI only *loads* saved config/profiles; it never re-runs setup.

---

## 2. Connect over MS-SSTP (the VPN Gate part)

VPN Gate publishes free public SSTP servers. Credentials are always `vpn` / `vpn`,
and the **hostname must be the `…opengw.net` DDNS name** (a bare IP is refused by SoftEther).

### In the GUI
1. Open the page, go to the **SSTP** section.
2. Either
   * **Import** — type `public-vpn-90.opengw.net`, user `vpn`, password `vpn`, press
     *Import*, or
   * **Servers** — fetches the live VPN Gate list and fills the host for you.
3. Press **Start**. The panel shows state (`dialing → tunnel up`), the leased
   address, bytes in/out, and **Stop** disconnects.

### On the command line
```bash
# see the live server list
go run . -sstp-list

# dial a server directly, proxy out on 127.0.0.1:8080
go run . -proxy -engine sstp -sstp-host public-vpn-90.opengw.net \
  -sstp-user vpn -sstp-pass vpn -http 127.0.0.1:8080

# test it
curl -x http://127.0.0.1:8080 https://api.ipify.org

# one-shot health check (dials SSTP for real, then exits)
go run . -doctor -sstp-host public-vpn-90.opengw.net
```

### Save it as a profile (setup once, load forever)
```bash
# save — the password is deliberately NOT written to disk
go run . -profile-save japan1 -engine sstp -sstp-host public-vpn-55.opengw.net

# reuse (CLI)
WARPNEST_SSTP_PASS=vpn go run . -proxy -profile japan1 -http 127.0.0.1:8080

# reuse (GUI)
WARPNEST_SSTP_PASS=vpn go run . -profile japan1 -listen 127.0.0.1:8787
```
The SSTP password is read from `WARPNEST_SSTP_PASS` (or `-sstp-pass`) and is never
stored in the profile JSON. `-profile-list` / `-profile-delete <name>` manage them.

---

## 3. TUN mode (traffic for the whole machine, not just a proxy)

```bash
# Linux (needs root for the device)
sudo ./warpnest -engine sstp -sstp-host public-vpn-90.opengw.net \
  -sstp-user vpn -sstp-pass vpn -full -tun -iface warpnest -mtu 1280
```
Without `-full` the tunnel is used as the upstream for the built-in HTTP/SOCKS
proxy instead of routing all traffic. `-full` needs CAP_NET_ADMIN (root).

On Windows use `warpnest.exe` (or `run-windows.ps1 -Full`). Put `wintun.dll` beside
the binary and run as Administrator for TUN. `warpnest-windows-setup.ps1` builds
the complete source package.

---

## 4. Build from source

```bash
go vet ./... && go test ./...
# Optional: go test -race ./... (requires CGO and a supported C compiler)
go build -o warpnest .
# cross builds
GOOS=linux   GOARCH=amd64 go build -trimpath -ldflags "-s -w" -o warpnest-linux-amd64 .
GOOS=darwin  GOARCH=arm64 go build -trimpath -ldflags "-s -w" -o warpnest-darwin-arm64 .
GOOS=windows GOARCH=amd64 go build -trimpath -ldflags "-s -w" -o warpnest-windows-amd64.exe .
GOOS=windows GOARCH=arm64 go build -trimpath -ldflags "-s -w" -o warpnest-windows-arm64.exe .
# keep the binaries out of the synced workspace: they are ~14 MB each

```

Live SSTP test (hits a real VPN Gate server):

```bash
WARPNEST_LIVE_SSTP=1 WARPNEST_SSTP_HOST="public-vpn-NNN.opengw.net" go test -run TestLiveSSTP -v .
```

---

## 5. Ports / architecture recap

```
   curl / browser
        │
        ▼
 HTTP :8080  +  SOCKS5 :1080        (local entry points)
        │
        ▼
   engine: masque | wg | mim | psiphon | lantern | sstp
        │
        ├─ proxy mode: engine upstream only for proxied traffic
        └─ -full/-tun: TUN device (warpnest, MTU 1280) routes all traffic
        │
        ▼
   MS-SSTP → SSTP-over-TLS(443) → PPP → VPN Gate server
```

### DNS when the engine is SSTP

An SSTP session is assigned a resolver by the server over IPCP (VPN Gate hands out
`10.x.254.254` and `8.8.8.8`). That resolver answers **plain UDP/53 sent through the
tunnel**, and it is the only DNS that works behind those exits — every DoH provider
on `:443` times out there.

So the resolver is chosen like this:

| Situation | What names use |
|---|---|
| SSTP session, server assigned a resolver | **plain UDP/53 through the tunnel** (DoH only if that fails) |
| everything else, `-doh auto` | DoH through the tunnel / over the host |
| `-doh off` | no DoH |

`-doh-listen 127.0.0.1:53` (Windows default) or `127.0.0.1:5353` still gives you a
local plain-DNS listener; in SSTP mode it is answered by the server's resolver, not
by DoH. The log says which path is live:

```
DNS: plain DNS through the tunnel via 10.238.254.254, 8.8.8.8 (the server assigned it)
DNS: plain DNS ready via 10.238.254.254 (2 answer(s) for cloudflare.com in 167ms)
```

---

## 6. Troubleshooting

| Symptom | Cause / fix |
|---|---|
| `no device in …: run with -register` | fresh data dir — run the GUI wizard or `-register` once |
| `authentication failed … (E=691)` | wrong user/password; VPN Gate wants exactly `vpn`/`vpn` |
| 404 during SSTP dial | hostname was an IP or a random GUID — use `public-vpn-NNN.opengw.net` |
| can't reach the port | use `-listen 0.0.0.0:PORT` |
| leaked DNS in proxy mode | use `-doh auto` (default) so queries go through the tunnel |
| TUN fails to come up | needs root / Administrator (CAP_NET_ADMIN) |
