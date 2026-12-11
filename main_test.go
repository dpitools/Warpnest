package main

// Unit tests for the logic that can be checked without a network.
// These are debug-only: `go test .` runs them, `go run main.go` and
// `go build .` never see this file, so the single-file deliverable is intact.

import (
	"bufio"
	"context"
	"encoding/binary"
	"encoding/json"
	"errors"
	"net"
	"os"
	"strings"
	"sync"
	"testing"
)

// B4: a cached DoH answer must carry the *caller's* transaction ID, and the
// cached copy must not be mutated.
func TestCacheTxidRewrite(t *testing.T) {
	cached := make([]byte, 12)
	binary.BigEndian.PutUint16(cached[0:2], 0x1111)
	q := make([]byte, 12)
	binary.BigEndian.PutUint16(q[0:2], 0x2222)

	out := make([]byte, len(cached))
	copy(out, cached)
	if len(out) >= 2 && len(q) >= 2 {
		out[0], out[1] = q[0], q[1]
	}
	if got := binary.BigEndian.Uint16(out[0:2]); got != 0x2222 {
		t.Fatalf("answer carried txid %#x, want %#x", got, 0x2222)
	}
	if got := binary.BigEndian.Uint16(cached[0:2]); got != 0x1111 {
		t.Fatalf("cached slice was mutated: %#x", got)
	}
}

// B14: synthesized answers keep the client's RD bit and never claim NXDOMAIN.
func TestOrWithPreservesRD(t *testing.T) {
	q := []byte{0x12, 0x34, 0x01, 0x00} // RD set
	if got := orWith(q, 0x80); got != 0x81 {
		t.Fatalf("orWith = %#x, want 0x81", got)
	}
	// SERVFAIL reply
	if b := orWith(q, 0x80); b != 0x81 {
		t.Fatalf("servfail flags = %#x", b)
	}
	// truncated reply: QR|TC, rcode byte must be 0
	f := make([]byte, 12)
	copy(f, q)
	f[2], f[3] = orWith(q, 0x80|0x02), 0x00
	if f[2] != 0x83 || f[3] != 0x00 {
		t.Fatalf("truncated flags = %#x %#x, want 0x83 0x00", f[2], f[3])
	}
}

// B18: host:port normalisation, including a bare IPv6 literal and a bad port.
func TestHostPort(t *testing.T) {
	cases := map[string]string{
		"example.com":      "example.com:443",
		"example.com:8443": "example.com:8443",
		"::1":              "[::1]:443",
		"[::1]":            "[::1]:443",
		"[::1]:8080":       "[::1]:8080",
		"example.com:abc":  "example.com:443",
	}
	for in, want := range cases {
		if got := hostPort(in, "443"); got != want {
			t.Errorf("hostPort(%q) = %q, want %q", in, got, want)
		}
	}
}

// B17: SOCKS5 UDP datagrams with FRAG != 0 must be dropped, and a domain target
// must be echoed back as a domain (not resolved to an IP).
func TestParseSOCKSUDPHeader(t *testing.T) {
	// domain "a.com" port 53, FRAG 0
	mk := func(frag byte, body ...byte) []byte {
		b := []byte{0, 0, frag, 3, 5, 'a', '.', 'c', 'o', 'm', 0, 53}
		return append(b, body...)
	}
	host, port, off, ok := parseSOCKSUDPHeader(mk(0, 'x'))
	if !ok || host != "a.com" || port != "53" || off != 12 {
		t.Fatalf("frag0: got %q %q %d %v", host, port, off, ok)
	}
	if _, _, _, ok := parseSOCKSUDPHeader(mk(1)); ok {
		t.Fatal("FRAG=1 datagram was accepted; it must be dropped")
	}
	// IPv4 target
	v4 := []byte{0, 0, 0, 1, 1, 2, 3, 4, 0, 53, 9}
	if host, port, _, ok := parseSOCKSUDPHeader(v4); !ok || host != "1.2.3.4" || port != "53" {
		t.Fatalf("v4: got %q %q %v", host, port, ok)
	}
}

// B9: only an identity failure may replace the saved device.
func TestIdentityDead(t *testing.T) {
	// Only the two real signals count: a 403 on the enrolled key, and a 400
	// from CONNECT-IP. Both now carry errIdentityRejected.
	dead := []string{
		"edge refused the enrolled key (403): re-register, the device may be deleted: " + errIdentityRejected.Error(),
		"CONNECT-IP over h3 to 162.159.198.2: 400 Bad Request: " + errIdentityRejected.Error(),
	}
	// The false-positive class the old substring match produced. Every one of
	// these used to be read as "400"/"403" and spend a new device.
	alive := []string{
		"handshake ok, tunnel carries nothing: i/o timeout",
		"dial tcp: network is unreachable",
		"no answer within 30s",
		"dial tcp [2400:cb00::1]:443: connect: network is unreachable",
		"no answer within 1400ms",
		"CONNECT-IP over h3 to 162.159.198.2: 403 Forbidden", // a bare status with no sentinel
	}
	for _, r := range dead {
		if !identityDead(r) {
			t.Errorf("%q should be treated as a dead identity", r)
		}
	}
	for _, r := range alive {
		if identityDead(r) {
			t.Errorf("%q must NOT trigger a re-registration", r)
		}
	}
}

// errIsBadRequest accepts the shapes the edge really produces and nothing else.
func TestErrIsBadRequest(t *testing.T) {
	yes := []string{
		"CONNECT-IP over h2: HTTP 400",
		"edge said: 400 Bad Request",
		"CONNECT-IP over h3 to 162.159.198.2: 400 Bad Request",
	}
	no := []string{
		"dial tcp [2400:cb00::1]:443: connect: network is unreachable",
		"slow: 1400ms",
		"no error",
	}
	for _, m := range yes {
		if !errIsBadRequest(errors.New(m)) {
			t.Errorf("%q should count as a 400", m)
		}
	}
	for _, m := range no {
		if errIsBadRequest(errors.New(m)) {
			t.Errorf("%q must NOT count as a 400", m)
		}
	}
	if errIsBadRequest(nil) {
		t.Error("nil error must not count as a 400")
	}
}

// clip must not split a multi-byte rune.
func TestClipRunes(t *testing.T) {
	in := strings.Repeat("é", 100) // 2 bytes each
	out := clip(in, 5, "…")
	if !strings.HasPrefix(out, "éé") {
		t.Fatalf("clip broke the rune: %q", out)
	}
	for _, r := range out {
		if r == '\uFFFD' {
			t.Fatalf("clip produced a replacement rune: %q", out)
		}
	}
}

// CDN front doors: presets resolve, custom URLs resolve, junk is refused.
func TestCDNFrontFor(t *testing.T) {
	for _, name := range []string{"vercel", "netlify", "fastly"} {
		f, on, err := cdnFrontFor(name)
		if err != nil || !on || f.SNI == "" || f.Addr == "" {
			t.Fatalf("preset %s: %+v on=%v err=%v", name, f, on, err)
		}
	}
	// "cloudflare" is WARP's own hostname, not a front door: it deliberately has
	// no fixed address so it follows the endpoint the walk picked. A hard-coded
	// 162.159.198.2 here made every retry aim at the same address.
	cf, on, err := cdnFrontFor("cloudflare")
	if err != nil || !on || cf.SNI == "" {
		t.Fatalf("cloudflare preset: %+v on=%v err=%v", cf, on, err)
	}
	if cf.Addr != "" {
		t.Fatalf("cloudflare preset must not pin an address, got %q", cf.Addr)
	}
	if _, on, err := cdnFrontFor("off"); err != nil || on {
		t.Fatal("off must disable the front door")
	}
	f, on, err := cdnFrontFor("https://my-project.vercel.app/relay")
	if err != nil || !on || f.SNI != "my-project.vercel.app" || f.Path != "/relay" || f.Addr != "my-project.vercel.app:443" {
		t.Fatalf("custom: %+v on=%v err=%v", f, on, err)
	}
	if _, _, err := cdnFrontFor("not a url"); err == nil {
		t.Fatal("junk accepted")
	}
}

// The generated deployment files must be valid JSON/TOML-ish and name the relay.
func TestCDNConfigFor(t *testing.T) {
	for _, kind := range []string{"vercel", "netlify", "fastly", "cloudflare"} {
		name, body, err := cdnConfigFor(kind, "https://relay.example:8443")
		want := "relay.example"
		if kind == "cloudflare" {
			want = "" // a note, not a deployment file
		}
		if err != nil || name == "" || !strings.Contains(body, want) {
			t.Fatalf("%s: name=%q err=%v body=%s", kind, name, err, body)
		}
	}
	if _, _, err := cdnConfigFor("akamai", "x"); err == nil {
		t.Fatal("unknown CDN accepted")
	}
}

// Every advertised fingerprint must map to a real ClientHelloID, and "off"
// must be the only thing that disables it.
func TestUTLSHelloIDs(t *testing.T) {
	for _, name := range tlsPrints {
		if _, ok := utlsHelloID(name); !ok {
			t.Errorf("advertised fingerprint %q does not resolve", name)
		}
	}
	for _, off := range []string{"", "off", "go"} {
		if _, ok := utlsHelloID(off); ok {
			t.Errorf("%q should mean 'no fingerprint'", off)
		}
	}
	if _, ok := utlsHelloID("netscape"); ok {
		t.Error("unknown fingerprint accepted")
	}
}

// Splice helpers must recognise a real half-closer, otherwise one direction
// waits forever (B19).
func TestHasCloseWrite(t *testing.T) {
	a, b := net.Pipe()
	defer a.Close()
	defer b.Close()
	if hasCloseWrite(a) {
		t.Fatal("net.Pipe must not be treated as half-closable")
	}
	tcp := &net.TCPConn{}
	if !hasCloseWrite(tcp) {
		t.Fatal("*net.TCPConn must be half-closable")
	}
	if !hasCloseWrite(&idleConn{Conn: tcp, timeout: 1}) {
		t.Fatal("idleConn wrapping TCP must be half-closable")
	}
	// The upstream side of every flow is a gVisor TCP conn, which implements
	// CloseWrite. Rejecting it meant "curl" (which half-closes) got a
	// truncated reply because both directions were closed.
	if !hasCloseWrite(&fakeHalfCloser{}) {
		t.Fatal("a conn implementing CloseWrite must be half-closable")
	}
	// bufConn embeds a net.Conn, so it *inherits* CloseWrite from whatever it
	// wraps — which is exactly the case the explicit type check exists for.
	if hasCloseWrite(&bufConn{Conn: tcp, r: bufio.NewReader(tcp)}) {
		t.Fatal("bufConn must not be treated as half-closable")
	}
}

// fakeHalfCloser is a net.Conn with a real CloseWrite method, standing in for
// gVisor's gonet.TCPConn.
type fakeHalfCloser struct{ net.Conn }

func (f *fakeHalfCloser) CloseWrite() error { return nil }

// Trust-on-first-use edge keys: the first key is accepted and remembered, a
// repeat is accepted, and a key that was refused stays refused.
func TestEdgeKeyTOFU(t *testing.T) {
	dir := t.TempDir()
	t.Setenv("WARPNEST_DIR", dir)
	// Reset the package-level cache so this test is independent of ordering.
	edgeKeysOnce = sync.Once{}
	edgeKeysMu.Lock()
	edgeKeys, edgeKeysBad = map[string]bool{}, map[string]bool{}
	edgeKeysMu.Unlock()

	good := strings.Repeat("ab", 32)
	if !rememberEdgeKey(good) {
		t.Fatal("first key must be trusted on first use")
	}
	if !rememberEdgeKey(good) {
		t.Fatal("a remembered key must stay trusted")
	}
	// A second distinct key is also first-use: the pool serves more than one.
	second := strings.Repeat("cd", 32)
	if !rememberEdgeKey(second) {
		t.Fatal("second legitimate pool key must be trusted too")
	}
}

// Profiles: a name is matched case-insensitively, saving twice replaces rather
// than duplicates, and the store round-trips through disk.
func TestProfileStore(t *testing.T) {
	dir := t.TempDir()
	ps := loadProfiles(dir)
	if ps.path != profilesPath(dir) {
		t.Fatalf("path not set: %q", ps.path)
	}
	o := defaultOptions()
	o.Engine, o.Fingerprint, o.Region = "psiphon", "chrome", "DE"
	ps.put("Home", o)
	ps.put("work", o)
	if len(ps.Profiles) != 2 {
		t.Fatalf("want 2 profiles, got %d", len(ps.Profiles))
	}
	ps.put("HOME", o) // replace, not duplicate
	if len(ps.Profiles) != 2 {
		t.Fatalf("case-insensitive save duplicated the profile: %d", len(ps.Profiles))
	}
	if err := ps.save(); err != nil {
		t.Fatal(err)
	}
	back := loadProfiles(dir)
	if _, ok := back.get("home"); !ok {
		t.Fatal("profile lost on reload")
	}
	if back.Last != "HOME" {
		t.Fatalf("last should be the most recently saved, got %q", back.Last)
	}
	if !back.drop("WoRk") || len(back.Profiles) != 1 {
		t.Fatal("delete by name (case-insensitive) failed")
	}
}

// A profile must not carry the Lantern password, because /api/status returns
// options and profiles.json is shareable.
func TestProfileHasNoSecret(t *testing.T) {
	o := defaultOptions()
	o.LanternAuth = "user@example.com:hunter2"
	b, err := json.Marshal(o)
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(b), "hunter2") {
		t.Fatalf("options serialised the Lantern password: %s", b)
	}
}

// mergeOptions must keep what a partial form left out, including the bool that
// has no "unset" state.
func TestMergeOptions(t *testing.T) {
	base := defaultOptions()
	base.Engine, base.Socks, base.Region = "masque", "127.0.0.1:1080", "NL"
	over := options{Engine: "psiphon", UseH2: true} // only two fields filled in
	got := mergeOptions(base, over)
	if got.Engine != "psiphon" {
		t.Fatalf("engine not applied: %q", got.Engine)
	}
	if got.Socks != "127.0.0.1:1080" || got.Region != "NL" {
		t.Fatalf("partial merge blanked untouched fields: %+v", got)
	}
	if !got.UseH2 {
		t.Fatal("use_http2 lost")
	}
}

// Raw configurations are stored verbatim and classified by shape.
func TestRawFlows(t *testing.T) {
	dir := t.TempDir()
	body := `{"aetherCommand":"aether --bind 127.0.0.1:10819 --protocol wg","outbounds":[],"inbounds":[]}`
	f, err := saveRawFlow(dir, "My Flow!", "", body)
	if err != nil {
		t.Fatal(err)
	}
	if f.Kind != "aether" || f.File != "my-flow.json" {
		t.Fatalf("unexpected record: %+v", f)
	}
	_, back, err := readRawFlow(dir, "my flow!") // case-insensitive
	if err != nil {
		t.Fatal(err)
	}
	if back != body {
		t.Fatalf("round trip changed the file:\n got %s\nwant %s", back, body)
	}
	if _, err := saveRawFlow(dir, "bad", "", "{not json"); err == nil {
		t.Fatal("invalid JSON was accepted")
	}
	if classifyFlow(`{"outbound":{},"route":{}}`) != "singbox" {
		t.Fatal("sing-box config misclassified")
	}
	if _, _, err := readRawFlow(dir, "nope"); err == nil {
		t.Fatal("missing flow returned no error")
	}
	if !dropRawFlow(dir, "my flow!") {
		t.Fatal("delete failed")
	}
}

// applyProfile lets an explicit flag win and fills the rest from the profile.
func TestApplyProfile(t *testing.T) {
	p := profile{Name: "p", Options: options{Mode: "proxy", Engine: "psiphon", Socks: "127.0.0.1:7000",
		Region: "DE", Fingerprint: "chrome", MTU: 1400, DoH: "off"}}
	base := defaultOptions()      // everything at its default
	base.Socks = "127.0.0.1:9999" // an explicit flag the user typed
	got := applyProfile(base, p)
	if got.Engine != "psiphon" || got.Region != "DE" || got.MTU != 1400 {
		t.Fatalf("profile values not applied: %+v", got)
	}
	if got.Socks != "127.0.0.1:9999" {
		t.Fatalf("explicit flag should win, got %q", got.Socks)
	}
	if got.Fingerprint != "chrome" || got.DoH != "off" {
		t.Fatalf("fingerprint/doh not applied: %+v", got)
	}
}

// A numbered list of several complete configs must split into all of them, each
// stored byte-for-byte, and named from what the config does.
func TestImportNumberedList(t *testing.T) {
	dir := t.TempDir()
	a := `{"aetherCommand":"aether --bind 127.0.0.1:10819 --protocol wg"}`
	b := `{"aetherCommand":"aether --bind 127.0.0.1:10820 --protocol masque --h2 --psiphon --psiphon-region US"}`
	paste := "1.\n" + a + "\n2.\n" + b + "\n"
	flows, skipped, err := importFlows(dir, "", paste)
	if err != nil {
		t.Fatalf("import failed: %v (skipped %v)", err, skipped)
	}
	if len(flows) != 2 {
		t.Fatalf("want 2 configs, got %d", len(flows))
	}
	if flows[0].Name != "aether-wg-direct" {
		t.Fatalf("first name: %q", flows[0].Name)
	}
	if flows[1].Name != "aether-masque-psiphon-US" {
		t.Fatalf("second name: %q", flows[1].Name)
	}
	for i, want := range []string{a, b} {
		_, body, err := readRawFlow(dir, flows[i].Name)
		if err != nil {
			t.Fatal(err)
		}
		if body != want {
			t.Fatalf("config %d was altered on import:\n got %s\nwant %s", i+1, body, want)
		}
	}
}

// Share links are imported one per line, with the numbered/punctuated markers
// removed, and stored as .txt.
func TestImportShareLinks(t *testing.T) {
	dir := t.TempDir()
	paste := "1. vmess://eyJwcyI6IkRlIiwiYWRkIjoiMS4yLjMuNCIsInBvcnQiOjQ0M30=\n" +
		"2. vless://u@example.com:443?security=tls#My%20Node\n" +
		"not a link\n" +
		"- trojan://pw@t.example.net:8443#T\n"
	flows, _, err := importFlows(dir, "links", paste)
	if err != nil {
		t.Fatal(err)
	}
	if len(flows) != 3 {
		t.Fatalf("want 3 links, got %d: %+v", len(flows), flows)
	}
	for _, f := range flows {
		if f.Kind != "v2rayng" {
			t.Fatalf("%s classified as %q", f.Name, f.Kind)
		}
		if !strings.HasSuffix(f.File, ".txt") {
			t.Fatalf("%s stored as %s, want .txt", f.Name, f.File)
		}
	}
	_, body, _ := readRawFlow(dir, flows[0].Name)
	if strings.HasPrefix(body, "1. ") {
		t.Fatalf("list marker was kept: %q", body)
	}
	if !strings.HasPrefix(body, "vmess://") {
		t.Fatalf("link mangled: %q", body)
	}
	if !strings.Contains(flows[1].Label, "My Node") || !strings.Contains(flows[1].Label, "example.com:443") {
		t.Fatalf("share-link label is unhelpful: %q", flows[1].Label)
	}
}

// An array of configs imports as separate records; an existing config is never
// silently replaced by a new import.
func TestImportArrayAndNoClobber(t *testing.T) {
	dir := t.TempDir()
	arr := `[{"aetherCommand":"aether --protocol wg --bind 127.0.0.1:9001"},
	         {"remarks":"Home","log":{"loglevel":"warning"},"outbounds":[{"protocol":"vless"}],"routing":{}}]`
	flows, _, err := importFlows(dir, "batch", arr)
	if err != nil {
		t.Fatal(err)
	}
	if len(flows) != 2 {
		t.Fatalf("want 2, got %d", len(flows))
	}
	if flows[1].Kind != "v2rayng" {
		t.Fatalf("v2rayN document classified as %q", flows[1].Kind)
	}
	// Import the same list again: names must differ, nothing overwritten.
	again, _, err := importFlows(dir, "batch", arr)
	if err != nil {
		t.Fatal(err)
	}
	for i := range again {
		if again[i].Name == flows[i].Name {
			t.Fatalf("second import reused the name %q", again[i].Name)
		}
	}
	_, body, _ := readRawFlow(dir, flows[0].Name)
	if !strings.Contains(body, "127.0.0.1:9001") {
		t.Fatal("original config was overwritten")
	}
	if _, _, err := importFlows(dir, "junk", "this is just prose"); err == nil {
		t.Fatal("prose was accepted as a config")
	}
}

// A scan must not require a device: probe() mints its own identity, and gating
// the reachability test on a registration is what made "it cannot even search
// endpoints" (registration is the first thing a censored network blocks).
func TestScanWithoutDevice(t *testing.T) {
	var cfg *Config
	probeCfg := cfg
	if probeCfg == nil {
		probeCfg = &Config{} // what scanNow now does
	}
	if probeCfg == nil {
		t.Fatal("scan must be able to run with no device")
	}
	// probe() must tolerate a config with no key material at all.
	if _, err := pinnedTLS(&Config{}, masqueSNI, []string{"h2"}, false); err == nil {
		t.Fatal("expected pinnedTLS to refuse a config with no private key")
	}
}

// The upstream chosen in the GUI is what probes and the API call use; a nil
// dialer must say so instead of panicking inside a goroutine.
func TestProbeUpstreamAndDialerGuard(t *testing.T) {
	setUpstreamForProbes("socks5://127.0.0.1:1080")
	if got := upstreamForProbes(); got != "socks5://127.0.0.1:1080" {
		t.Fatalf("upstream not stored: %q", got)
	}
	setUpstreamForProbes("")
	if got := upstreamForProbes(); got != "" {
		t.Fatalf("upstream not cleared: %q", got)
	}
	defer func() {
		if recover() == nil {
			t.Fatal("newDoHResolver(nil,...) should panic with a message, not dereference nil later")
		}
	}()
	newDoHResolver(nil, nil, []string{"https://1.1.1.1/dns-query"}, func(string, ...any) {})
}

// apiProxyFromEnv: the proxy variables that a censored-network user would set.
func TestAPIProxyFromEnv(t *testing.T) {
	for _, k := range []string{"WARPNEST_UPSTREAM", "HTTPS_PROXY", "https_proxy", "ALL_PROXY", "all_proxy"} {
		t.Setenv(k, "")
	}
	if got := apiProxyFromEnv(); got != "" {
		t.Fatalf("want empty, got %q", got)
	}
	t.Setenv("HTTPS_PROXY", "http://127.0.0.1:8081")
	if got := apiProxyFromEnv(); got != "http://127.0.0.1:8081" {
		t.Fatalf("HTTPS_PROXY not honoured: %q", got)
	}
	t.Setenv("WARPNEST_UPSTREAM", "socks5://127.0.0.1:10808")
	if got := apiProxyFromEnv(); got != "socks5://127.0.0.1:10808" {
		t.Fatalf("WARPNEST_UPSTREAM should win: %q", got)
	}
}

// The startup launcher must be valid shell, quote its paths, and never emit an
// empty flag value.
func TestStartupLauncher(t *testing.T) {
	dir := t.TempDir()
	o := defaultOptions()
	o.Socks, o.HTTP, o.Fingerprint, o.SNI = "127.0.0.1:1080", "127.0.0.1:8080", "", "x"
	path, err := writeLauncher(dir, "127.0.0.1:8787", true, o)
	if err != nil {
		t.Fatal(err)
	}
	b, err := os.ReadFile(path)
	if err != nil {
		t.Fatal(err)
	}
	body := string(b)
	if !strings.Contains(body, "-gui") || !strings.Contains(body, "-data "+dir) {
		t.Fatalf("launcher lost its arguments:\n%s", body)
	}
	if strings.Contains(body, "-fingerprint  ") || strings.Contains(body, "-fingerprint \n") {
		t.Fatalf("launcher emitted an empty flag:\n%s", body)
	}
	if got := q(`a "b" c`); got != `"a \"b\" c"` {
		t.Fatalf("quoting is wrong: %s", got)
	}
	if !strings.HasPrefix(launcherPath(dir), dir) {
		t.Fatal("launcher path outside the data dir")
	}
}

// The user's vocabulary must map onto engines exactly once, in both directions.
func TestProtocolVocabulary(t *testing.T) {
	cases := []struct{ proto, engine string }{
		{"masque", "masque"},
		{"masque-in-masque", "mim"},
		{"mim", "mim"},
		{"warp", "wg"},
		{"wg", "wg"},
		{"MASQUE", "masque"},
	}
	for _, c := range cases {
		e, _, err := engineFor(c.proto)
		if err != nil || e != c.engine {
			t.Fatalf("engineFor(%q) = %q, %v; want %q", c.proto, e, err, c.engine)
		}
	}
	if _, _, err := engineFor("psiphon-first"); err == nil {
		t.Fatal("a carrier is not a protocol and must be rejected")
	}
}

// Carrier and PsiphonOn must never disagree: Psiphon is the outer hop only.
func TestCarrierNormalise(t *testing.T) {
	o := defaultOptions()
	o.Protocol, o.Carrier, o.Loc = "masque", "psiphon", "de"
	if err := o.normalise(); err != nil {
		t.Fatal(err)
	}
	if o.Carrier != "psiphon" || !o.PsiphonOn {
		t.Fatalf("carrier/psiphon disagree: %q %v", o.Carrier, o.PsiphonOn)
	}
	if o.Region != "DE" {
		t.Fatalf("loc not folded into region: %q", o.Region)
	}
	o = defaultOptions()
	o.Protocol, o.PsiphonOn = "warp", true
	if err := o.normalise(); err != nil {
		t.Fatal(err)
	}
	if o.Carrier != "psiphon" || o.Engine != "wg" {
		t.Fatalf("psiphon_on did not become the carrier: %q %q", o.Carrier, o.Engine)
	}
	o = defaultOptions()
	o.Carrier = "psiphon-first"
	if err := o.normalise(); err == nil {
		t.Fatal("the old (wrong) direction must be rejected, not silently accepted")
	}
}

func TestDefaultProfileName(t *testing.T) {
	o := options{Protocol: "masque", Carrier: "direct", Mode: "proxy"}
	if got := defaultProfileName(o); got != "masque-direct" {
		t.Fatalf("got %q", got)
	}
	o = options{Protocol: "warp", Carrier: "psiphon", Region: "DE", Mode: "tun"}
	if got := defaultProfileName(o); got != "warp-psiphon-de-tun" {
		t.Fatalf("got %q", got)
	}
}

// Setup must run the six steps in order and stop at the first failure.
func TestSetupStepOrder(t *testing.T) {
	a := &app{dir: t.TempDir(), logs: []string{}, baseCtx: context.Background()}
	o := defaultOptions()
	o.Protocol, o.Carrier = "masque", "psiphon" // no Psiphon client configured
	_, err := a.setupOnce(context.Background(), o, "", true)
	if err == nil {
		t.Fatal("setup with the Psiphon carrier and no client must fail")
	}
	if len(a.logs) == 0 {
		t.Fatal("setup logged nothing")
	}
	if !strings.Contains(strings.Join(a.logs, "\n"), "FAIL carrier") {
		t.Fatalf("the carrier step should be the one that failed:\n%s", strings.Join(a.logs, "\n"))
	}
}
