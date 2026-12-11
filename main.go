// Warpnest: WARP, MS-SSTP and other engines (GUI + local proxy + TUN).
//
// It generates a WARP device key, finds a reachable Cloudflare MASQUE endpoint,
// validates that the endpoint actually carries traffic, then either exposes a
// local SOCKS5/HTTP proxy or creates a TUN adapter on Windows. Everything is
// carried in MASQUE CONNECT-IP (RFC 9484) to Cloudflare's WARP edge.
//
// SETUP (once, in an empty directory):
//
//	mkdir warpnest && cd warpnest
//	go mod init warpnest
//	go get github.com/Diniboy1123/connect-ip-go@v0.0.0-20260613064811-66cba32d7d33 \
//	       github.com/quic-go/quic-go@v0.60.0 \
//	       github.com/yosida95/uritemplate/v3 \
//	       github.com/refraction-networking/utls@v1.7.3 \
//	       golang.org/x/crypto@v0.53.0 \
//	       golang.org/x/net@v0.56.0 \
//	       gvisor.dev/gvisor@v0.0.0-20250503011706-39ed1f5ac29c \
//	       golang.zx2c4.com/wireguard@v0.0.0-20261024220952-b3bc704ef0ee
//	go mod tidy               # fills go.sum and any transitive requirements
//	go run .            # opens the GUI
//
// USAGE:
//
//	go run . -register            # mint a device, write config.json
//	go run . -scan                # probe the embedded endpoint pool
//	go run . -validate            # prove the endpoint carries traffic
//	go run . -proxy               # SOCKS5 + HTTP on 127.0.0.1
//	go run . -tun   (root/Admin)  # real TUN adapter
//	go run . -gui                 # browser GUI (default)
//
// ENGINES (the -engine flag, or the Engine card in the GUI):
//
//	masque        WARP over MASQUE CONNECT-IP, HTTP/3 or HTTP/2   (default)
//	mim           MASQUE inside MASQUE: a second WARP exit
//	wg            WARP over WireGuard, userspace, no adapter needed
//	psiphon       Psiphon is the exit; MASQUE carries its own connection (none
//	              of your traffic goes through the WARP stack on this engine)
//	psiphon-rev   MASQUE first, the Psiphon client runs inside it
//
//	go run . -register-wg          # key for -engine wg
//	go run . -register-secondary   # inner identity for -engine mim
//	go run . -proxy -engine mim
//	go run . -proxy -upstream socks5://127.0.0.1:9050
//	go run . -proxy -engine psiphon -psiphon ./psiphon -h2
//
// Aether is Rust and cannot be linked into a Go binary, so what is borrowed
// here is its design, not its code: the engine modes above, data-plane
// validation before the proxy opens, ClientHello fragmentation, and walking
// away from an endpoint whose tunnel keeps dying. Psiphon is a separate Go
// program (psiphon-tunnel-core, GPLv3); you point this at its binary and it
// uses the SOCKS port it opens, so no GPL code ends up in this file.
//
// Windows: put wintun.dll next to the binary for -tun (https://www.wintun.net/).
package main

import (
	"archive/tar"
	"archive/zip"
	"bufio"
	"bytes"
	"compress/gzip"
	"compress/zlib"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/base64"
	"encoding/binary"
	"encoding/hex"
	"encoding/json"
	"encoding/pem"
	"errors"
	"flag"
	"fmt"
	utls "github.com/refraction-networking/utls"
	"io"
	"log"
	"math/big"
	"net"
	"net/http"
	"net/netip"
	"net/url"
	"os"
	"os/exec"
	"os/signal"
	"path"
	"path/filepath"
	"runtime"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"syscall"
	"time"
	"unicode/utf8"

	connectip "github.com/Diniboy1123/connect-ip-go"
	"github.com/quic-go/quic-go"
	"github.com/quic-go/quic-go/http3"
	"github.com/yosida95/uritemplate/v3"
	"golang.org/x/crypto/curve25519"
	"golang.org/x/net/http2"
	wgconn "golang.zx2c4.com/wireguard/conn"
	wgdevice "golang.zx2c4.com/wireguard/device"
	wgtun "golang.zx2c4.com/wireguard/tun"
	"golang.zx2c4.com/wireguard/tun/netstack"
)

// ----------------------------------------------------------------- constants

const (
	apiHost       = "https://api.cloudflareclient.com"
	apiVersion    = "v0a4471"
	clientVersion = "a-6.35-4471"
	userAgent     = "WARP for Android"

	masqueSNI  = "consumer-masque.cloudflareclient.com"
	zeroTrustS = "zt-masque.cloudflareclient.com"
	connectURI = "https://cloudflareaccess.com"

	defaultH2V4 = "162.159.198.2"

	// WARP's WireGuard peer: the key every WARP client's config carries for
	// the public endpoints. -register-wg pins the one the API hands back.
	warpWGPeer = "bmXOC+F1FxEMF9dyiK2H5/1SUtzH0JuVo51h2wPfgyo="
	// warpWGV4 is the consumer WireGuard endpoint. The MASQUE edges
	// (162.159.198.x/199.x) are CONNECT-IP only and never complete a WireGuard
	// handshake, so they must not be the default for -engine wg.
	warpWGV4    = "162.159.192.1"
	defaultH2V6 = "2606:4700:103::2"
)

// Only 443 is in the scan pool. The other documented ports answer TLS but
// rejected CONNECT-IP in testing, and including them just made the scan
// slower and the "best" pick worse.
var edgePorts = []int{443}

// ------------------------------------------------------------------- config

// Config is the on-disk device identity. It is byte-compatible with the
// config.json that usque writes, so either tool can use the same device.
type Config struct {
	PrivateKey     string `json:"private_key"`
	EndpointV4     string `json:"endpoint_v4"`
	EndpointV6     string `json:"endpoint_v6"`
	EndpointH2V4   string `json:"endpoint_h2_v4"`
	EndpointH2V6   string `json:"endpoint_h2_v6"`
	EndpointPubKey string `json:"endpoint_pub_key"`
	ID             string `json:"id"`
	AccessToken    string `json:"access_token"`
	IPv4           string `json:"ipv4"`
	IPv6           string `json:"ipv6"`
	Token          string `json:"token,omitempty"`

	// PlainDNS is not part of the config file. It carries the resolver the
	// link itself handed out (SSTP/IPCP does exactly that), which the stack
	// then uses for plain UDP/53 over the tunnel.
	PlainDNS []string `json:"-"`

	// WireGuard identity (engine "wg"), minted separately from the MASQUE
	// device in config.json: same registration API, different key type.
	// Secondary is the identity for the inner hop of MASQUE-in-MASQUE. The
	// edge will not accept two CONNECT-IP sessions from one device, so the
	// inner tunnel enrolls its own.
	Secondary *Config `json:"secondary,omitempty"`

	WGPrivate    string `json:"wg_private_key,omitempty"`
	WGPublic     string `json:"wg_public_key,omitempty"`
	WGPeerPublic string `json:"wg_peer_public_key,omitempty"`
	// The addresses this WireGuard identity was given. Empty on old configs;
	// bringUp then falls back to the MASQUE device's addresses.
	WGIPv4 string `json:"wg_ipv4,omitempty"`
	WGIPv6 string `json:"wg_ipv6,omitempty"`
}

func loadConfig(dir string) (*Config, error) {
	b, err := os.ReadFile(filepath.Join(dir, "config.json"))
	if err != nil {
		// -register-wg with no MASQUE device writes only wireguard.json. That
		// file was ignored unless a valid config.json also existed, so the key
		// "disappeared" right after being created. Return a WG-only config;
		// engine wg works from it, and anything needing MASQUE says so plainly.
		if wgOnly, werr := loadWGOnly(dir); werr == nil {
			return wgOnly, nil
		}
		return nil, err
	}
	var c Config
	if err := json.Unmarshal(b, &c); err != nil {
		return nil, err
	}
	if c.PrivateKey == "" {
		return nil, errors.New("config.json has no private_key (empty or truncated file): run with -register")
	}
	// A WireGuard-generated key is Curve25519, not P-256: it can never be
	// enrolled for MASQUE, so a config holding one is not a usable device.
	if _, err := parsePrivateKey(c.PrivateKey); err != nil {
		return nil, fmt.Errorf("config private_key is not a MASQUE (P-256) key: %w", err)
	}
	// The WireGuard identity lives in its own file. It was written but never
	// read back, so a key generated by -register-wg could only ever be used by
	// the very process that created it; -engine wg always said "no key" after a
	// restart. Merge it in here.
	if wb, werr := os.ReadFile(filepath.Join(dir, "wireguard.json")); werr == nil {
		var w struct {
			Private string `json:"private_key"`
			Public  string `json:"public_key"`
			// "peer" is what -register-wg writes; peer_public_key is what an
			// older config.json holds. Both are accepted, so the API-supplied
			// peer key is no longer dropped on restart.
			Peer  string `json:"peer_public_key"`
			Peer2 string `json:"peer"`
			V4    string `json:"ipv4"`
			V6    string `json:"ipv6"`
		}
		if json.Unmarshal(wb, &w) == nil && w.Private != "" {
			// Prefer config.json when it already has a WG key: the side file
			// used to win unconditionally, so a newer -register-wg was ignored.
			if c.WGPrivate == "" {
				c.WGPrivate, c.WGPublic = w.Private, w.Public
			}
			if c.WGPeerPublic == "" {
				c.WGPeerPublic = w.Peer
				if c.WGPeerPublic == "" {
					c.WGPeerPublic = w.Peer2
				}
			}
			if c.WGIPv4 == "" {
				c.WGIPv4 = w.V4
			}
			if c.WGIPv6 == "" {
				c.WGIPv6 = w.V6
			}
		}
	}
	return &c, nil
}

// saveWGOnly keeps a WireGuard identity usable when no MASQUE identity exists
// yet. config.json is intentionally reserved for the P-256 MASQUE identity;
// a Curve25519 private key in Config.PrivateKey makes loadConfig reject the
// file on the next process start.
func saveWGOnly(dir string, c *Config) error {
	if c == nil || c.WGPrivate == "" {
		return errors.New("cannot save an empty WireGuard identity")
	}
	body, err := json.MarshalIndent(map[string]string{
		"id":          c.ID,
		"token":       c.Token,
		"private_key": c.WGPrivate,
		"public_key":  c.WGPublic,
		"peer":        c.WGPeerPublic,
		"ipv4":        c.WGIPv4,
		"ipv6":        c.WGIPv6,
		"endpoint_v4": c.EndpointV4,
	}, "", "  ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	final := filepath.Join(dir, "wireguard.json")
	tmp, err := os.CreateTemp(dir, "wireguard-*.json")
	if err != nil {
		return err
	}
	name := tmp.Name()
	defer os.Remove(name)
	if _, err := tmp.Write(append(body, '\n')); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Chmod(name, 0o600); err != nil {
		return err
	}
	return os.Rename(name, final)
}

// errIdentityRejected marks the only two signals that mean "the device itself
// is gone": the edge refusing the enrolled key with 403, and CONNECT-IP
// answering 400. Everything else — a timeout, a blocked UDP port, an edge that
// is merely down — is a bad minute on the network.
var errIdentityRejected = errors.New("the edge rejected this identity")

// identityDead classifies a failure by its *sentinel*, not by looking for "400"
// in the text. The substring version matched the string "2400:cb00::" and the
// text "1400ms", so a good device could be declared dead and silently replaced
// by a new registration.
func identityDead(reason string) bool {
	return reason != "" && strings.Contains(reason, errIdentityRejected.Error())
}

// errIsBadRequest is the narrow check for a literal HTTP 400. The old substring
// match also fired on "2400:cb00::" and "1400ms"; this only accepts the shape
// the edge actually produces ("HTTP 400", ": 400 ", "status 400").
func errIsBadRequest(err error) bool {
	if err == nil {
		return false
	}
	e := err.Error()
	for _, m := range []string{"HTTP 400", ": 400 ", ": 400:", " 400 ", "status 400", "400 Bad Request"} {
		if strings.Contains(e, m) {
			return true
		}
	}
	return false
}

// saveConfig writes atomically: a temp file in the same directory, then a
// rename. A crash mid-write used to leave a truncated config.json, which then
// looked exactly like "no device".
// loadWGOnly reads wireguard.json on its own, for a machine that has a
// WireGuard identity but no MASQUE device.
func loadWGOnly(dir string) (*Config, error) {
	b, err := os.ReadFile(filepath.Join(dir, "wireguard.json"))
	if err != nil {
		return nil, err
	}
	var w struct {
		ID       string `json:"id"`
		Token    string `json:"token"`
		Private  string `json:"private_key"`
		Public   string `json:"public_key"`
		Peer     string `json:"peer"`
		Peer2    string `json:"peer_public_key"`
		V4       string `json:"ipv4"`
		V6       string `json:"ipv6"`
		Endpoint string `json:"endpoint_v4"`
	}
	if err := json.Unmarshal(b, &w); err != nil {
		return nil, err
	}
	if w.Private == "" {
		return nil, errors.New("wireguard.json has no private_key")
	}
	peer := w.Peer
	if peer == "" {
		peer = w.Peer2
	}
	if peer == "" {
		peer = warpWGPeer
	}
	endpoint := w.Endpoint
	if endpoint == "" {
		endpoint = defaultH2V4
	}
	return &Config{ID: w.ID, Token: w.Token, WGPrivate: w.Private, WGPublic: w.Public, WGPeerPublic: peer,
		WGIPv4: w.V4, WGIPv6: w.V6, EndpointV4: endpoint, EndpointH2V4: defaultH2V4}, nil
}

func saveConfig(dir string, c *Config) error {
	b, err := json.MarshalIndent(c, "", "  ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return err
	}
	final := filepath.Join(dir, "config.json")
	tmp, err := os.CreateTemp(dir, "config-*.json")
	if err != nil {
		return err
	}
	name := tmp.Name()
	defer os.Remove(name)
	if _, err := tmp.Write(append(b, '\n')); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Sync(); err != nil {
		tmp.Close()
		return err
	}
	if err := tmp.Close(); err != nil {
		return err
	}
	if err := os.Chmod(name, 0o600); err != nil {
		return err
	}
	return os.Rename(name, final)
}

func dataDir(override string) string {
	if override != "" {
		return override
	}
	if runtime.GOOS == "windows" {
		if a := os.Getenv("APPDATA"); a != "" {
			return filepath.Join(a, "warpnest")
		}
	}
	h, err := os.UserHomeDir()
	if err != nil {
		return "."
	}
	return filepath.Join(h, ".warpnest")
}

// ------------------------------------------------------- key + registration

type identity struct {
	priv *ecdsa.PrivateKey
	sec1 []byte
	spki []byte
}

func generateIdentity() (*identity, error) {
	priv, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, err
	}
	sec1, err := x509.MarshalECPrivateKey(priv)
	if err != nil {
		return nil, err
	}
	spki, err := x509.MarshalPKIXPublicKey(&priv.PublicKey)
	if err != nil {
		return nil, err
	}
	return &identity{priv: priv, sec1: sec1, spki: spki}, nil
}

func parsePrivateKey(b64 string) (*ecdsa.PrivateKey, error) {
	der, err := base64.StdEncoding.DecodeString(strings.TrimSpace(b64))
	if err != nil {
		return nil, fmt.Errorf("private_key is not base64: %w", err)
	}
	if k, err := x509.ParseECPrivateKey(der); err == nil {
		return k, nil
	}
	k, err := x509.ParsePKCS8PrivateKey(der)
	if err != nil {
		return nil, errors.New("private_key is neither SEC1 nor PKCS#8 DER")
	}
	ec, ok := k.(*ecdsa.PrivateKey)
	if !ok {
		return nil, errors.New("private_key is not ECDSA")
	}
	return ec, nil
}

func parsePEMPublicKey(pemOrB64 string) (*ecdsa.PublicKey, error) {
	var der []byte
	if blk, _ := pem.Decode([]byte(pemOrB64)); blk != nil {
		der = blk.Bytes
	} else {
		b, err := base64.StdEncoding.DecodeString(strings.TrimSpace(pemOrB64))
		if err != nil {
			return nil, errors.New("endpoint key is neither PEM nor base64 DER")
		}
		der = b
	}
	pub, err := x509.ParsePKIXPublicKey(der)
	if err != nil {
		return nil, err
	}
	ec, ok := pub.(*ecdsa.PublicKey)
	if !ok {
		return nil, errors.New("endpoint key is not ECDSA")
	}
	return ec, nil
}

type apiPeer struct {
	PublicKey string `json:"public_key"`
	Endpoint  struct {
		V4    string `json:"v4"`
		V6    string `json:"v6"`
		Host  string `json:"host"`
		Ports []int  `json:"ports"`
	} `json:"endpoint"`
}

type apiAnswer struct {
	ID         string `json:"id"`
	Name       string `json:"name"`
	KeyType    string `json:"key_type"`
	TunnelType string `json:"tunnel_type"`
	Token      string `json:"token"`
	Account    struct {
		WarpPlus bool `json:"warp_plus"`
	} `json:"account"`
	Config struct {
		ClientID  string    `json:"client_id"`
		Peers     []apiPeer `json:"peers"`
		Interface struct {
			Addresses struct {
				V4 string `json:"v4"`
				V6 string `json:"v6"`
			} `json:"addresses"`
		} `json:"interface"`
	} `json:"config"`
}

// register runs the two-step WARP registration:
//
//	POST /reg          a throwaway curve25519 key, so the API hands out id+token
//	PATCH /reg/{id}    a locally generated P-256 SPKI, which flips tunnel_type
//	                   to "masque" and returns the edge address + pinned key
//
// No account, no login. The private half of the P-256 key never leaves us.
func register(ctx context.Context, name, model, locale, jwt string) (*Config, error) {
	throwaway := make([]byte, 32)
	if _, err := rand.Read(throwaway); err != nil {
		return nil, err
	}
	serial := make([]byte, 8)
	if _, err := rand.Read(serial); err != nil {
		return nil, err
	}

	body := map[string]any{
		"key":           base64.StdEncoding.EncodeToString(throwaway),
		"install_id":    "",
		"fcm_token":     "",
		"tos":           time.Now().Format("2006-01-02T15:04:05.000-07:00"),
		"model":         model,
		"serial_number": hex.EncodeToString(serial),
		"os_version":    "",
		"key_type":      "curve25519",
		"tunnel_type":   "wireguard",
		"locale":        locale,
	}
	reg, err := apiCall(ctx, http.MethodPost, apiHost+"/"+apiVersion+"/reg", "", jwt, body)
	if err != nil {
		return nil, fmt.Errorf("POST /reg: %w", err)
	}
	if reg.ID == "" || reg.Token == "" {
		return nil, errors.New("POST /reg returned no id/token")
	}

	ident, err := generateIdentity()
	if err != nil {
		return nil, err
	}
	patch := map[string]any{
		"key":         base64.StdEncoding.EncodeToString(ident.spki),
		"key_type":    "secp256r1",
		"tunnel_type": "masque",
	}
	if name != "" {
		patch["name"] = name
	}
	upd, err := apiCall(ctx, http.MethodPatch, apiHost+"/"+apiVersion+"/reg/"+reg.ID, reg.Token, jwt, patch)
	if err != nil {
		return nil, fmt.Errorf("PATCH /reg/%s: %w", reg.ID, err)
	}
	if upd.TunnelType != "masque" {
		return nil, fmt.Errorf("API kept tunnel_type %q (enrollment refused)", upd.TunnelType)
	}
	if len(upd.Config.Peers) == 0 {
		return nil, errors.New("answer carries no peers[0]: nothing to pin")
	}
	peer := upd.Config.Peers[0]

	return &Config{
		PrivateKey:     base64.StdEncoding.EncodeToString(ident.sec1),
		EndpointV4:     hostOnly(peer.Endpoint.V4),
		EndpointV6:     hostOnly(peer.Endpoint.V6),
		EndpointH2V4:   defaultH2V4,
		EndpointH2V6:   defaultH2V6,
		EndpointPubKey: peer.PublicKey,
		ID:             upd.ID,
		AccessToken:    reg.Token,
		IPv4:           upd.Config.Interface.Addresses.V4,
		IPv6:           upd.Config.Interface.Addresses.V6,
	}, nil
}

func firstNonEmpty(v ...string) string {
	for _, x := range v {
		if strings.TrimSpace(x) != "" {
			return x
		}
	}
	return ""
}

func hostOnly(s string) string {
	s = strings.TrimPrefix(s, "[")
	if i := strings.Index(s, "]"); i >= 0 {
		return s[:i]
	}
	if h, _, err := net.SplitHostPort(s); err == nil {
		return h
	}
	return strings.TrimSuffix(s, ":0")
}

// apiProxyFromEnv honours the usual proxy variables, so a machine that can only
// reach the internet through a local proxy can still register.
func apiProxyFromEnv() string {
	for _, k := range []string{"WARPNEST_UPSTREAM", "HTTPS_PROXY", "https_proxy", "ALL_PROXY", "all_proxy"} {
		if v := strings.TrimSpace(os.Getenv(k)); v != "" {
			return v
		}
	}
	return ""
}

func apiCall(ctx context.Context, method, u, bearer, jwt string, body any) (*apiAnswer, error) {
	buf, err := json.Marshal(body)
	if err != nil {
		return nil, err
	}
	req, err := http.NewRequestWithContext(ctx, method, u, strings.NewReader(string(buf)))
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", userAgent)
	req.Header.Set("CF-Client-Version", clientVersion)
	req.Header.Set("Content-Type", "application/json; charset=UTF-8")
	if bearer != "" {
		req.Header.Set("Authorization", "Bearer "+bearer)
	}
	if jwt != "" {
		req.Header.Set("CF-Access-Jwt-Assertion", jwt)
	}
	hc := &http.Client{Timeout: 25 * time.Second}
	// api.cloudflareclient.com is unreachable behind some filters. If the user
	// has a working proxy (the bundled Aether flow, a local SOCKS, anything),
	// route the registration through it instead of failing with a bare timeout.
	if up := firstNonEmpty(apiProxyFromEnv(), upstreamForProbes()); up != "" {
		hc.Transport = &http.Transport{
			DialContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
				return dialUpstream(ctx, up, addr)
			},
			TLSHandshakeTimeout: 15 * time.Second,
		}
	}
	resp, err := hc.Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	raw, err := io.ReadAll(resp.Body)
	if err != nil {
		return nil, err
	}
	if resp.StatusCode != http.StatusOK {
		msg := strings.TrimSpace(string(raw))
		if resp.StatusCode == http.StatusTooManyRequests {
			msg += " — rate limited; wait before registering again"
		}
		return nil, fmt.Errorf("HTTP %d: %s", resp.StatusCode, msg)
	}
	var out apiAnswer
	if err := json.Unmarshal(raw, &out); err != nil {
		return nil, err
	}
	return &out, nil
}

// -------------------------------------------------------------------- setup
//
// The whole first run, in one place and in the user's order:
//
//   1. load the key, or generate one if none exists   (once, ever)
//   2. protocol       masque | masque-in-masque | warp
//   3. Psiphon?       no  -> straight to Cloudflare
//                     yes -> MASQUE/WARP carried through Psiphon (never the reverse)
//   4. search         probe the endpoint pool and take the best one
//   5. validate       open a tunnel and prove it carries traffic
//   6. save           write that as a profile, so every later run just loads it
//
// Step 4 ("search") is the one the app did not actually perform: Start used the
// endpoint from the last scan, or the default, and only fell back to "try the
// next one" after a failure. Here the pool is probed, filtered by the device's
// pin, and the fastest usable edge is chosen *before* anything is started.

type setupResult struct {
	Profile  string       `json:"profile"`
	Steps    []doctorLine `json:"steps"`
	Device   string       `json:"device"`
	Protocol string       `json:"protocol"`
	Carrier  string       `json:"carrier"`
	Endpoint string       `json:"endpoint"`
	Options  options      `json:"options"`
	Saved    bool         `json:"saved"`
	OK       bool         `json:"ok"`
}

// setupOnce runs steps 1-6. logf receives every step so the GUI can stream it.
func (a *app) setupOnce(ctx context.Context, in options, profileName string, doSave bool) (setupResult, error) {
	res := setupResult{Protocol: in.Protocol, Carrier: in.Carrier}
	var fail error
	step := func(name string, ok bool, format string, args ...any) bool {
		msg := fmt.Sprintf(format, args...)
		res.Steps = append(res.Steps, doctorLine{Step: name, OK: ok, Msg: msg})
		a.logf("  %s %-9s %s", map[bool]string{true: "ok  ", false: "FAIL"}[ok], name, msg)
		return ok
	}

	if err := in.normalise(); err != nil {
		step("protocol", false, "%v", err)
		return res, err
	}
	// Registration is the first network operation in setup. Apply the same
	// upstream before minting a key; previously only the later endpoint scan
	// used the GUI's proxy setting.
	setUpstreamForProbes(in.Upstream)
	if in.Carrier == "psiphon" && in.Psiphon == "" {
		step("carrier", false, "Psiphon was chosen but no Psiphon client is configured (-psiphon <path>, or the field in the GUI)")
		return res, errors.New("psiphon carrier needs a Psiphon client")
	}

	// ---- 1. the key: reuse it, or make one now ----
	a.mu.Lock()
	cfg := a.cfg
	a.mu.Unlock()
	// Which key does this protocol need? masque/mim need the MASQUE key, warp
	// needs the WireGuard one, and they are different keys on the same device.
	needWG := in.Engine == "wg"
	haveMASQUE := cfg != nil && cfg.PrivateKey != ""
	haveWG := cfg != nil && cfg.WGPrivate != ""
	if needWG && !haveWG {
		step("key", true, "no WireGuard key yet: generating one (the existing MASQUE key is kept)")
		nw, _, err := registerWG(ctx)
		if err != nil {
			step("key", false, "could not generate a WireGuard key: %v", err)
			return res, err
		}
		base := cfg
		if base == nil {
			base = &Config{}
		}
		base.WGPrivate, base.WGPublic = nw.WGPrivate, nw.WGPublic
		base.WGPeerPublic, base.WGIPv4, base.WGIPv6 = nw.WGPeerPublic, nw.WGIPv4, nw.WGIPv6
		if base.ID == "" {
			base.ID, base.AccessToken = nw.ID, nw.AccessToken
		}
		cfg = base
		var saveErr error
		if haveMASQUE {
			saveErr = saveConfig(a.dir, cfg)
		} else {
			// A WG-only setup has no MASQUE P-256 key yet. Keep the identity in
			// wireguard.json so the next process can load it without treating the
			// Curve25519 key as a malformed MASQUE private_key.
			saveErr = saveWGOnly(a.dir, cfg)
		}
		if saveErr != nil {
			step("key", false, "could not save the WireGuard identity: %v", saveErr)
			return res, saveErr
		}
		a.mu.Lock()
		a.cfg = cfg
		a.mu.Unlock()
	} else if !needWG && !haveMASQUE {
		{
			step("key", true, "no MASQUE key yet: generating one (this happens once)")
			c, err := register(ctx, "warpnest", "PC", "en_US", "")
			if err != nil {
				hint := ""
				if apiProxyFromEnv() == "" {
					hint = " — if api.cloudflareclient.com is blocked here, set Upstream (or WARPNEST_UPSTREAM=socks5://…) and try again"
				}
				step("key", false, "could not generate a key: %v%s", err, hint)
				return res, err
			}
			if cfg != nil {
				// keep a WireGuard key that may already be in the file
				c.WGPrivate, c.WGPublic = cfg.WGPrivate, cfg.WGPublic
				c.WGPeerPublic, c.WGIPv4, c.WGIPv6 = cfg.WGPeerPublic, cfg.WGIPv4, cfg.WGIPv6
			}
			cfg = c
			if err := saveConfig(a.dir, cfg); err != nil {
				step("key", false, "could not save config.json: %v", err)
				return res, err
			}
		}
		a.mu.Lock()
		a.cfg = cfg
		a.mu.Unlock()
	} else {
		step("key", true, "existing key loaded (%s, tunnel %s) — not generating another", shortID(cfg.ID), cfg.IPv4)
	}
	res.Device = shortID(cfg.ID)

	// ---- 2 + 3. protocol and carrier ----
	step("protocol", true, "%s, carried by %s%s", in.Protocol, in.Carrier, map[bool]string{true: " (region " + in.Region + ")", false: ""}[in.Region != ""])
	switch {
	case in.Carrier == "psiphon":
		// The user's rule, in the user's order: MASQUE/WARP is the inner tunnel,
		// Psiphon is what carries it out. Never the other way round.
		step("carrier", true, "%s inside Psiphon: Psiphon is the outer hop, so the exit is Psiphon's%s",
			in.Engine, map[bool]string{true: " (" + in.Region + ")", false: ""}[in.Region != ""])
	default:
		step("carrier", true, "straight to Cloudflare, no Psiphon")
	}

	// ---- 4. search the endpoints ----
	setUpstreamForProbes(in.Upstream)
	a.logf("searching endpoints (this is the step that used to be skipped)")
	sres := scanOpts(ctx, cfg, true, nil, dialOptions{
		useH2: true, frag: in.Frag, upstream: in.Upstream, fingerprint: in.Fingerprint,
	})
	alive, pinned := 0, 0
	for _, r := range sres {
		if r.OK {
			alive++
			if r.PinOK {
				pinned++
			}
		}
	}
	if alive == 0 {
		step("search", false, "no endpoint answered; set Upstream if this network blocks 443, or check -doctor")
		return res, errors.New("no reachable endpoint")
	}
	// Prefer an edge that presents *this device's* key: the pinned set is the
	// one this device is allowed to talk to.
	pick := ""
	best := int64(1 << 62)
	for _, r := range sres {
		if r.OK && r.PinOK && r.RTTms < best {
			pick, best = r.IP, r.RTTms
		}
	}
	why := "pinned"
	if in.Engine == "wg" {
		// WireGuard is not pinned to a TLS certificate: it authenticates by the
		// peer's WireGuard key, so a TLS pin comparison is meaningless here and
		// used to read as "no edge presents this device's key".
		pick, best, why = "", int64(1<<62), "wg: fastest reachable edge (WireGuard authenticates by its own key, not the TLS pin)"
	}
	if pick == "" {
		for _, r := range sres {
			if r.OK {
				pick, best = r.IP, r.RTTms
				break
			}
		}
		if in.Engine != "wg" {
			why = "reachable, but no edge presented this device's key — generate a new key if the tunnel is refused"
		}
	}
	step("search", true, "%d of %d reachable (%d pinned); chose %s in %dms (%s)", alive, len(sres), pinned, pick, best, why)
	res.Endpoint = pick

	// ---- 5. validate: start it for real, for a moment ----
	in.Endpoint = pick
	in.UseH2 = true
	if err := a.start(ctx, in); err != nil {
		step("validate", false, "the tunnel would not start: %v", err)
		return res, err
	}
	verr := a.waitCarrying(ctx, 30*time.Second)
	if in.Mode != "tun" {
		// The carried flag is only set by the MASQUE warm-up probe; for wg, mim,
		// psiphon and lantern nothing set it, so a working tunnel could still
		// "fail" validation. Ask the tunnel directly instead: one real HTTP
		// request through the local proxy it just opened.
		verr = a.verifyThroughProxy(ctx, in.Socks, 40*time.Second)
	}
	a.stop()
	if verr != nil {
		step("validate", false, "the tunnel opened but carried nothing: %v", verr)
		if in.Engine == "wg" {
			step("validate", false, "  warp needs UDP to the edge's WireGuard port (default 2408). "+
				"If this network blocks UDP, use the masque protocol (it runs over TCP/443), or set Upstream")
		}
		return res, verr
	}
	step("validate", true, "the tunnel carried real traffic on %s and was stopped again", pick)

	// ---- 6. save it, so this never has to be done twice ----
	res.Options = in
	res.OK = true
	if profileName == "" {
		profileName = defaultProfileName(in)
	}
	res.Profile = profileName
	if doSave {
		ps := a.profiles()
		p := ps.put(profileName, in)
		if err := ps.save(); err != nil {
			step("save", false, "could not write profiles.json: %v", err)
			return res, err
		}
		a.mu.Lock()
		a.profile = p.Name
		a.options = in
		a.mu.Unlock()
		res.Saved = true
		step("save", true, "saved as profile %q — next time: pick it and press Start", p.Name)
	} else {
		step("save", true, "not saved (asked not to)")
	}
	_ = fail
	return res, nil
}

func defaultProfileName(o options) string {
	p := strings.ToLower(strings.ReplaceAll(o.Protocol, " ", ""))
	if o.Carrier == "psiphon" {
		p += "-psiphon"
		if o.Region != "" {
			p += "-" + strings.ToLower(o.Region)
		}
	} else {
		p += "-direct"
	}
	if o.Mode == "tun" {
		p += "-tun"
	}
	return p
}

// verifyThroughProxy proves the running tunnel works the way a browser will use
// it: a SOCKS5 CONNECT through the local proxy, then a real HTTP request.
func (a *app) verifyThroughProxy(ctx context.Context, socksAddr string, d time.Duration) error {
	cctx, cancel := context.WithTimeout(ctx, d)
	defer cancel()
	var last error
	for {
		last = func() error {
			var cerr error
			var conn net.Conn
			for _, target := range []string{"cp.cloudflare.com:80", "connectivitycheck.gstatic.com:80", "www.gstatic.com:80"} {
				host, port, _ := net.SplitHostPort(target)
				c, err := (&net.Dialer{Timeout: 5 * time.Second}).DialContext(cctx, "tcp", socksAddr)
				if err != nil {
					cerr = fmt.Errorf("local proxy %s: %w", socksAddr, err)
					continue
				}
				if err := socksHandshake(c, host, port); err != nil {
					_ = c.Close()
					cerr = fmt.Errorf("socks %s: %w", target, err)
					continue
				}
				conn = c
				_ = conn.SetDeadline(time.Now().Add(12 * time.Second))
				req := "GET / HTTP/1.1\r\nHost: " + host + "\r\nConnection: close\r\n\r\n"
				if _, err := conn.Write([]byte(req)); err != nil {
					_ = conn.Close()
					cerr = err
					continue
				}
				buf := make([]byte, 64)
				n, err := conn.Read(buf)
				_ = conn.Close()
				if err == nil && n > 0 && strings.HasPrefix(string(buf[:n]), "HTTP/") {
					return nil
				}
				cerr = fmt.Errorf("%s: %v", target, err)
			}
			return cerr
		}()
		if last == nil {
			return nil
		}
		select {
		case <-cctx.Done():
			return last
		case <-time.After(500 * time.Millisecond):
		}
	}
}

// waitCarrying blocks until the running tunnel has carried a byte, or the
// timeout expires. The engine writes its counter through trafficNow().
func (a *app) waitCarrying(ctx context.Context, d time.Duration) error {
	deadline := time.Now().Add(d)
	for time.Now().Before(deadline) {
		if ctx.Err() != nil {
			return ctx.Err()
		}
		if a.carried.Load() {
			return nil
		}
		a.mu.Lock()
		down := !a.running
		a.mu.Unlock()
		if down {
			return errors.New("the tunnel stopped by itself")
		}
		select {
		case <-ctx.Done():
			return ctx.Err()
		case <-time.After(200 * time.Millisecond):
		}
	}
	return fmt.Errorf("nothing crossed the tunnel in %s", d)
}

// --------------------------------------------------------------- autostart
//
// "Add to startup" writes a launcher next to the data directory and registers
// it with the OS, so the tray/browser UI is one login away. It deliberately does
// NOT auto-connect: starting a tunnel at login, on a network where the endpoint
// is unreachable, is how an app looks broken before the user touches it.

// q quotes one command-line argument for a launcher script.
func q(x string) string { return "\"" + strings.ReplaceAll(x, "\"", "\\\"") + "\"" }

func launcherPath(dir string) string {
	switch runtime.GOOS {
	case "windows":
		return filepath.Join(dir, "warpnest-startup.cmd")
	case "darwin":
		return filepath.Join(dir, "warpnest-startup.command")
	default:
		return filepath.Join(dir, "warpnest-startup.sh")
	}
}

func writeLauncher(dir, listen string, withTunnel bool, opts options) (string, error) {
	if err := os.MkdirAll(dir, 0o700); err != nil {
		return "", err
	}
	self, err := os.Executable()
	if err != nil || self == "" {
		self = "warpnest"
	}
	var sb strings.Builder
	args := []string{"-gui", "-data", dir, "-listen", listen}
	if withTunnel {
		args = append(args, "-proxy", "-engine", opts.Engine)
		for _, kv := range [][2]string{
			{"-socks", opts.Socks}, {"-http", opts.HTTP},
			{"-fingerprint", opts.Fingerprint}, {"-upstream", opts.Upstream},
			{"-sni", opts.SNI}, {"-region", opts.Region},
		} {
			if strings.TrimSpace(kv[1]) != "" {
				args = append(args, kv[0], kv[1])
			}
		}
	}
	switch runtime.GOOS {
	case "windows":
		sb.WriteString("@echo off\r\nrem written by warpnest: starts the GUI at login\r\n")
		sb.WriteString("start \"\" ")
		for _, a := range append([]string{q(self)}, args...) {
			sb.WriteString(a + " ")
		}
		sb.WriteString("\r\n")
	case "darwin", "linux":
		sb.WriteString("#!/bin/sh\n# written by warpnest: starts the GUI at login\n")
		sb.WriteString("exec ")
		for _, a := range append([]string{q(self)}, args...) {
			sb.WriteString(a + " ")
		}
		sb.WriteString("\n")
	}
	path := launcherPath(dir)
	if err := os.WriteFile(path, []byte(sb.String()), 0o755); err != nil {
		return "", err
	}
	return path, nil
}

// registerAutostart hooks the launcher into the desktop's own startup
// mechanism. It reports what it did as a line of text for the log, and never
// fails hard: on a system with none of these, the launcher file is still there.
func registerAutostart(dir string) string {
	home, _ := os.UserHomeDir()
	switch runtime.GOOS {
	case "windows":
		lnk := filepath.Join(dir, "warpnest-startup.cmd")
		_ = exec.Command("reg", "add",
			`HKCU\Software\Microsoft\Windows\CurrentVersion\Run`,
			"/v", "warpnest", "/t", "REG_SZ", "/d", q(lnk), "/f").Run()
		return "registered HKCU\\...\\Run\\warpnest -> " + lnk
	case "darwin":
		dirp := filepath.Join(home, "Library", "LaunchAgents")
		_ = os.MkdirAll(dirp, 0o755)
		plist := filepath.Join(dirp, "com.warpnest.gui.plist")
		body := `<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
  <key>Label</key><string>com.warpnest.gui</string>
  <key>ProgramArguments</key><array><string>` + launcherPath(dir) + `</string></array>
  <key>RunAtLoad</key><true/>
</dict></plist>
`
		if err := os.WriteFile(plist, []byte(body), 0o644); err != nil {
			return "could not write " + plist + ": " + err.Error()
		}
		return "wrote LaunchAgent " + plist
	default:
		dirp := filepath.Join(home, ".config", "autostart")
		_ = os.MkdirAll(dirp, 0o755)
		desk := filepath.Join(dirp, "warpnest.desktop")
		body := "[Desktop Entry]\nType=Application\nName=warpnest\n" +
			"Comment=WARP over MASQUE\nExec=" + launcherPath(dir) + "\nX-GNOME-Autostart-enabled=true\nTerminal=false\n"
		if err := os.WriteFile(desk, []byte(body), 0o644); err != nil {
			return "could not write " + desk + ": " + err.Error()
		}
		return "wrote " + desk
	}
}

// ------------------------------------------------------------------ doctor
//
// Every step of "generate a key, scan, connect" can fail for a different
// reason, and the GUI can only show the last error. -doctor runs the steps in
// order, on the host, and prints what each one saw — which is the difference
// between "the VPN does not work" and "api.cloudflareclient.com is filtered,
// use -upstream".

type doctorLine struct {
	Step string
	OK   bool
	Msg  string
}

func runDoctor(dir, upstream string, sstp sstpConfig, timeout time.Duration) []doctorLine {
	setUpstreamForProbes(upstream)
	var out []doctorLine
	add := func(step string, ok bool, format string, a ...any) {
		out = append(out, doctorLine{step, ok, fmt.Sprintf(format, a...)})
	}
	ctx, cancel := context.WithTimeout(context.Background(), timeout)
	defer cancel()

	// 1. the device file
	cfg, err := loadConfig(dir)
	switch {
	case err == nil:
		add("device", true, "%s (%s), data dir %s", cfg.ID, cfg.IPv4, dir)
	case os.IsNotExist(err):
		add("device", true, "none in %s yet — press Generate WARP key when you want to connect (scanning works without one)", dir)
	default:
		add("device", false, "config.json in %s cannot be used: %v", dir, err)
	}

	// 2. the WARP API. This is the step that fails first on a filtered network.
	apiStart := time.Now()
	_, apiErr := apiCall(ctx, http.MethodGet, apiHost+"/"+apiVersion+"/reg", "", "", nil)
	apiMs := time.Since(apiStart).Milliseconds()
	if apiErr == nil || strings.Contains(apiErr.Error(), "HTTP 4") {
		add("api", true, "%s answered in %dms", apiHost, apiMs)
	} else {
		add("api", false, "%s unreachable: %v", apiHost, apiErr)
		add("api", false, "  → this is what stops a new key. Register through a proxy: "+
			"WARPNEST_UPSTREAM=socks5://127.0.0.1:10808 (or HTTPS_PROXY=http://…) and press Generate again")
	}

	// 3. the edge, with a throwaway identity: the same probe the scan uses.
	if upstream != "" {
		add("upstream", true, "edge probes will go through %s", upstream)
	}
	// probe() mints its own identity and only *reads* the pin from cfg, so the
	// device can be passed here safely: that is what makes the pin check below
	// meaningful.
	probeCfg := cfg
	if probeCfg == nil {
		probeCfg = &Config{}
	}
	res := scan(ctx, probeCfg, true, nil)
	alive := 0
	for _, r := range res {
		if r.OK {
			alive++
		}
	}
	if alive > 0 {
		add("edge", true, "%d of %d reachable, best %s (%dms, alpn %s)",
			alive, len(res), res[0].Addr, res[0].RTTms, res[0].ALPN)
		if cfg != nil && cfg.EndpointPubKey != "" {
			pinned, _ := parsePEMPublicKey(cfg.EndpointPubKey)
			trusted := 0
			for _, r := range res {
				if r.OK && r.PinOK {
					trusted++
				}
			}
			if trusted == 0 && pinned != nil {
				add("pin", false, "no edge presents this device's endpoint key — the device may be stale, generate a new key")
			} else {
				add("pin", true, "%d edge(s) present this device's endpoint key", trusted)
			}
		}
	} else {
		why := "no endpoint answered"
		if len(res) > 0 && res[0].Error != "" {
			why = res[0].Error
		}
		add("edge", false, "0 of %d reachable: %s", len(res), why)
		add("edge", false, "  → TLS/443 is blocked here, or the machine is offline. Nothing in the app can fix that alone")
	}

	// 4. DNS by name, then over DoH: a hijacked resolver shows up here.
	if _, err := net.DefaultResolver.LookupHost(ctx, "cloudflare.com"); err != nil {
		add("dns", false, "system resolver cannot resolve: %v", err)
	} else {
		add("dns", true, "system resolver works")
	}
	doh := newDoHResolver(hostDialer{}, net.DefaultResolver.LookupHost, nil, func(string, ...any) {})
	if ips, derr := doh.res.LookupHost(ctx, "cloudflare.com"); derr != nil {
		add("dns-doh", false, "DoH failed: %v", derr)
	} else {
		add("dns-doh", true, "DoH works (%d address(es))", len(ips))
	}
	// 8. MS-SSTP, when the user has a server configured. It is last because it
	// is the only step that logs in to somebody else's service.
	if sstp.Host != "" {
		ok, msg := doctorSSTP(ctx, sstp, func(string, ...any) {})
		add("sstp", ok, "%s", msg)
	}

	return out
}

// ------------------------------------------------------------------ TLS/pin

// pinnedTLS builds the client TLS config for the edge: a self-signed cert over
// the enrolled P-256 key, no CA validation (the edge's cert is not issued for
// our SNI), and the edge pinned by public key instead.
func pinnedTLS(cfg *Config, sni string, alpn []string, strict bool) (*tls.Config, error) {
	if cfg == nil {
		return nil, errors.New("missing device configuration")
	}
	priv, err := parsePrivateKey(cfg.PrivateKey)
	if err != nil {
		return nil, err
	}
	der, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{
		SerialNumber: big.NewInt(0),
		NotBefore:    time.Now().Add(-time.Minute),
		NotAfter:     time.Now().Add(24 * time.Hour),
	}, &x509.Certificate{}, &priv.PublicKey, priv)
	if err != nil {
		return nil, err
	}
	tc := &tls.Config{
		Certificates:       []tls.Certificate{{Certificate: [][]byte{der}, PrivateKey: priv}},
		ServerName:         sni,
		NextProtos:         alpn,
		MinVersion:         tls.VersionTLS13,
		InsecureSkipVerify: true,
	}
	pinned, perr := parsePEMPublicKey(cfg.EndpointPubKey)
	if perr != nil {
		// A pin was asked for and cannot be parsed. Silently dropping to an
		// unpinned connection is worse than failing: it looks pinned.
		if strict {
			return nil, fmt.Errorf("strict pinning requested but endpoint_pub_key does not parse: %w", perr)
		}
		return tc, nil
	}
	// The anycast pool does not serve one key everywhere: measured 2026-12-07,
	// 162.159.198.2/3/5/6/7/8/16/20/24 and 199.2 serve the pinned key, while
	// 198.1/4/10/12 and 199.1/3 serve a different (also EC) key. A hard pin
	// would kill working endpoints, so a mismatch is a warning unless strict.
	tc.VerifyPeerCertificate = func(raw [][]byte, _ [][]*x509.Certificate) error {
		if len(raw) == 0 {
			return errors.New("edge presented no certificate")
		}
		c, err := x509.ParseCertificate(raw[0])
		if err != nil {
			return err
		}
		got, ok := c.PublicKey.(*ecdsa.PublicKey)
		if ok && got.Equal(pinned) {
			return nil
		}
		spki, _ := x509.MarshalPKIXPublicKey(c.PublicKey)
		fp := fmt.Sprintf("%x", sha256.Sum256(spki))
		if strict {
			return fmt.Errorf("edge key mismatch (served %s…)", base64.StdEncoding.EncodeToString(spki)[:20])
		}
		// Warn-only pinning meant a MITM edge was accepted with a log line
		// nobody reads. Now every key the pool has actually served is recorded
		// (trust on first use) and anything outside that set is refused. The
		// registered key alone is not the set: the anycast pool serves more
		// than one legitimate EC key (measured 2026-12-07), so pinning to
		// peers[0] would kill working endpoints.
		if !rememberEdgeKey(fp) {
			return fmt.Errorf("refusing an edge key never seen before (%s…): either this network is intercepting TLS, or a new edge key appeared. "+
				"If you trust the network, delete %s and reconnect", fp[:16], edgeKeysPath())
		}
		log.Printf("edge %s… is a previously seen key (new for this config, trusted on first use)", fp[:16])
		return nil
	}
	return tc, nil
}

// rememberEdgeKey records an edge public-key fingerprint. It reports false when
// the key was already rejected once — a key that was refused stays refused.
var (
	edgeKeysMu   sync.Mutex
	edgeKeys     map[string]bool
	edgeKeysBad  map[string]bool
	edgeKeysOnce sync.Once
)

func edgeKeysPath() string {
	return filepath.Join(dataDir(os.Getenv("WARPNEST_DIR")), "edge-keys.json")
}

func loadEdgeKeys() {
	edgeKeysOnce.Do(func() {
		edgeKeys, edgeKeysBad = map[string]bool{}, map[string]bool{}
		b, err := os.ReadFile(edgeKeysPath())
		if err != nil {
			return
		}
		var disk struct {
			Seen map[string]bool `json:"seen"`
			Bad  map[string]bool `json:"refused"`
		}
		if json.Unmarshal(b, &disk) == nil {
			for k, v := range disk.Seen {
				edgeKeys[k] = v
			}
			for k, v := range disk.Bad {
				edgeKeysBad[k] = v
			}
		}
	})
}

// rememberEdgeKey is trust on first use: the first key seen is remembered, a
// later unknown key is refused and recorded so it is refused again.
func rememberEdgeKey(fp string) bool {
	loadEdgeKeys()
	edgeKeysMu.Lock()
	defer edgeKeysMu.Unlock()
	if edgeKeys[fp] {
		return true
	}
	if !edgeKeysBad[fp] && len(edgeKeys) < 64 {
		edgeKeys[fp] = true
		saveEdgeKeysLocked()
		return true
	}
	edgeKeysBad[fp] = true
	saveEdgeKeysLocked()
	return false
}

func saveEdgeKeysLocked() {
	body, err := json.MarshalIndent(map[string]any{"seen": edgeKeys, "refused": edgeKeysBad}, "", "  ")
	if err != nil {
		return
	}
	_ = os.MkdirAll(filepath.Dir(edgeKeysPath()), 0o700)
	_ = os.WriteFile(edgeKeysPath(), append(body, '\n'), 0o600)
}

// --------------------------------------------------------------- transport

// Transport is a live CONNECT-IP session. It implements the three-method
// contract everything else in this file relies on.
type Transport struct {
	Conn *connectip.Conn
	tr   *http3.Transport
	qtr  *quic.Transport
	h3   *quic.Conn
	udp  net.PacketConn
	h2   *http.Client
	// h2t is the round tripper that owns the TCP connection. Keeping it is what
	// lets Close drain the socket: it used to be discarded, so the TCP
	// connection stayed open for the life of the process on every stop.
	h2t  *http2.Transport
	pump sync.WaitGroup // h2 carrier pumps, stopped before the socket closes
	// lastErr is set when the carrier itself fails (see healthy). It is a
	// plain error behind a mutex: an atomic.Value needs every Store to use the
	// same concrete type, and the carriers store many different error types.
	errMu   sync.Mutex
	lastErr error
	closed  bool
}

// packetWriter is the one thing dialH3 needs from a socket. Both a real
// *net.UDPConn and a wgPacketConn (UDP from inside a WARP tunnel) satisfy it,
// which is what lets MASQUE run over QUIC inside another MASQUE tunnel.
type packetWriter interface {
	WriteTo(b []byte, addr net.Addr) (int, error)
}

func (t *Transport) ReadPacket(b []byte, allowAny bool) (int, error) {
	n, err := t.Conn.ReadPacket(b, allowAny)
	if err != nil && !errors.Is(err, context.Canceled) && !errors.Is(err, io.EOF) {
		// Remember the carrier failure: the keepalive asks healthy() instead of
		// guessing from a socket that never unblocks.
		t.errMu.Lock()
		if t.lastErr == nil {
			t.lastErr = err
		}
		t.errMu.Unlock()
	}
	return n, err
}

// healthy reports whether the CONNECT-IP carrier is still there. The h2
// carrier is a single request/response stream and the h3 carrier is one QUIC
// connection, so either one closing is unambiguous death.
func (t *Transport) healthy() error {
	t.errMu.Lock()
	e := t.lastErr
	t.errMu.Unlock()
	if e != nil {
		return e
	}
	if t.h3 != nil {
		select {
		case <-t.h3.Context().Done():
			return t.h3.Context().Err()
		default:
		}
	}
	return nil
}

func (t *Transport) WritePacket(b []byte) ([]byte, error) { return t.Conn.WritePacket(b) }

func (t *Transport) Close() error {
	// Idempotent: stop(), a reconnect and the start goroutine's defer can all
	// reach the same transport.
	t.errMu.Lock()
	if t.closed {
		t.errMu.Unlock()
		return nil
	}
	t.closed = true
	t.errMu.Unlock()
	err := t.Conn.Close()
	if t.h2t != nil {
		// After the CONNECT-IP stream is closed: drains the carrier socket.
		t.h2t.CloseIdleConnections()
	}
	if t.tr != nil {
		_ = t.tr.Close()
	}
	if t.h3 != nil {
		_ = t.h3.CloseWithError(0, "")
	}
	t.pump.Wait()
	if t.qtr != nil {
		_ = t.qtr.Close()
	}
	if t.udp != nil {
		_ = t.udp.Close()
	}
	return err
}

// edgeHeaders are what the edge actually looks at on HTTP/2. Without
// cf-connect-proto it answers 400 on an otherwise perfect handshake.
func edgeHeaders() http.Header {
	h := http.Header{}
	h.Set("User-Agent", "")
	h.Set("cf-connect-proto", "cf-connect-ip")
	h.Set("pq-enabled", "false")
	return h
}

type dialOptions struct {
	endpoint    string
	useH2       bool
	sni         string
	fingerprint string
	cdn         cdnFront
	useCDN      bool
	insecure    bool // skip pinning entirely (tests only)
	// strict makes a pin mismatch fatal instead of a warning. Previously the
	// insecure field was passed here, which is the opposite meaning.
	strict   bool
	frag     string // off | split | random | chunks
	upstream string // socks5://host:port | http://host:port | cwd-relative exe
	// linkMTU caps the QUIC datagram size. For an inner hop it must be small
	// enough that the outer tunnel can carry it without fragmentation: 1280
	// plus CONNECT-IP's header does not fit in a 1280 MTU.
	linkMTU int
	upper   *Stack // dial the carrier from inside an existing tunnel
}

func newTransport(ctx context.Context, cfg *Config, o dialOptions) (*Transport, error) {
	sni := o.sni
	if sni == "" {
		sni = masqueSNI
	}
	port := "443"
	if _, p, err := net.SplitHostPort(o.endpoint); err == nil && p != "" {
		port = p
		o.endpoint = strings.TrimSuffix(strings.TrimSuffix(o.endpoint, ":"+p), "]:")
		o.endpoint = strings.Trim(o.endpoint, "[]")
	}
	addr := net.JoinHostPort(o.endpoint, port)
	if o.useH2 {
		return dialH2(ctx, cfg, sni, addr, o)
	}
	return dialH3(ctx, cfg, sni, addr, o)
}

func dialH2(ctx context.Context, cfg *Config, sni, addr string, o dialOptions) (*Transport, error) {
	tc, err := pinnedTLS(cfg, sni, []string{"h2"}, o.strict)
	if err != nil {
		return nil, err
	}
	h2t := &http2.Transport{
		DialTLSContext: func(ctx context.Context, network, _ string, _ *tls.Config) (net.Conn, error) {
			target := addr
			if o.useCDN {
				// Dial the CDN, present the CDN's name: the censor sees the CDN.
				// An empty Addr means "no fixed front-door IP" (the cloudflare
				// preset): keep the endpoint the caller walked to, so a retry
				// is not aimed at the same dead address.
				if o.cdn.Addr != "" {
					target = o.cdn.Addr
				}
				if tc.ServerName == "" || o.cdn.SNI != "" {
					tc = tc.Clone()
					tc.ServerName = o.cdn.SNI
				}
			}
			raw, err := dialCarrier(ctx, network, target, o)
			if err != nil {
				return nil, err
			}
			c, _, err := fingerprintHandshake(ctx, raw, tc, o.fingerprint, o.frag)
			return c, err
		},
	}
	client := &http.Client{Transport: h2t}
	tmpl := connectTemplate(o)
	conn, resp, err := connectip.DialH2(ctx, client, tmpl, edgeHeaders())
	if err != nil {
		// The transport owns a TCP connection; leaking it on every failed
		// attempt slowly exhausted the file table during an endpoint walk.
		h2t.CloseIdleConnections()
		if resp != nil && resp.StatusCode == http.StatusForbidden {
			return nil, fmt.Errorf("edge refused the enrolled key (403): re-register, the device may be deleted: %w", errIdentityRejected)
		}
		return nil, fmt.Errorf("CONNECT-IP over h2 to %s: %w", addr, err)
	}
	// NOTE: resp.Body is the CONNECT-IP datagram stream, not a side channel.
	// Reading it from anywhere except Conn.ReadPacket desynchronises the
	// capsule framing and silently kills the tunnel (that bug cost this
	// project a week of false "Cloudflare drops h2" conclusions).
	_ = resp
	return &Transport{Conn: conn, h2: client, h2t: h2t}, nil
}

func dialH3(ctx context.Context, cfg *Config, sni, addr string, o dialOptions) (*Transport, error) {
	tc, err := pinnedTLS(cfg, sni, []string{http3.NextProtoH3}, o.strict)
	if err != nil {
		return nil, err
	}
	udpAddr, err := net.ResolveUDPAddr("udp", addr)
	if err != nil {
		return nil, err
	}
	bind := net.IPv4zero
	if udpAddr.IP.To4() == nil {
		bind = net.IPv6zero
	}
	var sock net.PacketConn
	if o.upper != nil {
		// MASQUE-in-MASQUE: the QUIC carrier is a UDP flow inside the outer
		// tunnel, so the outer edge sees the packet, not this host.
		pc, err := o.upper.udpTo(ctx, udpAddr)
		if err != nil {
			return nil, err
		}
		sock = pc
	} else if o.upstream != "" {
		pc, err := openPacketCarrier(ctx, udpAddr, o.upstream)
		if err != nil {
			return nil, err
		}
		sock = pc
	} else {
		u, err := net.ListenUDP("udp", &net.UDPAddr{IP: bind})
		if err != nil {
			return nil, err
		}
		sock = u
	}
	qcfg := &quic.Config{
		EnableDatagrams:    true,
		KeepAlivePeriod:    25 * time.Second,
		MaxIncomingStreams: 32,
	}
	if o.linkMTU > 0 && o.linkMTU < 1280 {
		qcfg.InitialPacketSize = uint16(o.linkMTU)
		qcfg.DisablePathMTUDiscovery = true
	}
	// Without a long connection ID the backend occasionally answers
	// PROTOCOL_VIOLATION and drops the connection.
	if o.useCDN {
		// QUIC cannot be fingerprinted by uTLS (it only shapes TLS-over-TCP),
		// but it can still be addressed at the CDN's PoP.
		if o.cdn.Addr != "" {
			if a, rerr := net.ResolveUDPAddr("udp", o.cdn.Addr); rerr == nil {
				udpAddr = a
			}
		}
		if o.cdn.SNI != "" {
			tc = tc.Clone()
			tc.ServerName = o.cdn.SNI
		}
	}
	qtr := &quic.Transport{Conn: sock, ConnectionIDLength: 20}
	qc, err := qtr.Dial(ctx, udpAddr, tc, qcfg)
	if err != nil {
		_ = qtr.Close()
		_ = sock.Close()
		return nil, fmt.Errorf("quic dial %s: %w", addr, err)
	}
	tr := &http3.Transport{
		EnableDatagrams:    true,
		DisableCompression: true,
		AdditionalSettings: map[uint64]uint64{0x276: 1}, // H3_DATAGRAM_00, edge wants it
	}
	hconn := tr.NewClientConn(qc)
	tmpl := connectTemplate(o)
	conn, resp, err := connectip.Dial(ctx, hconn, tmpl, "cf-connect-ip", edgeHeaders(), true)
	if err != nil {
		_ = tr.Close()
		_ = qc.CloseWithError(0, "dial failed")
		// qtr owns the UDP socket; without this every failed attempt during a
		// 400 burst leaked a file descriptor.
		_ = qtr.Close()
		_ = sock.Close()
		if resp != nil {
			if resp.StatusCode == http.StatusBadRequest {
				return nil, fmt.Errorf("CONNECT-IP over h3 to %s: %s: %w", addr, resp.Status, errIdentityRejected)
			}
			return nil, fmt.Errorf("CONNECT-IP over h3 to %s: %s", addr, resp.Status)
		}
		return nil, fmt.Errorf("CONNECT-IP over h3 to %s: %w", addr, err)
	}
	return &Transport{Conn: conn, tr: tr, qtr: qtr, h3: qc, udp: sock}, nil
}

// connectTemplate is the URI the CONNECT-IP request is addressed to. When a
// front door is in use this is the CDN property (Host + Path), which is the
// whole point of fronting: the request must name the CDN, not
// cloudflareaccess.com. cdnFront.Host and .Path were stored and never read, so
// "-cdn vercel" changed the TCP destination and the SNI but still sent a
// request for the WARP host to Vercel's edge.
func connectTemplate(o dialOptions) *uritemplate.Template {
	if o.useCDN && o.cdn.Host != "" {
		u := "https://" + o.cdn.Host + strings.TrimSuffix(o.cdn.Path, "/")
		return uritemplate.MustNew(u)
	}
	return uritemplate.MustNew(connectURI)
}

// handshake completes TLS, optionally splitting the ClientHello across TCP
// segments so the SNI is not a one-packet signature for DPI.
func handshake(ctx context.Context, raw net.Conn, tc *tls.Config, frag string) (net.Conn, error) {
	if frag == "" || frag == "off" {
		c := tls.Client(raw, tc)
		// HandshakeContext only stops early if ctx has a deadline. Without
		// one, a silent middlebox left this parked for the OS TCP timeout.
		if _, ok := ctx.Deadline(); !ok {
			var cancel context.CancelFunc
			ctx, cancel = context.WithTimeout(ctx, 15*time.Second)
			defer cancel()
		}
		if err := c.HandshakeContext(ctx); err != nil {
			_ = raw.Close()
			return nil, err
		}
		return c, nil
	}
	dl := time.Now().Add(15 * time.Second)
	if d, ok := ctx.Deadline(); ok && d.Before(dl) {
		dl = d
	}
	_ = raw.SetDeadline(dl)
	c := tls.Client(&fragConn{Conn: raw, mode: frag}, tc)
	if err := c.HandshakeContext(ctx); err != nil {
		_ = raw.Close()
		return nil, err
	}
	_ = raw.SetDeadline(time.Time{})
	return c, nil
}

// ------------------------------------------------- TLS fingerprint (uTLS)
//
// This is the piece of Lantern's architecture that matters most for getting
// through, and the one thing a plain tls.Client cannot do. Go's crypto/tls
// sends one fixed ClientHello; a censor that fingerprints TLS sees a shape no
// browser produces and resets it. Lantern rotates real browser fingerprints
// (its log says so: "distribution=4*random,3*Firefox_120,1*Firefox_105,
// 3*Chrome_120,1*Chrome_102,1*iOS_14,1*iOS_13"). uTLS lets us send exactly the
// same shapes, and pick a different one per connection.
//
// The certificate check is unchanged: this still only changes how the
// handshake *looks*, not what it trusts.

// tlsPrints is the rotation order. "random" picks a random real browser each
// time, which is what defeats a fingerprint-based blocklist.
var tlsPrints = []string{"chrome", "firefox", "safari", "edge", "ios", "android", "random"}

// utlsHelloID maps a name to a ClientHelloID.
func utlsHelloID(name string) (utls.ClientHelloID, bool) {
	switch strings.ToLower(name) {
	case "", "off", "go":
		return utls.ClientHelloID{}, false
	case "chrome":
		return utls.HelloChrome_Auto, true
	case "firefox":
		return utls.HelloFirefox_Auto, true
	case "safari":
		return utls.HelloSafari_Auto, true
	case "edge":
		return utls.HelloEdge_Auto, true
	case "ios":
		return utls.HelloIOS_Auto, true
	case "android":
		return utls.HelloAndroid_11_OkHttp, true
	case "random":
		return utls.HelloRandomizedALPN, true
	}
	return utls.ClientHelloID{}, false
}

// fingerprintHandshake performs the TLS handshake with a browser-shaped
// ClientHello, optionally fragmented. It returns a net.Conn that also carries
// the verified connection state.
func fingerprintHandshake(ctx context.Context, raw net.Conn, tc *tls.Config, print, frag string) (net.Conn, *utls.UConn, error) {
	if print == "" || strings.EqualFold(print, "off") || strings.EqualFold(print, "go") {
		// No fingerprint asked for: the plain path, unchanged.
		c, err := handshake(ctx, raw, tc, frag)
		return c, nil, err
	}
	id, ok := utlsHelloID(print)
	if !ok {
		_ = raw.Close()
		return nil, nil, fmt.Errorf("unknown TLS fingerprint %q (use chrome, firefox, safari, edge, ios, android or random)", print)
	}
	var conn net.Conn = raw
	if id != (utls.ClientHelloID{}) {
		// uTLS has its own Config type. Copy what matters: the client
		// certificate (MASQUE enrols with a self-signed P-256 cert), ALPN, SNI
		// and the pin check, which is a VerifyPeerCertificate callback.
		ucfg := &utls.Config{
			ServerName:            tc.ServerName,
			NextProtos:            tc.NextProtos,
			Certificates:          utlsCertificates(tc.Certificates),
			InsecureSkipVerify:    true,
			MinVersion:            utls.VersionTLS12,
			VerifyPeerCertificate: tc.VerifyPeerCertificate,
		}
		// Fragmented ClientHello: same bytes, split across TCP records. This is
		// Lantern's "split the hello" trick against SNI-based blocking (and the
		// reason Iran needs it — radiance notes Cloudflare's DoH edges fail by
		// SNI there while IP-literal dials answer).
		//
		// The fragmentation is a property of the *connection*, not of the
		// ClientHello spec: wrapping raw in fragConn is what splits the writes.
		// Applying an empty ClientHelloSpec here instead (the old code) replaced
		// the browser hello with a blank one, which broke the handshake and
		// fragmented nothing.
		var carrier net.Conn = raw
		if frag != "" && frag != "off" {
			carrier = &fragConn{Conn: raw, mode: frag}
		}
		u := utls.UClient(carrier, ucfg, id)
		conn = u
		if dl, ok := ctx.Deadline(); ok {
			_ = raw.SetDeadline(dl)
		} else {
			_ = raw.SetDeadline(time.Now().Add(15 * time.Second))
		}
		if err := u.HandshakeContext(ctx); err != nil {
			_ = raw.Close()
			return nil, nil, err
		}
		_ = raw.SetDeadline(time.Time{})
		return conn, u, nil
	}
	// No fingerprint asked for: the plain path, unchanged.
	c, err := handshake(ctx, raw, tc, frag)
	return c, nil, err
}

// utlsCertificates converts crypto/tls certificates (they are the same struct
// underneath, but the slices belong to different packages).
func utlsCertificates(in []tls.Certificate) []utls.Certificate {
	out := make([]utls.Certificate, 0, len(in))
	for _, c := range in {
		out = append(out, utls.Certificate{
			Certificate: c.Certificate,
			PrivateKey:  c.PrivateKey,
			Leaf:        c.Leaf,
		})
	}
	return out
}

// tlsStateOf returns the negotiated state from either conn type.
func tlsStateOf(c net.Conn, u *utls.UConn) tls.ConnectionState {
	if u != nil {
		// uTLS's state is a different struct; the fields we use are the same.
		us := u.ConnectionState()
		return tls.ConnectionState{
			Version:            us.Version,
			HandshakeComplete:  us.HandshakeComplete,
			NegotiatedProtocol: us.NegotiatedProtocol,
			ServerName:         us.ServerName,
			PeerCertificates:   us.PeerCertificates,
		}
	}
	if t, ok := c.(*tls.Conn); ok {
		return t.ConnectionState()
	}
	return tls.ConnectionState{}
}

// fragConn splits the first Write (the ClientHello) into pieces with small
// gaps. A TLS handshake is a byte stream, so this is legal on the wire; the
// server reassembles while a middlebox that wants a whole ClientHello cannot.
type fragConn struct {
	net.Conn
	mode string
	done bool
}

func (f *fragConn) Write(b []byte) (int, error) {
	if f.done || len(b) < 16 {
		f.done = true
		return f.Conn.Write(b)
	}
	f.done = true

	var cuts []int
	switch f.mode {
	case "random":
		max := len(b) - 1
		if max > 200 {
			max = 200
		}
		cuts = []int{4 + randInt(max-3)}
	case "chunks":
		t := len(b) / 3
		cuts = []int{t, 2 * t}
	default: // split
		cuts = []int{6}
	}

	written, prev := 0, 0
	for _, c := range cuts {
		if c <= prev || c >= len(b) {
			continue
		}
		n, err := f.Conn.Write(b[prev:c])
		written += n
		if err != nil {
			return written, err
		}
		time.Sleep(time.Duration(8+randInt(22)) * time.Millisecond)
		prev = c
	}
	n, err := f.Conn.Write(b[prev:])
	return written + n, err
}

func randInt(n int) int {
	if n <= 1 {
		return 0
	}
	b := make([]byte, 2)
	_, _ = rand.Read(b)
	return int(binary.BigEndian.Uint16(b)) % n
}

// ------------------------------------------------------- userspace netstack

// ipTransport is the three-method contract everything downstream relies on.
type ipTransport interface {
	ReadPacket(b []byte, allowAny bool) (int, error)
	WritePacket(b []byte) (icmp []byte, err error)
	Close() error
}

// healthProbe is implemented by transports whose carrier can fail on its own
// (the HTTP/2 and MASQUE-H3 CONNECT-IP links). A transport that cannot tell is
// simply never declared dead by that route.
type healthProbe interface {
	healthy() error
}

// aliveTracker remembers the last time a transport was opened or rebuilt, so
// the keepalive can treat "silence for longer than the probe's own deadline"
// as death even when the read on the tunnel socket refuses to unblock.
type aliveTracker struct {
	mu     sync.Mutex
	since  time.Time
	probes atomic.Int64
}

func (a *aliveTracker) reset() {
	a.mu.Lock()
	a.since = time.Now()
	a.mu.Unlock()
}

func (a *aliveTracker) last() time.Time {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.since
}

// Stack is a full TCP/IP stack on top of an ipTransport (wireguard-go netstack).
type Stack struct {
	mtu     int
	pgen    int
	pmu     sync.Mutex
	pcancel context.CancelFunc
	dev     wgtun.Device
	net     *netstack.Net
	cancel  context.CancelFunc
	wg      sync.WaitGroup
	once    sync.Once
	tr      ipTransport

	// dialerHook, when set, sends flows through something other than this
	// stack's own tunnel (a Psiphon client running inside it, for example).
	dialerHook dialer
	// resolver, when set, answers names with DNS-over-HTTPS through this very
	// tunnel. Anything that lets the proxy resolve (curl -x http://, the HTTP
	// front end, the relay inside psiphon-rev) then never sends a plain UDP/53
	// query that the network could read or poison.
	resolver *dohResolver
	// resMu guards resolver. It used to be written by startPumps (reconnect)
	// and read in two steps elsewhere, which is a nil-dereference window.
	resMu sync.Mutex
	// Two stacks, not one. CONNECT-IP carries one packet flow, and the packet
	// pumps read it in a single tight loop: whenever they stop (a reconnect, a
	// stalled carrier) every gVisor socket inside the stack freezes with them.
	// Data traffic therefore runs on net/dev, and DNS-over-HTTPS runs on a
	// second stack over its own carrier, so a DNS stall can never look like a
	// dead tunnel and vice versa.
	dnsOnly       bool
	resolverOwned bool
}

// resolveHost looks a name up through the stack's DoH resolver when one is
// attached, and falls back to the stack's own DNS otherwise.
func (s *Stack) resolveHost(ctx context.Context, host string) ([]string, error) {
	if net.ParseIP(host) != nil {
		return []string{host}, nil
	}
	s.resMu.Lock()
	r := s.resolver
	s.resMu.Unlock()
	if r != nil {
		if ips, err := r.res.LookupHost(ctx, host); err == nil && len(ips) > 0 {
			return ips, nil
		}
	}
	return s.net.LookupContextHost(ctx, host)
}

// reattachDoH gives a stack that survived a reconnect a working in-tunnel
// resolver again. Nothing did this before, so "-doh-via tunnel" silently lost
// encrypted DNS after the first reconnection.
func (s *Stack) reattachDoH(mode string, logf func(string, ...any)) {
	if s.dnsOnly || s.resolverOwned {
		return
	}
	if logf == nil {
		logf = func(string, ...any) {}
	}
	r := s.attachDoH(mode, logf)
	if _, ok := r.probe(context.Background()); ok {
		logf("DNS: DoH through the tunnel rebuilt after reconnect (%s)", r.Best())
	}
}

// attachDoHHost builds a DNS-over-HTTPS resolver that dials on the host
// network. Still encrypted DNS (RFC 8484 over TLS), but it does not have to
// share the one CONNECT-IP flow with user traffic: pushing DoH through the
// tunnel stack wedged the packet pumps under load and then looked like a dead
// tunnel. Use attachDoH when you specifically want DNS inside the tunnel.
func attachDoHHost(mode string, logf func(string, ...any)) *dohResolver {
	if mode == "off" {
		return nil
	}
	urls := dohServers
	if mode != "" && mode != "auto" && mode != "host" && mode != "tunnel" {
		if !strings.HasPrefix(mode, "https://") {
			mode = "https://" + mode + "/dns-query"
		}
		urls = []string{mode}
	}
	return newDoHResolver(hostDialer{}, net.DefaultResolver.LookupHost, urls, logf)
}

// attachDoHPref builds a resolver whose *first* job is plain UDP/53 over the
// tunnel, with DoH kept as the fallback. That is the right shape for a link
// that carries UDP natively and whose exit filters :443 (an SSTP session to
// VPN Gate: the server's IPCP resolver answers in milliseconds, every DoH
// server times out). A resolver with no DoH servers still works here — the
// front ends call ResolveIP, which only needs dns().
func attachDoHPref(d dialer, mode string, plain []string, logf func(string, ...any)) *dohResolver {
	var urls []string
	if mode != "off" {
		urls = dohServers
		if mode != "" && mode != "auto" && mode != "host" && mode != "tunnel" {
			if !strings.HasPrefix(mode, "https://") {
				mode = "https://" + mode + "/dns-query"
			}
			urls = []string{mode}
		}
	}
	if len(urls) == 0 && len(plain) == 0 {
		return nil
	}
	// Bootstrap is this resolver's own plain path: it never goes to the host,
	// so nothing leaks while the tunnel is up, and it cannot recurse because
	// dns() talks UDP to an IP literal.
	r := newDoHResolver(d, nil, urls, logf)
	r.plain = plain
	if len(plain) > 0 {
		// A dialer that can answer the resolver's own name lookups over plain
		// DNS: the net.Resolver underneath then never sends UDP to the host
		// (which is exactly what leaked while an SSTP tunnel was up).
		r.res.Dial = func(ctx context.Context, network, addr string) (net.Conn, error) {
			if strings.HasPrefix(network, "udp") {
				return &udpConnShim{r: r, ctx: ctx}, nil
			}
			return resolveTCP(ctx, d, addr)
		}
	}
	r.bootstrap = func(ctx context.Context, host string) ([]string, error) {
		// A and AAAA in one round trip is a nicety; the net.Resolver below is
		// the same code path the DoH server itself uses.
		addrs, err := r.res.LookupHost(ctx, host)
		if err != nil {
			return nil, err
		}
		return addrs, nil
	}
	r.mode = mode
	return r
}

// udpConnShim adapts one UDP/53 exchange to the net.Conn the standard
// library's resolver expects: Write(q) performs the exchange, Read hands the
// answer back. The Go resolver does exactly one Write (with a two-byte length
// prefix) per query on this path.
type udpConnShim struct {
	r     *dohResolver
	ctx   context.Context
	reply []byte
	off   int
	pad   int
}

func (c *udpConnShim) Write(b []byte) (int, error) {
	q := b
	if len(q) > 2 && int(binary.BigEndian.Uint16(q)) == len(q)-2 {
		q = q[2:] // strip the resolver's length prefix
	}
	ctx, cancel := context.WithTimeout(c.ctx, 6*time.Second)
	defer cancel()
	ans, err := c.r.dns(ctx, q)
	if err != nil {
		return 0, err
	}
	c.reply = make([]byte, 2, len(ans)+2)
	binary.BigEndian.PutUint16(c.reply, uint16(len(ans)))
	c.reply = append(c.reply, ans...)
	c.off, c.pad = 0, 0
	return len(b), nil
}

func (c *udpConnShim) Read(b []byte) (int, error) {
	if c.reply == nil {
		return 0, errors.New("udpConnShim: read before write")
	}
	if c.off >= len(c.reply) {
		if c.pad == 0 {
			c.pad = 1
		}
		return 0, errors.New("udpConnShim: no more data")
	}
	n := copy(b, c.reply[c.off:])
	c.off += n
	return n, nil
}

func (c *udpConnShim) Close() error                       { return nil }
func (c *udpConnShim) LocalAddr() net.Addr                { return &net.UDPAddr{} }
func (c *udpConnShim) RemoteAddr() net.Addr               { return &net.UDPAddr{} }
func (c *udpConnShim) SetDeadline(t time.Time) error      { return nil }
func (c *udpConnShim) SetReadDeadline(t time.Time) error  { return nil }
func (c *udpConnShim) SetWriteDeadline(t time.Time) error { return nil }

// attachDoH gives the stack a DNS-over-HTTPS resolver reached through the
// stack itself. mode: "" / "auto" picks the built-in list, "off" disables it,
// anything else is treated as a URL.
func (s *Stack) attachDoH(mode string, logf func(string, ...any)) *dohResolver {
	if mode == "off" {
		return nil
	}
	urls := dohServers
	if mode != "" && mode != "auto" {
		if !strings.HasPrefix(mode, "https://") {
			mode = "https://" + mode + "/dns-query"
		}
		urls = []string{mode}
	}
	// Bootstrap = the stack's plain resolver, which only has to answer for the
	// DoH servers' own host names. Real lookups never use it.
	boot := func(ctx context.Context, host string) ([]string, error) {
		return s.net.LookupContextHost(ctx, host)
	}
	r := newDoHResolver(ipDialer{s}, boot, urls, logf)
	r.mode = mode
	r.logf = logf
	s.resMu.Lock()
	s.resolver = r
	s.resMu.Unlock()
	return r
}

// stackConfig returns the identity whose tunnel addresses the *final* stack
// must use. This was wrong twice over: engine wg was handed the MASQUE
// device's addresses (so IPv4 failed and IPv6 black-holed), and engine mim was
// handed the primary identity's addresses even though its CONNECT-IP session is
// the secondary one. The caller's Config is never mutated — a shallow copy is
// returned.
// sstpTerminal reports whether an SSTP error means "do not try again": the
// server answered and refused us. Anything else (timeouts, disconnects during
// auth or IPCP) is a relay under load.
func sstpTerminal(err error) bool {
	if err == nil {
		return false
	}
	if errors.Is(err, errSSTPServerDropped) {
		return false
	}
	m := err.Error()
	for _, k := range []string{
		"E=691", "E=64", "authenticator is wrong",
		"authentication failed", "no server hostname", "certificate",
		"no authentication protocol we support",
	} {
		if strings.Contains(m, k) {
			return true
		}
	}
	return false
}

// sstpDialRetry dials up to n times with a short pause, unless the failure is
// terminal.
func sstpDialRetry(ctx context.Context, cfg sstpConfig, n int, logf func(string, ...any)) (*sstpClient, error) {
	var last error
	for i := 1; i <= n; i++ {
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		c, err := dialSSTP(ctx, cfg, logf)
		if err == nil {
			if i > 1 {
				logf("sstp: connected on attempt %d of %d", i, n)
			}
			return c, nil
		}
		last = err
		if sstpTerminal(err) {
			return nil, err
		}
		if i < n {
			logf("sstp: attempt %d of %d failed (%v); retrying in 3s", i, n, err)
			select {
			case <-time.After(3 * time.Second):
			case <-ctx.Done():
				return nil, ctx.Err()
			}
		}
	}
	return nil, fmt.Errorf("%w (after %d attempts)", last, n)
}

func stackConfig(cfg *Config, h *engineHandle, engine string) *Config {
	if cfg == nil {
		return &Config{}
	}
	c := *cfg
	if h != nil && h.innerCfg != nil {
		c.IPv4, c.IPv6 = h.innerCfg.IPv4, h.innerCfg.IPv6
	}
	if engine == "sstp" && h != nil && h.sstpCfg != nil {
		c.IPv4, c.IPv6 = h.sstpCfg.IPv4, ""
		if h != nil && len(h.sstpDNS) > 0 {
			c.PlainDNS = append([]string(nil), h.sstpDNS...)
		}
	}
	if engine == "wg" {
		if cfg.WGIPv4 != "" {
			c.IPv4 = cfg.WGIPv4
		}
		if cfg.WGIPv6 != "" {
			c.IPv6 = cfg.WGIPv6
		}
	}
	return &c
}

func newStack(tr ipTransport, cfg *Config, dns string, mtu int) (*Stack, error) {
	// The inner hop of a chain runs on a smaller link so its packets fit
	// inside the outer tunnel once CONNECT-IP has added its own headers.
	if mtu < 576 || mtu > 1500 {
		mtu = 1280
	}
	var addrs []netip.Addr
	for _, s := range []string{cfg.IPv4, cfg.IPv6} {
		if s == "" {
			continue
		}
		if a, err := netip.ParseAddr(s); err == nil {
			addrs = append(addrs, a)
		}
	}
	if len(addrs) == 0 {
		return nil, errors.New("device has no tunnel addresses")
	}
	var dnsAddrs []netip.Addr
	for _, s := range []string{dns, "1.1.1.1", "9.9.9.9"} {
		if a, err := netip.ParseAddr(s); err == nil {
			dnsAddrs = append(dnsAddrs, a)
		}
	}
	dev, n, err := netstack.CreateNetTUN(addrs, dnsAddrs, mtu)
	if err != nil {
		return nil, err
	}
	s := &Stack{dev: dev, net: n, cancel: func() {}, tr: tr, mtu: mtu}
	s.startPumps(tr)
	return s, nil
}

// startPumps wires the netstack to tr. It is called once at creation and again
// after every reconnect: the old pumps hold the dead transport, so without a
// restart the stack keeps talking to a tunnel that no longer exists and the
// "reconnected" state carries nothing.
func (s *Stack) startPumps(tr ipTransport) {
	mtu, dev := s.mtu, s.dev
	s.pmu.Lock()
	s.tr = tr
	s.pgen++
	gen := s.pgen
	pctx, pcancel := context.WithCancel(context.Background())
	old := s.pcancel
	s.pcancel = pcancel
	s.pmu.Unlock()
	s.resMu.Lock()
	oldRes := s.resolver
	if oldRes != nil && !s.dnsOnly && !s.resolverOwned {
		// The resolver holds half-open connections through this stack. After a
		// transport swap those are dead sessions on a live carrier, so drop it
		// and build a fresh one below rather than trusting the old one. A
		// DNS-only stack has no pumps to restart, so its resolver is kept.
		s.resolver = nil
	} else {
		oldRes = nil
	}
	s.resMu.Unlock()
	if oldRes != nil {
		// Rebuild on the new carrier. Before this the resolver was merely set
		// to nil, so DoH-through-the-tunnel never came back after a reconnect.
		go s.reattachDoH(oldRes.mode, nil)
	}
	if old != nil {
		old()
	}
	var icmpOnce sync.Once
	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
		buf := make([]byte, mtu)
		bufs := [][]byte{buf}
		sizes := []int{0}
		for {
			if _, err := dev.Read(bufs, sizes, 0); err != nil {
				return
			}
			if sizes[0] == 0 {
				continue
			}
			// A packet that arrived from the stack just as the carrier was
			// swapped used to be handed to the *dead* transport, because the
			// staleness check ran after WritePacket. Check first, so nothing is
			// written into a closing carrier.
			s.pmu.Lock()
			cur, stale := s.tr, s.pgen != gen
			s.pmu.Unlock()
			if stale || cur == nil {
				return
			}
			pkt := make([]byte, sizes[0])
			copy(pkt, buf[:sizes[0]])
			// WritePacket returns an ICMP "fragmentation needed / packet too
			// big" message instead of an error when the carrier refuses a
			// large datagram. Discarding it meant the sender never learned to
			// shrink and simply retransmitted the same oversized packet, which
			// is a stall the client cannot explain.
			if icmpMsg, err := cur.WritePacket(pkt); err != nil {
				return
			} else if len(icmpMsg) > 0 {
				_, _ = dev.Write([][]byte{icmpMsg}, 0)
				icmpOnce.Do(func() {
					log.Printf("the carrier answered \"packet too big\" for a %d-byte packet (link MTU %d); "+
						"the sender is told to shrink. If transfers stall, lower -mtu", len(pkt), mtu)
				})
			}
			select {
			case <-pctx.Done():
				return
			default:
			}
		}
	}()

	// tunnel -> stack
	s.wg.Add(1)
	go func() {
		defer s.wg.Done()
		// Roomier than one MTU: a CONNECT-IP datagram can carry a slightly
		// larger packet than the link MTU, and a short buffer turned that into
		// a read error that permanently killed the pump.
		buf := make([]byte, mtu+256)
		for {
			n, err := tr.ReadPacket(buf, true)
			if err != nil && pctx.Err() != nil {
				return
			}
			if err != nil {
				return
			}
			if n == 0 {
				continue
			}
			// Exactly n bytes: passing the whole buffer would hand gVisor the
			// MTU's worth of stale tail after a shorter packet.
			if _, err := dev.Write([][]byte{buf[:n]}, 0); err != nil {
				return
			}
			select {
			case <-pctx.Done():
				return
			default:
			}
		}
	}()
}

// doh, when set, is used for every name lookup made *inside* the stack, so a
// browser that leaves DNS handling to the proxy still gets encrypted DNS.
// ipDialer opens a connection to an IP literal through the stack. Needed by the
// DoH client: resolving the DoH host through the stack's own DNS would recurse,
// and on a network that hijacks UDP/53 it would also be the leak we are closing.
type ipDialer struct{ s *Stack }

func (d ipDialer) dial(ctx context.Context, network, addr string) (net.Conn, error) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, err
	}
	ip := net.ParseIP(host)
	if ip == nil {
		return nil, fmt.Errorf("ipDialer needs an IP, got %q", host)
	}
	p, err := strconv.Atoi(port)
	if err != nil {
		return nil, err
	}
	return d.s.net.DialContextTCP(ctx, &net.TCPAddr{IP: ip, Port: p})
}

func (d ipDialer) dialUDP(ctx context.Context, addr string) (net.Conn, error) {
	return d.s.dialUDP(ctx, addr)
}

// dialUDP sends one UDP datagram flow through the tunnel. Plain DNS is UDP and
// no TCP-only dialer can carry it, so this is a separate entry point rather
// than a branch inside dial().
func (s *Stack) dialUDP(ctx context.Context, addr string) (net.Conn, error) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, err
	}
	ip := net.ParseIP(host)
	if ip == nil {
		return nil, fmt.Errorf("dialUDP needs an IP, got %q", host)
	}
	p, err := strconv.Atoi(port)
	if err != nil {
		return nil, err
	}
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	raddr := netip.AddrPortFrom(netip.AddrFrom4([4]byte(ip.To4())), uint16(p))
	if ip.To4() == nil {
		a, ok := netip.AddrFromSlice(ip)
		if !ok {
			return nil, fmt.Errorf("dialUDP: bad address %q", host)
		}
		raddr = netip.AddrPortFrom(a, uint16(p))
	}
	// No local address: the netstack picks the one IPCP handed us. Asking for
	// a specific source port would need the stack to be told about it, and a
	// DNS client does not care about its source port.
	return s.net.DialUDPAddrPort(netip.AddrPort{}, raddr)
}

func (s *Stack) dial(ctx context.Context, network, addr string) (net.Conn, error) {
	if s.dialerHook != nil {
		return s.dialerHook.dial(ctx, network, addr)
	}
	if _, ok := ctx.Deadline(); !ok {
		var cancel context.CancelFunc
		ctx, cancel = context.WithTimeout(ctx, 20*time.Second)
		defer cancel()
	}
	return s.net.DialContext(ctx, network, addr)
}

func (s *Stack) Close() {
	s.once.Do(func() {
		s.pmu.Lock()
		if s.pcancel != nil {
			s.pcancel()
		}
		s.pmu.Unlock()
		s.cancel()
		_ = s.dev.Close()
		// Bounded. The tunnel->stack pump sits inside tr.ReadPacket, which only
		// returns when the *transport* closes; waiting on it unconditionally
		// hung stop(), validate and Ctrl-C whenever the transport outlived the
		// stack. Three seconds is far longer than a healthy pump needs.
		done := make(chan struct{})
		go func() {
			s.wg.Wait()
			close(done)
		}()
		select {
		case <-done:
		case <-time.After(3 * time.Second):
			log.Printf("stack: pumps did not drain within 3s; carrying on (the transport still owns them)")
		}
	})
}

// resolverNow returns the current DoH resolver under resMu. It was read
// directly from handleSOCKS while start()/startPumps wrote it, which is a data
// race on a pointer (and on the struct behind it).
func (s *Stack) resolverNow() *dohResolver {
	if s == nil {
		return nil
	}
	s.resMu.Lock()
	r := s.resolver
	s.resMu.Unlock()
	return r
}

// ---------------------------------------------------------- local proxies

// SOCKS5 (CONNECT only) and HTTP (CONNECT + plain) front ends on the stack.
// rawDialer is a dialer that never retries, used by the front ends so their
// per-flow retry is not applied twice.
type rawDialer struct{ s *Stack }

func (d rawDialer) dial(ctx context.Context, network, addr string) (net.Conn, error) {
	return d.s.dial(ctx, network, addr)
}

func serveSOCKS(ctx context.Context, d dialer, addr string) (net.Listener, string, error) {
	// A listener on 0.0.0.0 (or any non-loopback IP) is an open proxy: it will
	// happily carry a stranger's traffic to anywhere, and on a hostile network
	// that is someone else's free tunnel through your WARP identity. Refused
	// unless WARPNEST_ALLOW_OPEN_PROXY=1.
	if err := checkListenAddr("socks", addr); err != nil {
		return nil, "", err
	}
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return nil, "", err
	}
	go func() {
		<-ctx.Done()
		_ = ln.Close()
	}()
	go func() {
		var delay time.Duration
		for {
			c, err := ln.Accept()
			if err != nil {
				if ctx.Err() != nil || errors.Is(err, net.ErrClosed) {
					return
				}
				// A transient accept failure (EMFILE, ECONNABORTED) used to
				// end the SOCKS listener for the rest of the run.
				if ne, ok := err.(net.Error); ok && ne.Timeout() {
					continue
				}
				if delay == 0 {
					delay = 5 * time.Millisecond
				} else if delay < time.Second {
					delay *= 2
				}
				log.Printf("socks: accept: %v (retrying in %s)", err, delay)
				time.Sleep(delay)
				continue
			}
			delay = 0
			go handleSOCKS(ctx, c, d)
		}
	}()
	return ln, ln.Addr().String(), nil
}

func handleSOCKS(ctx context.Context, c net.Conn, d dialer) {
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(30 * time.Second))
	h := make([]byte, 2)
	if _, err := io.ReadFull(c, h); err != nil || h[0] != 0x05 {
		return
	}
	methods := make([]byte, int(h[1]))
	if _, err := io.ReadFull(c, methods); err != nil {
		return
	}
	if !bytes.Contains(methods, []byte{0x00}) {
		_, _ = c.Write([]byte{0x05, 0xff})
		return
	}
	if _, err := c.Write([]byte{0x05, 0x00}); err != nil { // no auth: loopback only
		return
	}
	req := make([]byte, 4)
	if _, err := io.ReadFull(c, req); err != nil || req[0] != 0x05 || req[2] != 0 {
		return
	}
	if req[1] == 0x03 { // UDP ASSOCIATE: needed by anything tunnelling QUIC
		st, _ := d.(rawDialer)
		if st.s == nil || st.s.net == nil {
			// A SOCKS front end over Psiphon (or any bare dialer) has no
			// netstack to carry datagrams. Reply 0x07 (command not supported)
			// instead of dereferencing a nil stack inside a goroutine, which
			// crashed the process.
			_, _ = c.Write([]byte{0x05, 0x07, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
			return
		}
		handleSOCKSUDP(ctx, c, st.s)
		return
	}
	if req[1] != 0x01 {
		return
	}
	var host string
	switch req[3] {
	case 0x01:
		b := make([]byte, 4)
		if _, err := io.ReadFull(c, b); err != nil {
			return
		}
		host = net.IP(b).String()
	case 0x03:
		l := make([]byte, 1)
		if _, err := io.ReadFull(c, l); err != nil || l[0] == 0 {
			return
		}
		b := make([]byte, int(l[0]))
		if _, err := io.ReadFull(c, b); err != nil {
			return
		}
		host = string(b)
	case 0x04:
		b := make([]byte, 16)
		if _, err := io.ReadFull(c, b); err != nil {
			return
		}
		host = net.IP(b).String()
	default:
		return
	}
	pb := make([]byte, 2)
	if _, err := io.ReadFull(c, pb); err != nil {
		return
	}
	target := net.JoinHostPort(host, strconv.Itoa(int(binary.BigEndian.Uint16(pb))))
	_ = c.SetDeadline(time.Time{})

	// Order matters. The tunnel's own resolution + dial is the path that
	// measures fast (125ms on a fresh session); a DoH answer dialled as a bare
	// address could pick an address this egress cannot reach and then hang
	// until the client gave up. So: tunnel first, DoH as the fallback when the
	// tunnel cannot resolve the name at all.
	port := strconv.Itoa(int(binary.BigEndian.Uint16(pb)))
	up, err := dialRetry(d, target, 3, 6*time.Second)
	st, _ := d.(rawDialer)
	if res := st.s.resolverNow(); err != nil && res != nil && net.ParseIP(host) == nil {
		rctx, rcancel := context.WithTimeout(context.Background(), 6*time.Second)
		ips, rerr := res.res.LookupHost(rctx, host)
		rcancel()
		if rerr != nil {
			log.Printf("socks: %s: DoH lookup failed: %v", host, rerr)
		}
		for _, ip := range ips {
			if ip == "" {
				continue
			}
			t2 := net.JoinHostPort(ip, port)
			up2, err2 := dialRetry(d, t2, 2, 5*time.Second)
			if err2 == nil {
				up, err, target = up2, nil, t2
				break
			}
		}
	}
	if err != nil {
		log.Printf("socks: %s: %v", target, err)
		_, _ = c.Write([]byte{0x05, 0x05, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return
	}
	defer up.Close()
	_, _ = c.Write([]byte{0x05, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
	// Idle timeout, not an absolute one: every byte that moves pushes it
	// forward, so a long transfer is never cut off mid-flight.
	ic := &idleConn{Conn: c, timeout: 30 * time.Minute, done: make(chan struct{})}
	ic.touch()
	ic.watchStall(2 * time.Minute)
	splice(ic, up)
}

// dialRetry opens a flow through the stack, giving a stalled handshake a
// second (and third) chance on a fresh connection.
//
// Inside a userspace network stack a lost SYN is not an error: gVisor keeps
// retransmitting for ~40 s before it gives up, so one unlucky connection can
// occupy a browser tab for most of a minute while the very next one completes
// in 125 ms (measured). Abandoning a slow attempt and redialling turns that
// 40 s stall into 5-15 s, and costs nothing when the first try works.
func dialRetry(d dialer, addr string, attempts int, per time.Duration) (net.Conn, error) {
	if attempts < 1 {
		attempts = 1
	}
	var last error = errors.New("no attempt")
	for i := 0; i < attempts; i++ {
		type r struct {
			c   net.Conn
			err error
		}
		ch := make(chan r, 1)
		go func() {
			ctx, cancel := context.WithTimeout(context.Background(), per)
			defer cancel()
			c, err := d.dial(ctx, "tcp", addr)
			ch <- r{c, err}
		}()
		select {
		case res := <-ch:
			if res.err == nil {
				return res.c, nil
			}
			last = res.err
		case <-time.After(per + 500*time.Millisecond):
			// The dial ignored its own context. Keep reading the channel: when
			// it finally succeeds, that connection has to be closed here or it
			// leaks a gVisor socket (and its tunnel flow) for every slow try.
			last = fmt.Errorf("connect to %s timed out after %s (attempt %d/%d)", addr, per, i+1, attempts)
			go func(ch chan r) {
				select {
				case late := <-ch:
					if late.c != nil {
						_ = late.c.Close()
					}
				case <-time.After(2 * time.Minute):
				}
			}(ch)
		}
	}
	return nil, last
}

// handleSOCKSUDP serves UDP ASSOCIATE for one client. Datagrams are carried
// as UDP flows inside the tunnel, which is what lets MASQUE-over-QUIC be
// dialled through this proxy (the MASQUE-in-MASQUE case).
func handleSOCKSUDP(ctx context.Context, c net.Conn, s *Stack) {
	// We ignore the address the client nominates (0.0.0.0 means "whatever I
	// send from") and answer with a loopback socket it must send to.
	relay, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		_, _ = c.Write([]byte{0x05, 0x01, 0x00, 0x01, 0, 0, 0, 0, 0, 0})
		return
	}
	defer relay.Close()
	port := relay.LocalAddr().(*net.UDPAddr).Port
	rep := []byte{0x05, 0x00, 0x00, 0x01, 127, 0, 0, 1, byte(port >> 8), byte(port)}
	if _, err := c.Write(rep); err != nil {
		return
	}
	_ = c.SetDeadline(time.Time{})

	flows := map[string]*gonetUDP{}
	var mu sync.Mutex
	defer func() {
		mu.Lock()
		for _, f := range flows {
			_ = f.Close()
		}
		mu.Unlock()
	}()

	// client -> tunnel
	go func() {
		buf := make([]byte, 65535)
		for {
			n, from, err := relay.ReadFromUDP(buf)
			if err != nil {
				return
			}
			host, port, off, ok := parseSOCKSUDPHeader(buf[:n])
			if !ok {
				continue
			}
			key := net.JoinHostPort(host, port) + "|" + from.String()
			if os.Getenv("WASSOX_DEBUG") != "" {
				log.Printf("socksudp: %s -> %s (%d bytes)", from, key, n-off)
			}
			// Look the flow up first, then decide. The cap only applies to
			// *new* flows: it used to be checked before the lock (an unlock of
			// an unheld mutex, which is a fatal error) and it also refused
			// traffic for flows that already existed.
			mu.Lock()
			f := flows[key]
			mu.Unlock()
			if f == nil {
				// DNS inside the tunnel, not on the host: a plain
				// net.ResolveUDPAddr here leaks every name a UDP client uses.
				ips, rerr := s.resolveHost(ctx, host)
				if rerr != nil || len(ips) == 0 {
					continue
				}
				mu.Lock()
				if len(flows) >= 256 {
					mu.Unlock()
					continue
				}
				mu.Unlock()
				// Dialing can block, so it happens outside the lock: holding it
				// across a tunnel dial stalls every other flow on this
				// association.
				dctx, dcancel := context.WithTimeout(ctx, 10*time.Second)
				conn, derr := s.net.DialContext(dctx, "udp", net.JoinHostPort(ips[0], port))
				dcancel()
				if derr != nil {
					continue
				}
				mu.Lock()
				if again := flows[key]; again != nil {
					// Another datagram won the race: keep theirs, drop ours.
					mu.Unlock()
					_ = conn.Close()
					f = again
				} else {
					f = &gonetUDP{conn: conn, relay: relay, client: from, key: key}
					// Remember the name the client asked for: replies must echo
					// the same address type, or a client that matches on its
					// own request drops them.
					f.wantHost, f.wantPort = host, port
					f.touch()
					flows[key] = f
					go f.pumpBack(&mu, flows)
					mu.Unlock()
				}
			} else {
				f.touch()
			}
			if _, err := f.conn.Write(buf[off:n]); err != nil && os.Getenv("WASSOX_DEBUG") != "" {
				log.Printf("socksudp: write inside tunnel: %v", err)
			}
		}
	}()

	// Reap idle flows. Without this an association that touched many
	// destinations held every one of them open for its whole lifetime.
	stopReaper := make(chan struct{})
	defer close(stopReaper)
	go func() {
		t := time.NewTicker(30 * time.Second)
		defer t.Stop()
		for {
			select {
			case <-stopReaper:
				return
			case <-t.C:
				mu.Lock()
				for k, f := range flows {
					if f.idleFor() > 5*time.Minute {
						_ = f.Close()
						delete(flows, k)
					}
				}
				mu.Unlock()
			}
		}
	}()

	// The control connection ending is what closes the association.
	_, _ = io.Copy(io.Discard, c)
	mu.Lock()
	for _, f := range flows {
		_ = f.Close()
	}
	mu.Unlock()
}

// socksIdleTimeout is how long a proxied flow may sit quiet before it is closed.
const socksIdleTimeout = 30 * time.Minute

// idleConn pushes the deadline forward on every successful read or write, so a
// long transfer is never cut off mid-flight, while a flow that has sent data and
// got nothing back for watchStall's interval is closed so the client retries.
type idleConn struct {
	net.Conn
	timeout time.Duration
	moved   atomic.Int64 // total bytes through this flow
	lastAct atomic.Int64 // unix nanos of the last byte, either direction
	// lastRead is the client->upstream direction and lastWrite the
	// upstream->client one. A "stall" is defined from the pair: see watchStall.
	lastRead  atomic.Int64
	lastWrite atomic.Int64
	done      chan struct{}
	doneOnce  sync.Once
}

// watchStall closes the flow when the client has sent data that has never been
// answered for d. A MASQUE session occasionally stops forwarding mid-transfer;
// the client then waits forever because the socket stays open, and closing it
// makes the client retry on a fresh flow.
//
// Two bugs in the first version, both fixed here:
//
//   - the goroutine never exited when the flow ended, so every connection left
//     a ticker behind for the life of the process, and flows that moved 0 bytes
//     logged a bogus "flow stalled" two minutes later;
//   - it fired on *pure idleness*, so SSH sessions, websockets and HTTP/2
//     keep-alive connections that legitimately sat quiet for two minutes were
//     force-closed — contradicting the 30-minute idle timeout those flows are
//     supposed to get.
//
// A stall now means: the client wrote something after the last byte that came
// back, and nothing has come back since. Idle is not stalled.
func (c *idleConn) watchStall(d time.Duration) {
	if c.done == nil {
		c.done = make(chan struct{})
	}
	go func() {
		t := time.NewTicker(15 * time.Second)
		defer t.Stop()
		for {
			select {
			case <-c.done:
				return
			case <-t.C:
			}
			if c.moved.Load() == 0 {
				continue // never carried anything: the idle timeout covers it
			}
			w := c.lastWrite.Load()
			// Nothing has been answered yet, so there is no stall to measure.
			if w == 0 {
				continue
			}
			// The client is waiting for something that was already asked for.
			if c.lastRead.Load() > w && time.Since(time.Unix(0, w)) > d {
				log.Printf("flow stalled after %d bytes for %s with no answer; closing it so the client retries", c.moved.Load(), d)
				_ = c.Close()
				return
			}
		}
	}()
}

// Close stops the stall watcher as well as the connection. Without the done
// channel the watcher outlived the flow forever.
func (c *idleConn) Close() error {
	if c.done != nil {
		c.doneOnce.Do(func() { close(c.done) })
	}
	return c.Conn.Close()
}

func (c *idleConn) touch() {
	if c.timeout > 0 {
		_ = c.Conn.SetDeadline(time.Now().Add(c.timeout))
	}
}

func (c *idleConn) Read(b []byte) (int, error) {
	n, err := c.Conn.Read(b)
	if n > 0 {
		c.touch()
		c.moved.Add(int64(n))
		now := time.Now().UnixNano()
		c.lastAct.Store(now)
		c.lastWrite.Store(now)
	}
	return n, err
}

func (c *idleConn) Write(b []byte) (int, error) {
	n, err := c.Conn.Write(b)
	if n > 0 {
		c.touch()
		c.moved.Add(int64(n))
		now := time.Now().UnixNano()
		c.lastAct.Store(now)
		c.lastRead.Store(now)
	}
	return n, err
}

// CloseWrite is passed through so splice can still half-close.
func (c *idleConn) CloseWrite() error {
	if cw, ok := c.Conn.(interface{ CloseWrite() error }); ok {
		return cw.CloseWrite()
	}
	return nil
}

// gonetUDP is one UDP flow inside the tunnel, with the client address and the
// SOCKS UDP header to wrap replies in.
type gonetUDP struct {
	conn     net.Conn
	relay    *net.UDPConn
	client   *net.UDPAddr
	key      string
	wantHost string // destination as the client wrote it (a name may stay a name)
	wantPort string
	once     sync.Once
	lastSeen atomic.Int64 // unix nanos; a flow idle for 5 min is closed
}

func (f *gonetUDP) touch() { f.lastSeen.Store(time.Now().UnixNano()) }

func (f *gonetUDP) idleFor() time.Duration {
	ns := f.lastSeen.Load()
	if ns == 0 {
		return 0
	}
	return time.Since(time.Unix(0, ns))
}

func (f *gonetUDP) pumpBack(mu *sync.Mutex, flows map[string]*gonetUDP) {
	buf := make([]byte, 65535)
	for {
		n, err := f.conn.Read(buf)
		if err != nil || n == 0 {
			mu.Lock()
			// Only delete if the map still points at *this* flow: a client
			// that reconnects can reuse the key, and the dying pump used to
			// evict the new flow's entry (and with it the new flow).
			if cur, ok := flows[f.key]; ok && cur == f {
				delete(flows, f.key)
			}
			mu.Unlock()
			return
		}
		if os.Getenv("WASSOX_DEBUG") != "" {
			log.Printf("socksudp: %d bytes back from %s", n, f.conn.RemoteAddr())
		}
		out := append([]byte{0, 0, 0}, f.header()...)
		out = append(out, buf[:n]...)
		_, _ = f.relay.WriteToUDP(out, f.client)
	}
}

// header mirrors the address the client asked for, which is what the client
// matches replies against.
func (f *gonetUDP) header() []byte {
	host, portS := f.wantHost, f.wantPort
	if host == "" {
		ra := f.conn.RemoteAddr().String()
		var err error
		host, portS, err = net.SplitHostPort(ra)
		if err != nil {
			return []byte{1, 0, 0, 0, 0, 0, 0, 0}
		}
	}
	p, _ := strconv.Atoi(portS)
	if ip := net.ParseIP(host); ip != nil {
		if v4 := ip.To4(); v4 != nil {
			return append(append([]byte{1}, v4...), byte(p>>8), byte(p))
		}
		return append(append([]byte{4}, ip.To16()...), byte(p>>8), byte(p))
	}
	b := append([]byte{3, byte(len(host))}, []byte(host)...)
	return append(b, byte(p>>8), byte(p))
}

func (f *gonetUDP) Close() error {
	var err error
	f.once.Do(func() { err = f.conn.Close() })
	return err
}

// parseSOCKSUDPHeader splits a SOCKS5 UDP datagram into destination and
// payload offset.
func parseSOCKSUDPHeader(b []byte) (host, port string, off int, ok bool) {
	if len(b) < 4 || b[0] != 0 || b[1] != 0 {
		return "", "", 0, false
	}
	// RSV is two bytes, FRAG is the third. Fragmentation is not supported by
	// this relay, so a datagram flagged FRAG!=0 is dropped rather than being
	// forwarded as if it were whole (which is why some UDP clients saw
	// corrupted replies).
	if b[2] != 0 {
		return "", "", 0, false
	}
	off = 4
	switch b[3] {
	case 1:
		if len(b) < 8 {
			return "", "", 0, false
		}
		host = net.IP(b[4:8]).String()
		off = 8
	case 4:
		if len(b) < 20 {
			return "", "", 0, false
		}
		host = net.IP(b[4:20]).String()
		off = 20
	case 3:
		if len(b) < 5 {
			return "", "", 0, false
		}
		l := int(b[4])
		if len(b) < 5+l+2 {
			return "", "", 0, false
		}
		host = string(b[5 : 5+l])
		off = 5 + l
	default:
		return "", "", 0, false
	}
	if len(b) < off+2 {
		return "", "", 0, false
	}
	port = strconv.Itoa(int(b[off])<<8 | int(b[off+1]))
	return host, port, off + 2, true
}

func serveHTTPProxy(ctx context.Context, s dialer, addr string) (*http.Server, string, error) {
	if err := checkListenAddr("http proxy", addr); err != nil {
		return nil, "", err
	}
	ln, err := net.Listen("tcp", addr)
	if err != nil {
		return nil, "", err
	}
	h := &httpProxy{d: s}
	srv := &http.Server{Handler: h, ReadHeaderTimeout: 20 * time.Second}
	go func() { _ = srv.Serve(ln) }()
	go func() {
		<-ctx.Done()
		_ = srv.Close()
	}()
	return srv, ln.Addr().String(), nil
}

type httpProxy struct{ d dialer }

func (p *httpProxy) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	if r.Method != http.MethodConnect {
		// Plain HTTP proxying: the request line carries an absolute URL.
		if r.URL != nil && r.URL.Host != "" && (r.URL.Scheme == "http" || r.URL.Scheme == "") {
			p.plain(w, r)
			return
		}
		http.Error(w, "this proxy speaks CONNECT and plain http:// requests", http.StatusMethodNotAllowed)
		return
	}
	target := hostPort(r.Host, "443")
	var up net.Conn
	var err error
	up, err = dialRetry(p.d, target, 3, 6*time.Second)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadGateway)
		return
	}
	hj, ok := w.(http.Hijacker)
	if !ok {
		_ = up.Close()
		http.Error(w, "hijack unsupported", http.StatusInternalServerError)
		return
	}
	client, buf, err := hj.Hijack()
	if err != nil {
		_ = up.Close()
		return
	}
	_, _ = buf.WriteString("HTTP/1.1 200 Connection Established\r\n\r\n")
	_ = buf.Flush()
	// Anything the client already sent after the CONNECT header (a pipelined
	// TLS ClientHello is common) is sitting in the hijacked buffer. Dropping
	// it forced the client to time out and retry.
	if n := buf.Reader.Buffered(); n > 0 {
		early, _ := buf.Reader.Peek(n)
		if len(early) > 0 {
			if _, werr := up.Write(early); werr != nil {
				_ = up.Close()
				_ = client.Close()
				return
			}
			_, _ = buf.Reader.Discard(n)
		}
	}
	ic := &idleConn{Conn: client, timeout: 30 * time.Minute, done: make(chan struct{})}
	ic.touch()
	ic.watchStall(2 * time.Minute)
	splice(ic, up)
}

// plain serves a non-CONNECT proxied request: absolute-URI form, so the whole
// request goes to the origin over a tunnelled connection.
func (p *httpProxy) plain(w http.ResponseWriter, r *http.Request) {
	target := hostPort(r.URL.Host, "80")
	ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
	defer cancel()
	up, err := dialRetry(p.d, target, 2, 6*time.Second)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadGateway)
		return
	}
	defer up.Close()
	// No deadline meant one unresponsive origin parked this handler (and the
	// upstream socket) for ever.
	_ = up.SetDeadline(time.Now().Add(60 * time.Second))
	out := r.Clone(ctx)
	out.RequestURI = ""
	if out.URL.Scheme == "" {
		out.URL.Scheme = "http"
	}
	// Strip every hop-by-hop header, not just Proxy-Connection: forwarding
	// Connection/Keep-Alive/TE/Upgrade to the origin produces responses a
	// proxy is not allowed to relay, and some origins choke on them.
	stripHopByHop(out.Header)
	if err := out.Write(up); err != nil {
		http.Error(w, err.Error(), http.StatusBadGateway)
		return
	}
	resp, err := http.ReadResponse(bufio.NewReader(up), out)
	if err != nil {
		http.Error(w, err.Error(), http.StatusBadGateway)
		return
	}
	defer resp.Body.Close()
	stripHopByHop(resp.Header)
	for k, vv := range resp.Header {
		for _, v := range vv {
			w.Header().Add(k, v)
		}
	}
	w.WriteHeader(resp.StatusCode)
	_, _ = io.Copy(w, resp.Body)
}

// hopByHop are the headers defined as connection-specific (RFC 7230 §6.1).
var hopByHop = []string{"Connection", "Proxy-Connection", "Keep-Alive", "Proxy-Authenticate",
	"Proxy-Authorization", "Te", "Trailer", "Transfer-Encoding", "Upgrade"}

func stripHopByHop(h http.Header) {
	// Connection can name extra headers that are also hop-by-hop.
	for _, named := range h.Values("Connection") {
		for _, f := range strings.Split(named, ",") {
			if f = strings.TrimSpace(f); f != "" {
				h.Del(f)
			}
		}
	}
	for _, k := range hopByHop {
		h.Del(k)
	}
}

// hostPort adds a default port to a host, and stops a bare IPv6 literal from
// turning into "[[::1]]:443".
func hostPort(host, def string) string {
	if host == "" {
		return ":" + def
	}
	if h, p, err := net.SplitHostPort(host); err == nil {
		// SplitHostPort accepts "example.com:abc"; a non-numeric port has to
		// fall back to the default or the dial fails with a confusing message.
		if _, perr := strconv.Atoi(p); perr == nil && p != "" {
			return net.JoinHostPort(h, p)
		}
		return net.JoinHostPort(h, def)
	}
	h := strings.TrimSuffix(strings.TrimPrefix(host, "["), "]")
	return net.JoinHostPort(h, def)
}

// splice copies both directions and, crucially, closes BOTH ends when either
// side finishes. CloseWrite alone leaves the other copy parked forever on a
// peer that will never speak again: that is one leaked goroutine and one leaked
// connection per abandoned request (a browser closing a tab is enough).
func splice(a, b net.Conn) {
	var wg sync.WaitGroup
	wg.Add(2)
	cp := func(dst, src net.Conn) {
		defer wg.Done()
		_, _ = io.Copy(dst, src)
		if cw, ok := dst.(interface{ CloseWrite() error }); ok && hasCloseWrite(dst) {
			// A real half-close: the peer can still answer.
			_ = cw.CloseWrite()
			return
		}
		// No half-close available (a bufConn, a TLS conn): the other direction
		// would otherwise wait forever on a peer that never speaks again.
		_ = a.Close()
		_ = b.Close()
	}
	go cp(a, b)
	go cp(b, a)
	wg.Wait()
	_ = a.Close()
	_ = b.Close()
}

// hasCloseWrite reports whether the CloseWrite above is a real half-close
// rather than an adapter that silently returns nil.
//
// This used to accept *net.TCPConn only. The upstream side of every proxied
// flow is a gVisor (gonet) TCP connection inside the tunnel, which does
// implement CloseWrite — so a client that half-closed (curl completes the
// request and waits for the response) had BOTH sides closed and got a
// truncated reply. Any concrete type that implements CloseWrite is now
// accepted; the buffer adapters (bufConn) and idleConn over a non-TCP conn
// still report false, because there the "half-close" would close everything.
func hasCloseWrite(c net.Conn) bool {
	switch c.(type) {
	case *net.TCPConn:
		return true
	}
	if ic, ok := c.(*idleConn); ok {
		return hasCloseWrite(ic.Conn)
	}
	// bufConn is an in-memory buffer with no socket behind it.
	if _, isBuf := c.(*bufConn); isBuf {
		return false
	}
	if _, ok := c.(interface{ CloseWrite() error }); ok {
		return true
	}
	return false
}

// ------------------------------------------------------------ endpoint scan

type scanResult struct {
	Addr  string `json:"addr"`
	IP    string `json:"ip"`
	Port  int    `json:"port"`
	Note  string `json:"note"`
	OK    bool   `json:"ok"`
	RTTms int64  `json:"rtt_ms"`
	ALPN  string `json:"alpn,omitempty"`
	PinOK bool   `json:"pin_ok"`
	Error string `json:"error,omitempty"`
}

// pool is the embedded Cloudflare MASQUE endpoint list: the consumer bucket, the
// WARP+ bucket and the v6 equivalents. Only 443 is in the pool: see below.
func pool() []scanResult {
	var out []scanResult
	add := func(ip, note string) {
		for _, p := range edgePorts {
			out = append(out, scanResult{Addr: net.JoinHostPort(ip, strconv.Itoa(p)), IP: ip, Port: p, Note: note})
		}
	}
	// One entry per edge address. Adding every port per IP made the caller
	// race the same host against itself.
	for _, last := range []int{1, 2, 3, 6, 7, 8, 10, 12, 16, 20, 24, 186} {
		add("162.159.198."+strconv.Itoa(last), "primary")
	}
	// A spread of the WARP+ range: every edge in it behaves the same, but
	// which single address is reachable from a given network varies, and
	// hand-picking three only covered one network.
	for _, last := range []int{1, 2, 3, 46, 139, 152, 154, 174} {
		add("162.159.199."+strconv.Itoa(last), "warp+ pool")
	}
	for _, ip := range []string{"2606:4700:103::1", "2606:4700:103::2"} {
		add(ip, "v6")
	}
	return out
}

// scan probes every candidate with a TLS 1.3 + ALPN h2 handshake.
func scan(ctx context.Context, cfg *Config, only443 bool, progress func(scanResult)) []scanResult {
	return scanOpts(ctx, cfg, only443, progress, dialOptions{useH2: true})
}

// scanOpts is the option-aware endpoint scan. Reachability used to always use
// the plain Go ClientHello, so a network that rejects that shape reported every
// endpoint dead even when the real fingerprinted connection worked.
func scanOpts(ctx context.Context, cfg *Config, only443 bool, progress func(scanResult), opts dialOptions) []scanResult {
	cands := pool()
	if only443 {
		kept := cands[:0]
		for _, c := range cands {
			if c.Port == 443 {
				kept = append(kept, c)
			}
		}
		cands = kept
	}
	var pinned *ecdsa.PublicKey
	if cfg != nil {
		pinned, _ = parsePEMPublicKey(cfg.EndpointPubKey)
	}

	sem := make(chan struct{}, 32)
	var mu sync.Mutex
	var out []scanResult
	var wg sync.WaitGroup
	for _, c := range cands {
		wg.Add(1)
		go func(c scanResult) {
			defer wg.Done()
			sem <- struct{}{}
			defer func() { <-sem }()
			r := probeOpts(ctx, cfg, c, pinned, opts)
			mu.Lock()
			out = append(out, r)
			mu.Unlock()
			if progress != nil {
				progress(r)
			}
		}(c)
	}
	wg.Wait()
	sort.SliceStable(out, func(i, j int) bool {
		if out[i].OK != out[j].OK {
			return out[i].OK
		}
		if out[i].PinOK != out[j].PinOK {
			return out[i].PinOK
		}
		return out[i].RTTms < out[j].RTTms
	})
	return out
}

// probeUpstream, when set, sends every endpoint probe through a SOCKS5/HTTP
// proxy. On a network where 443 to Cloudflare's ranges is filtered but a working
// proxy exists, this is the only way a scan can report anything useful — it used
// to dial directly and report 0/22 no matter what.
var (
	probeUpstreamMu sync.RWMutex
	probeUpstream   string
)

func setUpstreamForProbes(u string) {
	probeUpstreamMu.Lock()
	probeUpstream = strings.TrimSpace(u)
	probeUpstreamMu.Unlock()
}

func upstreamForProbes() string {
	probeUpstreamMu.RLock()
	defer probeUpstreamMu.RUnlock()
	return probeUpstream
}

func probe(parent context.Context, cfg *Config, c scanResult, pinned *ecdsa.PublicKey) scanResult {
	return probeOpts(parent, cfg, c, pinned, dialOptions{useH2: true})
}

func probeOpts(parent context.Context, cfg *Config, c scanResult, pinned *ecdsa.PublicKey, o dialOptions) scanResult {
	// 3s, not 4: a scan ran 22 of these behind a 32-slot semaphore, and one
	// edge that answers TLS by accepting the SYN and never speaking then sat on
	// the DNS listener (and on the keepalive) for four seconds per attempt.
	ctx, cancel := context.WithTimeout(parent, 3*time.Second)
	defer cancel()

	ident, err := generateIdentity()
	if err != nil {
		c.Error = err.Error()
		return c
	}
	tmp := &Config{PrivateKey: base64.StdEncoding.EncodeToString(ident.sec1)}
	// strict=false on purpose: this config carries no endpoint_pub_key, so a
	// strict pin would fail to parse and every probe would report the endpoint
	// unreachable. The key is compared by hand further down and reported.
	tc, err := pinnedTLS(tmp, masqueSNI, []string{"h2"}, false)
	if err != nil {
		c.Error = err.Error()
		return c
	}
	tc.InsecureSkipVerify = true
	tc.VerifyPeerCertificate = nil // we compare manually, to report rather than fail

	o.endpoint = c.IP
	if o.useCDN {
		if o.cdn.Addr == "" {
			o.cdn.Addr = net.JoinHostPort(c.IP, "443")
		}
		if o.cdn.SNI != "" {
			tc.ServerName = o.cdn.SNI
		}
	}
	start := time.Now()
	var raw net.Conn
	target := c.Addr
	if o.useCDN && o.cdn.Addr != "" {
		target = o.cdn.Addr
	}
	if up := upstreamForProbes(); up != "" {
		o.upstream = up
	}
	raw, err = dialCarrier(ctx, "tcp", target, o)
	if err != nil {
		c.Error = "dial: " + err.Error()
		return c
	}
	defer raw.Close()
	_ = raw.SetDeadline(time.Now().Add(3 * time.Second))

	conn, uconn, err := fingerprintHandshake(ctx, raw, tc, o.fingerprint, o.frag)
	if err != nil {
		c.Error = "handshake: " + err.Error()
		return c
	}
	st := tlsStateOf(conn, uconn)
	c.RTTms = time.Since(start).Milliseconds()
	c.ALPN = st.NegotiatedProtocol
	c.OK = st.NegotiatedProtocol == "h2"
	if !c.OK {
		c.Error = fmt.Sprintf("ALPN %q, want h2", st.NegotiatedProtocol)
	}
	if len(st.PeerCertificates) > 0 && pinned != nil {
		if ec, ok := st.PeerCertificates[0].PublicKey.(*ecdsa.PublicKey); ok {
			c.PinOK = ec.Equal(pinned)
		}
	}
	return c
}

// --------------------------------------------------- data-plane validation

type validateResult struct {
	Addr     string `json:"addr"`
	OK       bool   `json:"ok"`
	Reason   string `json:"reason"`
	EgressIP string `json:"egress_ip,omitempty"`
	Warp     string `json:"warp_state,omitempty"`
	Loc      string `json:"loc,omitempty"`  // ISO country of the exit, from cdn-cgi/trace
	Colo     string `json:"colo,omitempty"` // the Cloudflare datacentre that answered
	Country  string `json:"country,omitempty"`
	Code     int    `json:"http_code,omitempty"`
	TotalMs  int64  `json:"total_ms"`
}

// validate proves the tunnel carries traffic: a real stack is built on it and a
// document is fetched through it. A gateway that answers TLS and then drops
// everything fails here, which is the failure a handshake cannot detect.
func validate(ctx context.Context, cfg *Config, o dialOptions, dns string, mtu int) validateResult {
	// A context alone cannot interrupt a dial parked on a black-holed edge, so
	// the probe runs under a hard ceiling and is abandoned if it overruns.
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	type out struct{ r validateResult }
	done := make(chan out, 1)
	go func() { done <- out{validateInner(ctx, cfg, o, dns, mtu)} }()
	select {
	case r := <-done:
		return r.r
	case <-ctx.Done():
		return validateResult{Addr: o.endpoint, Reason: "no answer within 30s (edge did not respond)"}
	}
}
func validateInner(ctx context.Context, cfg *Config, o dialOptions, dns string, mtu int) validateResult {
	res := validateResult{Addr: o.endpoint}
	start := time.Now()

	tr, err := newTransport(ctx, cfg, o)
	if err != nil {
		res.Reason = "connect: " + err.Error()
		res.TotalMs = time.Since(start).Milliseconds()
		return res
	}
	// Close the transport before the stack: the stack's pumps only unblock
	// when the carrier goes away, and defer runs in the opposite order. This
	// is why a perfectly good endpoint reported "no answer within 30s".
	defer func() {
		_ = tr.Close()
	}()

	st, err := newStack(tr, cfg, dns, mtu)
	if err != nil {
		res.Reason = "stack: " + err.Error()
		res.TotalMs = time.Since(start).Milliseconds()
		return res
	}
	defer func() { _ = tr.Close(); st.Close() }()

	cctx, cancel := context.WithTimeout(ctx, 12*time.Second)
	defer cancel()
	code, body, err := httpGet(cctx, st, "https://connectivitycheck.gstatic.com/generate_204")
	res.Code = code
	if err != nil {
		res.Reason = "handshake ok, tunnel carries nothing: " + short(err)
		res.TotalMs = time.Since(start).Milliseconds()
		return res
	}
	res.OK = code >= 200 && code < 400
	_ = body

	tctx, cancel2 := context.WithTimeout(ctx, 8*time.Second)
	defer cancel2()
	if _, trace, err := httpGet(tctx, st, "https://www.cloudflare.com/cdn-cgi/trace"); err == nil {
		for _, line := range strings.Split(trace, "\n") {
			k, v, ok := strings.Cut(strings.TrimSpace(line), "=")
			if !ok {
				continue
			}
			switch k {
			case "ip":
				res.EgressIP = v
			case "warp":
				res.Warp = v
			case "loc":
				res.Loc = v
				res.Country = countryName(v)
			case "colo":
				res.Colo = v
			}
		}
		if res.Warp == "on" {
			res.OK = true
			res.Reason = "carries traffic, exit is WARP"
		}
	}
	if res.Reason == "" {
		if res.OK {
			res.Reason = "carries traffic"
		} else {
			res.Reason = fmt.Sprintf("unexpected HTTP %d", code)
		}
	}
	res.TotalMs = time.Since(start).Milliseconds()
	return res
}

func httpGet(ctx context.Context, s *Stack, u string) (int, string, error) {
	parsed, err := url.Parse(u)
	if err != nil {
		return 0, "", err
	}
	port := parsed.Port()
	if port == "" {
		if parsed.Scheme == "https" {
			port = "443"
		} else {
			port = "80"
		}
	}
	conn, err := s.dial(ctx, "tcp", net.JoinHostPort(parsed.Hostname(), port))
	if err != nil {
		return 0, "", err
	}
	defer conn.Close()

	// Deadlines on a gVisor socket do not reliably interrupt a blocked read,
	// so a watchdog closes the connection when the context ends. Without this
	// a dead tunnel hung the request forever and the keepalive saw nothing.
	done := make(chan struct{})
	defer close(done)
	go func() {
		select {
		case <-ctx.Done():
			_ = conn.Close()
		case <-done:
		}
	}()
	dl, ok := ctx.Deadline()
	if !ok {
		dl = time.Now().Add(15 * time.Second)
	}
	_ = conn.SetDeadline(dl)

	// 1.1.1.1 stopped answering /cdn-cgi/trace over plain HTTP and now 301s to
	// https, which a hand-rolled HTTP/1.1 client sees as an empty body. Speak
	// TLS inside the tunnel so the probe gets the real answer.
	var rw io.ReadWriter = conn
	if parsed.Scheme == "https" {
		tconn := tls.Client(conn, &tls.Config{
			ServerName: parsed.Hostname(),
			NextProtos: []string{"http/1.1"},
			MinVersion: tls.VersionTLS12,
		})
		if err := tconn.HandshakeContext(ctx); err != nil {
			return 0, "", err
		}
		rw = tconn
	}
	req := "GET " + parsed.RequestURI() + " HTTP/1.1\r\nHost: " + parsed.Host +
		"\r\nConnection: close\r\nUser-Agent: warpnest\r\n\r\n"
	if _, err := io.WriteString(rw, req); err != nil {
		return 0, "", err
	}
	resp, err := http.ReadResponse(bufio.NewReader(rw), nil)
	if err != nil {
		return 0, "", err
	}
	defer resp.Body.Close()
	b, _ := io.ReadAll(io.LimitReader(resp.Body, 4096))
	return resp.StatusCode, string(b), nil
}

func short(err error) string {
	return clip(err.Error(), 140, "…")
}

// ------------------------------------------------------------------- TUN

// runTUN moves raw IP packets between a TUN adapter and the tunnel. On Windows
// this is a Wintun adapter (needs wintun.dll + Administrator); on Linux it is
// /dev/net/tun (needs root).
// serveDoHDNS answers plain DNS queries on a local UDP socket with
// DNS-over-HTTPS through the tunnel. One hop: an application asks 127.0.0.1:53,
// the query leaves as HTTPS to a DoH server inside the tunnel. Nothing on the
// local network ever sees what is being looked up.
func serveDoHDNS(ctx context.Context, r *dohResolver, addr string) (net.PacketConn, error) {
	pc, err := net.ListenPacket("udp", addr)
	if err != nil {
		return nil, err
	}
	go func() {
		<-ctx.Done()
		_ = pc.Close()
	}()
	go func() {
		buf := make([]byte, 1500)
		for {
			n, from, err := pc.ReadFrom(buf)
			if err != nil {
				return
			}
			q := make([]byte, n)
			copy(q, buf[:n])
			go func() {
				cctx, cancel := context.WithTimeout(ctx, 10*time.Second)
				ans, err := r.exchange(cctx, q)
				cancel()
				if err != nil {
					r.failMsg(err)
					f := make([]byte, 12)
					if len(q) >= 12 {
						copy(f, q[:12])
					}
					// SERVFAIL, with the client's own RD bit preserved.
					f[2], f[3] = orWith(q, 0x80), 0x02
					_, _ = pc.WriteTo(f, from)
					return
				}
				if len(ans) > 1500 {
					// Too big for UDP. Set TC so the client retries over TCP;
					// the old flags said TC *and* RCODE 3 (NXDOMAIN), which is
					// a lie: the name exists, the answer just did not fit.
					// Response: QR set, RD copied from the query, RCODE 0.
					f := make([]byte, 12)
					copy(f, q[:12])
					if len(q) >= 12 {
						f[2], f[3] = orWith(q, 0x80), 0x00
						f[2] |= 0x02 // TC
					}
					_, _ = pc.WriteTo(f, from)
					return
				}
				_, _ = pc.WriteTo(ans, from)
			}()
		}
	}()
	return pc, nil
}

// defaultDoHListen keeps the local DNS listener off port 53 unless there is
// reason to think it can bind it: on Linux/macOS below 1024 needs root, and a
// failing bind only produces a warning nobody asked for. 5353 is reachable for
// any client and needs no privileges. Windows allows 53, so it keeps it.
func defaultDoHListen() string {
	if runtime.GOOS == "windows" {
		return "127.0.0.1:53"
	}
	return "127.0.0.1:5353"
}

// setIfaceDNS points the TUN adapter at a DNS server. Windows has per-adapter
// DNS through netsh; Linux does not have an equivalent that works everywhere
// (systemd-resolved, NetworkManager and plain resolv.conf all disagree), so
// nothing is changed there. Rewriting /etc/resolv.conf from a proxy would break
// the machine's DNS for as long as the tunnel is down, which is exactly the
// failure mode people complain about.
func setIfaceDNS(iface, server string) error {
	if runtime.GOOS == "windows" {
		return shell("netsh", "interface", "ipv4", "set", "dnsservers", "name="+iface, "static", server, "primary")
	}
	return nil
}

func runTUN(ctx context.Context, cfg *Config, tr ipTransport, iface string, mtu int, full bool, endpoint, dohMode, dohAddr string) error {
	if mtu < 1280 {
		mtu = 1280
	}
	dev, err := wgtun.CreateTUN(iface, mtu)
	if err != nil {
		return fmt.Errorf("create TUN %q: %w (Windows: wintun.dll missing? Linux: need root?)", iface, err)
	}
	defer dev.Close()
	name, _ := dev.Name()

	if err := assignAddresses(name, cfg.IPv4, cfg.IPv6); err != nil {
		return err
	}
	// The adapter's DNS server must be reachable *through the tunnel*. This
	// used to point at 127.0.0.1, but the TUN branch of start() never runs a
	// resolver on that address (a second netstack on the same transport would
	// fight the TUN pumps), so every lookup went to a dead port and TUN mode
	// had no DNS at all. Point at a resolver the tunnel carries instead.
	if dohMode != "off" {
		server := dohAddr
		if server == "" || server == "auto" || server == "off" || strings.Contains(server, ":") {
			server = "1.1.1.1"
		}
		if err := setIfaceDNS(name, server); err != nil {
			log.Printf("WARNING: could not point the adapter at %s: %v", server, err)
		} else {
			log.Printf("DNS: adapter %s -> %s (carried inside the tunnel)", name, server)
		}
	}
	// Pin FIRST. This ran after addDefaultRoutes, which left a window where the
	// tunnel's own transport was routed into the tunnel it feeds — every
	// handshake attempt in that window died with no explanation.
	if err := pinEndpointRoute(endpoint); err != nil {
		log.Printf("WARNING: could not pin the endpoint route: %v", err)
	} else {
		// Removing it on the way out: a leftover /32 for the edge is invisible
		// until the next network change, then it black-holes that address.
		defer unpinEndpointRoute(endpoint)
	}
	if full {
		if err := addDefaultRoutes(name); err != nil {
			log.Printf("WARNING: routes: %v", err)
		}
		defer delDefaultRoutes(name)
	}
	log.Printf("TUN %s up: %s / %s, mtu %d", name, cfg.IPv4, cfg.IPv6, mtu)

	// mtu+offset, like the stack pump: a datagram can carry slightly more than
	// the link MTU, and a short buffer turned that into a read error that killed
	// the pump permanently.
	tunOff := tunOffset()
	buf := make([]byte, mtu+tunOff+256)
	bufs := [][]byte{buf}
	sizes := []int{0}
	errCh := make(chan error, 2)

	go func() {
		for {
			if _, err := dev.Read(bufs, sizes, tunOff); err != nil {
				select {
				case errCh <- err:
				default:
				}
				return
			}
			if sizes[0] == 0 {
				continue
			}
			pkt := make([]byte, sizes[0])
			copy(pkt, buf[tunOff:tunOff+sizes[0]])
			icmpMsg, err := tr.WritePacket(pkt)
			if err != nil {
				select {
				case errCh <- err:
				default:
				}
				return
			}
			// Same as the stack pump: hand the "packet too big" answer back to
			// the adapter so the OS shrinks the packet instead of retrying it.
			if len(icmpMsg) > 0 {
				framed := make([]byte, tunOff+len(icmpMsg))
				copy(framed[tunOff:], icmpMsg)
				if _, werr := dev.Write([][]byte{framed}, tunOff); werr != nil {
					log.Printf("TUN: could not return the \"packet too big\" notice: %v", werr)
				}
			}
		}
	}()
	go func() {
		b := make([]byte, tunOff+mtu+256)
		for {
			n, err := tr.ReadPacket(b[tunOff:], true)
			if err != nil {
				select {
				case errCh <- err:
				default:
				}
				return
			}
			if n == 0 {
				continue
			}
			if _, err := dev.Write([][]byte{b[:tunOff+n]}, tunOff); err != nil {
				select {
				case errCh <- err:
				default:
				}
				return
			}
		}
	}()

	select {
	case <-ctx.Done():
		// Closing the device is what unblocks the pumps: they sit in a
		// blocking Read/ReadPacket and never notice the context. Wait for them
		// only briefly — the tunnel->adapter pump stays parked in ReadPacket
		// until the *transport* closes, so waiting for two values hung Ctrl-C
		// and delDefaultRoutes never ran.
		_ = dev.Close()
		deadline := time.After(3 * time.Second)
		waiting := 2
		for waiting > 0 {
			select {
			case <-errCh:
				waiting--
			case <-deadline:
				waiting = 0
			}
		}
		return nil
	case err := <-errCh:
		_ = dev.Close()
		return err
	}
}

func shell(cmd string, args ...string) error {
	out, err := exec.Command(cmd, args...).CombinedOutput()
	if err != nil {
		return fmt.Errorf("%s %s: %v: %s", cmd, strings.Join(args, " "), err, strings.TrimSpace(string(out)))
	}
	return nil
}

// tunOffset is the headroom asked of the TUN device on Linux. WireGuard-style
// adapters expect the caller to leave room for their own header; asking for
// offset 0 made every packet start at byte 0 of the buffer, which works but
// forces the driver to copy.
func tunOffset() int {
	if runtime.GOOS == "linux" {
		return 16
	}
	return 0
}

func assignAddresses(iface, v4, v6 string) error {
	if runtime.GOOS == "windows" {
		if v4 != "" {
			// A /32 like Linux uses for a point-to-point tun address. The old
			// 255.255.255.0 made the whole /24 look on-link, so neighbours in
			// that range were ARP'd on the tunnel adapter instead of routed.
			if err := shell("netsh", "interface", "ipv4", "set", "address", "name="+iface, "static", v4, "255.255.255.255"); err != nil {
				return err
			}
		}
		if v6 != "" {
			_ = shell("netsh", "interface", "ipv6", "set", "address", "name="+iface, v6)
		}
		return nil
	}
	if v4 != "" {
		if err := shell("ip", "addr", "add", v4+"/32", "dev", iface); err != nil {
			return err
		}
	}
	if v6 != "" {
		_ = shell("ip", "addr", "add", v6+"/128", "dev", iface)
	}
	return shell("ip", "link", "set", "dev", iface, "up")
}

func addDefaultRoutes(iface string) error {
	if runtime.GOOS == "windows" {
		// Two /1 routes beat the existing default route without deleting it,
		// so a crash cannot leave the machine without a gateway.
		for _, r := range []string{"0.0.0.0/1", "128.0.0.0/1"} {
			if err := shell("netsh", "interface", "ipv4", "add", "route", r, "name="+iface, "metric=1", "store=active"); err != nil {
				return err
			}
		}
		for _, r := range []string{"::/1", "8000::/1"} {
			_ = shell("netsh", "interface", "ipv6", "add", "route", r, "name="+iface, "metric=1", "store=active")
		}
		return nil
	}
	for _, r := range []string{"0.0.0.0/1", "128.0.0.0/1"} {
		if err := shell("ip", "route", "add", r, "dev", iface); err != nil {
			return err
		}
	}
	// IPv6 was simply not routed, so every v6 connection bypassed the tunnel.
	for _, r := range []string{"::/1", "8000::/1"} {
		_ = shell("ip", "-6", "route", "add", r, "dev", iface)
	}
	return nil
}

func delDefaultRoutes(iface string) {
	if runtime.GOOS == "windows" {
		for _, r := range []string{"0.0.0.0/1", "128.0.0.0/1"} {
			_ = shell("netsh", "interface", "ipv4", "delete", "route", r, "name="+iface, "store=active")
		}
		for _, r := range []string{"::/1", "8000::/1"} {
			_ = shell("netsh", "interface", "ipv6", "delete", "route", r, "name="+iface, "store=active")
		}
		return
	}
	for _, r := range []string{"0.0.0.0/1", "128.0.0.0/1"} {
		_ = shell("ip", "route", "del", r, "dev", iface)
	}
	for _, r := range []string{"::/1", "8000::/1"} {
		_ = shell("ip", "-6", "route", "del", r, "dev", iface)
	}
}

// pinEndpointRoute keeps the MASQUE transport off the tunnel it feeds.
func pinEndpointRoute(endpoint string) error {
	ip := net.ParseIP(endpoint)
	if ip == nil {
		return fmt.Errorf("%q is not an IP", endpoint)
	}
	if runtime.GOOS == "windows" {
		// Column 0 is Publish, not Prefix: the real layout is
		//   Publish  Type  Met  Prefix  Idx  Gateway/Interface Name
		// so the old f[0] == "0.0.0.0/0" test never matched and this always
		// failed, leaving -full to route the tunnel's own packets into itself.
		// Fields are scanned instead of indexed so a localized header does not
		// matter: the default route is the row whose 4th field is 0.0.0.0/0.
		out, err := exec.Command("netsh", "interface", "ipv4", "show", "route").Output()
		if err != nil {
			return err
		}
		for _, line := range strings.Split(string(out), "\n") {
			f := strings.Fields(line)
			if len(f) < 5 {
				continue
			}
			if f[3] == "0.0.0.0/0" || f[2] == "0.0.0.0/0" {
				idx, gw := f[4], f[5%len(f)]
				if len(f) >= 6 {
					gw = f[5]
				}
				if ip.To4() != nil {
					return shell("netsh", "interface", "ipv4", "add", "route", ip.String()+"/32",
						"interface="+idx, "nexthop="+gw, "metric=1", "store=active")
				}
				return shell("netsh", "interface", "ipv6", "add", "route", ip.String()+"/128",
					"interface="+idx, "nexthop="+gw, "metric=1", "store=active")
			}
		}
		return errors.New("no default gateway found")
	}
	dev, gw, err := linuxDefaultRoute()
	if err != nil {
		return err
	}
	return shell("ip", "route", "add", ip.String()+"/32", "via", gw, "dev", dev)
}

// unpinEndpointRoute removes what pinEndpointRoute added.
func unpinEndpointRoute(endpoint string) {
	ip := net.ParseIP(endpoint)
	if ip == nil {
		return
	}
	suffix := "/32"
	if ip.To4() == nil {
		suffix = "/128"
	}
	if runtime.GOOS == "windows" {
		fam := "ipv4"
		if ip.To4() == nil {
			fam = "ipv6"
		}
		_ = shell("netsh", "interface", fam, "delete", "route", ip.String()+suffix, "store=active")
		return
	}
	_ = shell("ip", "route", "del", ip.String()+suffix)
}

func linuxDefaultRoute() (dev, gw string, err error) {
	out, err := exec.Command("ip", "route", "show", "default").Output()
	if err != nil {
		return "", "", err
	}
	f := strings.Fields(string(out))
	for i := 0; i < len(f)-1; i++ {
		if f[i] == "via" {
			gw = f[i+1]
		}
		if f[i] == "dev" {
			dev = f[i+1]
		}
	}
	if gw == "" || dev == "" {
		return "", "", errors.New("could not parse the default route")
	}
	return dev, gw, nil
}

// ------------------------------------------------------------- app + GUI

type app struct {
	lifecycle sync.Mutex // serialize Start/Stop until the preceding run has exited
	runDone   chan struct{}
	// alive/probes drive the connect tunnel keepalive (see probeTunnel).
	alive  aliveTracker
	probes atomic.Int64
	// baseCtx outlives individual HTTP requests: a start is triggered by a
	// request but must keep running long after the response is written.
	baseCtx context.Context
	mu      sync.Mutex
	// gen increments on every start/stop. A finishing goroutine only resets
	// shared state if it is still the current generation, so a stale attempt
	// can never clobber a newer one or leave "already running" stuck.
	gen     uint64
	dir     string
	cfg     *Config
	phase   string
	errMsg  string
	options options
	scanRes []scanResult
	valid   validateResult
	geo     []validateResult
	running bool
	// carried is set the first time this session actually moves a request.
	// Before that, a failed probe means "still warming up", not "dead" — the
	// edge swallows traffic for up to ~90s on a fresh CONNECT-IP session.
	carried atomic.Bool
	upAt    time.Time
	logs    []string
	cancel  context.CancelFunc
	// profs is the saved-profile store and profile is the name currently
	// selected, so Start can say "profile X" and the GUI can highlight it.
	profs    *profileStore
	profile  string
	tr       ipTransport
	eng      *engineHandle
	inner    *Stack
	proxyAdr string
	httpAdr  string
	since    time.Time
	rx, tx   int64
}

type options struct {
	Mode string `json:"mode"`
	// Protocol is what the user picks: "masque", "masque-in-masque", "warp".
	// It is translated into Engine + Inner by engineFor(warpnest's own vocabulary
	// leaked into the GUI as six engine names, which forced a user to know which
	// one meant "MASQUE inside MASQUE").
	Protocol string `json:"protocol,omitempty"`
	// Winbox picks which OS-side path carries the tunnel: on Windows the default
	// is the built-in Wintun device, on Linux/macOS the userspace stack.
	Winbox string `json:"winbox,omitempty"`
	// Carrier is the *outer* hop: "" or "direct" (straight to Cloudflare) or
	// "psiphon" (MASQUE/WARP is carried through Psiphon). It is never the other
	// way round: Psiphon is not a transport for WARP to run inside.
	Carrier string `json:"carrier,omitempty"`
	// PsiphonOn is the same choice as Carrier=="psiphon", kept as a bool because
	// a GUI checkbox is easier to reason about than a string.
	PsiphonOn   bool   `json:"psiphon_on,omitempty"`
	Loc         string `json:"loc,omitempty"` // Psiphon egress region for the carrier
	Engine      string `json:"engine"`        // derived: masque | wg | mim
	UseH2       bool   `json:"use_http2"`
	Endpoint    string `json:"endpoint"`
	Frag        string `json:"frag"`
	Upstream    string `json:"upstream"`     // socks5://host:port | http://host:port
	Psiphon     string `json:"psiphon"`      // path to a Psiphon console client
	PsiphonData string `json:"psiphon_data"` // Psiphon client state directory
	// Lantern is a separate client with its own servers and its own login.
	// It is not a carrier for WARP: user traffic leaves through Lantern's
	// SOCKS/HTTP ports, exactly like the psiphon engine hands flows to the
	// Psiphon client.
	Lantern     string `json:"lantern"`      // path to the lantern-headless binary
	LanternData string `json:"lantern_data"` // Lantern state directory (holds the auth token)
	// LanternAuth is "email:password" (login once) or "signup:email:password".
	// Never serialised: /api/status returned it, so the user's password was in
	// every poll of the GUI's own status endpoint. Use -lantern-auth or the
	// WARPNEST_LANTERN_AUTH environment variable instead.
	LanternAuth string `json:"-"`
	Region      string `json:"region"`  // Psiphon egress region, e.g. US
	Inner       string `json:"inner"`   // second-hop endpoint for mim/wg
	WGPort      int    `json:"wg_port"` // WireGuard port for engine wg
	Socks       string `json:"socks"`
	HTTP        string `json:"http"`
	Iface       string `json:"iface"`
	MTU         int    `json:"mtu"`
	Full        bool   `json:"full"`
	DNS         string `json:"dns"`
	DoH         string `json:"doh"`        // DoH server URL, "auto" or "off"
	DoHListen   string `json:"doh_listen"` // local UDP DNS served from DoH ("" = off)
	DoHVia      string `json:"doh_via"`    // "host" (default) or "tunnel"
	SNI         string `json:"sni"`
	// TLS fingerprint to imitate (chrome|firefox|safari|edge|ios|android|random),
	// and an optional CDN front door (vercel|netlify|fastly|cloudflare|https://host/path).
	Fingerprint string `json:"fingerprint"`
	CDN         string `json:"cdn"`
	NoWarm      bool   `json:"no_warm"`

	// SSTPHost / SSTPUser / SSTPPass are the MS-SSTP import form: a DDNS hostname
	// and a login, as VPN Gate's own how-to describes them. The password is not
	// serialised for the same reason LanternAuth is not: /api/status is polled by
	// the GUI and must never carry it.
	SSTPHost string `json:"sstp_host,omitempty"`
	SSTPUser string `json:"sstp_user,omitempty"`
	SSTPPass string `json:"-"`
}

func defaultOptions() options {
	return options{
		Mode:   "proxy",
		Engine: "masque",
		// HTTP/2 is the carrier the CLI defaults to, and the GUI checkbox is
		// ticked by default. Leaving UseH2 false here meant Validate and
		// Generate probed UDP/HTTP3 — on a network with UDP blocked a perfectly
		// good key looked dead, and the answer contradicted the checkbox.
		UseH2: true,
		Frag:  "off",
		Socks: "127.0.0.1:1080",
		HTTP:  "127.0.0.1:8080",
		Iface: "warpnest",
		MTU:   1280,
		Full:  true,
		DNS:   "1.1.1.1",
		DoH:   "auto",
		SNI:   masqueSNI,
	}
}

func (a *app) setPhase(p, errMsg string) {
	a.mu.Lock()
	a.phase = p
	if errMsg != "" {
		a.errMsg = errMsg
	}
	a.mu.Unlock()
}

// resumePhase puts the spinner back where it belongs after a one-off action.
// These functions all ended with setPhase("idle") even while a tunnel was
// running, which disabled Stop in the GUI and made a live proxy look idle.
func (a *app) resumePhase() {
	a.mu.Lock()
	running := a.running
	a.mu.Unlock()
	if running {
		a.setPhase("running", "")
		return
	}
	a.setPhase("idle", "")
}

// clearErr drops a stale error message. It was only ever cleared by start() and
// register(), so after Stop the GUI kept showing the last failure for ever.
func (a *app) clearErr() {
	a.mu.Lock()
	a.errMsg = ""
	a.mu.Unlock()
}

func (a *app) logf(format string, args ...any) {
	msg := fmt.Sprintf(format, args...)
	log.Print(msg)
	a.mu.Lock()
	a.logs = append(a.logs, time.Now().Format("15:04:05")+"  "+msg)
	if len(a.logs) > 300 {
		a.logs = a.logs[len(a.logs)-300:]
	}
	a.mu.Unlock()
}

// scanSnapshot copies the last scan so the connection loop can use it
// without holding the mutex across network calls.
func (a *app) scanSnapshot() []scanResult {
	a.mu.Lock()
	defer a.mu.Unlock()
	out := make([]scanResult, len(a.scanRes))
	copy(out, a.scanRes)
	return out
}

func (a *app) status() map[string]any {
	a.mu.Lock()
	defer a.mu.Unlock()
	st := map[string]any{
		"phase":     a.phase,
		"error":     a.errMsg,
		"running":   a.running,
		"profile":   a.profile,
		"hasDevice": a.cfg != nil,
		// options is returned as-is for the GUI's inputs; LanternAuth is
		// excluded by its json:"-" tag, so no secret is echoed back.
		"options":   a.options,
		"scanCount": len(a.scanRes),
		"logs":      a.logs,
		"mode":      a.options.Mode,
		"engine":    a.options.Engine,
		"upstream":  a.options.Upstream,
		"hasWG":     a.cfg != nil && a.cfg.WGPrivate != "",
		"socks":     a.proxyAdr,
		"http":      a.httpAdr,
	}
	if a.cfg != nil {
		st["deviceId"] = a.cfg.ID
		st["ipv4"] = a.cfg.IPv4
		st["ipv6"] = a.cfg.IPv6
		st["endpoint"] = a.cfg.EndpointH2V4
	}
	alive := 0
	for _, r := range a.scanRes {
		if r.OK {
			alive++
		}
	}
	st["scanAlive"] = alive
	st["uptime"] = int64(0)
	if a.running && !a.since.IsZero() {
		st["uptime"] = int64(time.Since(a.since).Seconds())
	}
	st["validated"] = a.valid
	// status() already holds a.mu (see the top of the function): copying here
	// must not lock again, or the handler deadlocks and the GUI just hangs.
	g := make([]validateResult, len(a.geo))
	copy(g, a.geo)
	st["geo"] = g
	return st
}

// register mints or reuses the device. ask is consulted before a *replacement*
// is spent on a device the edge rejected; it is nil on the CLI path, which is
// already an explicit command.
func (a *app) register(ctx context.Context, force bool) error {
	return a.registerAsk(ctx, force, nil)
}

func (a *app) registerAsk(ctx context.Context, force bool, ask func() bool) error {
	a.mu.Lock()
	have := a.cfg
	a.mu.Unlock()
	if have != nil && have.PrivateKey == "" {
		a.mu.Lock()
		a.cfg = nil
		a.mu.Unlock()
		have = nil
	}
	if have != nil && !force {
		// The whole point of saving the device is not to spend another one on
		// every click, and Cloudflare rate-limits registrations. Say whether
		// the saved key still works, so "do I need a new one?" has an answer.
		a.clearErr()
		a.setPhase("validating", "")
		a.logf("a device is already saved (%s). Checking it instead of spending a new one...", shortID(have.ID))
		ep := have.EndpointH2V4
		if ep == "" {
			ep = defaultH2V4
		}
		cctx, cancel := context.WithTimeout(ctx, 20*time.Second)
		// Read the options under the lock: this ran unlocked while Start wrote
		// them, which is a data race on a struct full of strings.
		a.mu.Lock()
		opts := a.options
		a.mu.Unlock()
		r := validate(cctx, have, dialOptions{endpoint: ep, useH2: opts.UseH2, sni: opts.SNI,
			frag: opts.Frag, fingerprint: opts.Fingerprint}, "1.1.1.1", 1280)
		cancel()
		if r.OK {
			a.mu.Lock()
			a.valid = r
			a.mu.Unlock()
			a.logf("the saved key WORKS (exit %s, %s). Reusing it — no new device was created.",
				r.Loc, r.Country)
			a.resumePhase()
			return nil
		}
		// A saved key that does not work is the one case where registering a
		// new device is the right move — but only when the *identity* is dead.
		// Previously any failure (offline, UDP blocked, edge down, a timeout)
		// fell through and silently spent a new device, overwriting a key that
		// was perfectly good.
		if !identityDead(r.Reason) {
			a.logf("the saved key could not be checked (%s) — this is not an identity problem, "+
				"so the saved device is kept. Fix the network and press Generate again.", short2(r.Reason))
			a.setPhase("error", "could not reach the edge to check the saved key: "+short2(r.Reason))
			return fmt.Errorf("saved key not verified: %s", short2(r.Reason))
		}
		// The message always promised it would ask before spending a device.
		// It never did. Ask now: without an explicit force, a rejected identity
		// stops here and says exactly what to do.
		a.logf("the edge says this identity is no longer valid (%s).", short2(r.Reason))
		if ask == nil || !ask() {
			a.setPhase("error", "the saved device was rejected by the edge ("+short2(r.Reason)+
				"). Nothing was spent: press \"New device\" (or run -register) to mint a replacement.")
			return fmt.Errorf("saved device rejected by the edge; not replacing it without confirmation")
		}
		a.logf("Registering a replacement device now.")
	}

	// Explicit warning the first time a device is created at all.
	a.mu.Lock()
	firstEver := a.cfg == nil
	oldCfg := a.cfg
	a.mu.Unlock()
	if firstEver || force {
		a.logf("NOTE: a WARP device is a limited resource. One is enough for good; " +
			"Cloudflare rate-limits this endpoint and starts answering 400 when it is " +
			"asked for too many. Generate reuses the saved key — only New device makes another.")
	}
	a.setPhase("registering", "")
	a.clearErr()
	cfg, err := register(ctx, "warpnest", "PC", "en_US", "")
	if err != nil {
		a.setPhase("error", err.Error())
		return err
	}
	// Keep the old identity reachable: a replacement that was spent for a
	// transient reason is recoverable from config.json.bak.
	if oldCfg != nil {
		if b, berr := json.MarshalIndent(oldCfg, "", "  "); berr == nil {
			_ = os.WriteFile(filepath.Join(a.dir, "config.json.bak"), append(b, '\n'), 0o600)
			a.logf("previous device saved to %s", filepath.Join(a.dir, "config.json.bak"))
		}
	}
	if err := saveConfig(a.dir, cfg); err != nil {
		a.setPhase("error", err.Error())
		return err
	}
	a.mu.Lock()
	a.cfg = cfg
	a.options.Endpoint = cfg.EndpointH2V4
	a.mu.Unlock()
	a.logf("device %s enrolled (ipv4 %s)", cfg.ID, cfg.IPv4)
	a.resumePhase()
	return nil
}

// applyUISettings stores the settings the browser sent, so a one-off action
// (Validate, Generate) probes what the user is looking at rather than what was
// last used by Start. Empty fields keep their current value.
func (a *app) applyUISettings(useH2 *bool, frag, upstream, fingerprint string) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if useH2 != nil {
		a.options.UseH2 = *useH2
	}
	if frag != "" {
		a.options.Frag = frag
	}
	if upstream != "" {
		a.options.Upstream = upstream
	}
	if fingerprint != "" {
		a.options.Fingerprint = fingerprint
	}
}

func (a *app) applyUICDN(cdn string) {
	if cdn == "" {
		return
	}
	a.mu.Lock()
	a.options.CDN = cdn
	a.mu.Unlock()
}

func (a *app) scanNow(ctx context.Context, only443 bool) ([]scanResult, error) {
	a.mu.Lock()
	cfg := a.cfg
	curOpts := a.options
	// Is a tunnel live? The scan runs CONNECT-IP handshakes against every
	// endpoint in the pool, and the TLS session a scan opens *is* an enrolled
	// device. Doing that with the live tunnel's identity makes the edge see a
	// second session for that device: the running tunnel's carrier gets torn
	// down or refused (400), the scan then reports 0/22 because the identity is
	// now rate-limited, and the user finds a working proxy dead after pressing
	// a button that was supposed to just list endpoints.
	busy := a.running
	haveCfg := cfg != nil
	a.mu.Unlock()
	// A scan does NOT need a device: every probe mints a throwaway identity and
	// only inspects the endpoint's certificate. Refusing to scan before a device
	// existed made "it cannot even search endpoints" — the reachability test was
	// gated on a registration it never uses, so a network that blocks
	// api.cloudflareclient.com left the app unable to even list live edges.
	if !haveCfg {
		a.logf("scanning without a device: reachability needs only a TLS handshake, " +
			"not an enrolled device")
	}
	var scanCfg *Config
	if !haveCfg {
		// Reachability only: no device means no pin to compare, nothing else.
		scanCfg = &Config{}
	} else if busy {
		// Reachability only needs the handshake, and the handshake only needs
		// *an* identity. The scan used to reuse the live one (see above); it now
		// mints a throwaway identity per probe (as every other endpoint walk in
		// this file already does), so scanning while connected is safe.
		scanCfg = &Config{PrivateKey: cfg.PrivateKey, EndpointPubKey: cfg.EndpointPubKey}
		a.logf("scanning while the tunnel is up: reachability uses a throwaway identity per probe, " +
			"so the live session on this device is not disturbed")
	} else {
		scanCfg = cfg
	}
	// The GUI's Upstream field is the only way to reach anything on a filtered
	// network, so probes (and the API call a registration makes) go through it.
	a.mu.Lock()
	up := a.options.Upstream
	a.mu.Unlock()
	setUpstreamForProbes(up)
	os.Setenv("WARPNEST_UPSTREAM", up) // empty clears it

	a.clearErr()
	a.setPhase("scanning", "")
	res := scanOpts(ctx, scanCfg, only443, nil, dialOptions{
		useH2: curOpts.UseH2, frag: curOpts.Frag, upstream: up, fingerprint: curOpts.Fingerprint,
	})
	a.mu.Lock()
	a.scanRes = res
	// Suggest, never override. This used to replace the user's chosen endpoint
	// with whatever answered first, so a deliberate choice (or an endpoint the
	// user was testing) silently disappeared after every scan.
	selected := a.options.Endpoint
	if selected == "" {
		for _, r := range res {
			if r.OK && r.PinOK {
				selected = r.IP
				break
			}
		}
		if selected == "" {
			for _, r := range res {
				if r.OK {
					selected = r.IP
					break
				}
			}
		}
		a.options.Endpoint = selected
	}
	a.mu.Unlock()
	alive := 0
	for _, r := range res {
		if r.OK {
			alive++
		}
	}
	a.logf("scan: %d/%d reachable, endpoint stays %s (TLS+h2 only: says nothing about UDP/H3)", alive, len(res), selected)
	a.resumePhase()
	if alive == 0 {
		return res, errors.New("nothing in the pool answered: 443/tcp to Cloudflare looks blocked")
	}
	return res, nil
}

// countryName turns the ISO code cdn-cgi/trace reports into something a person
// recognises. Anything unknown is passed through unchanged.
func countryName(cc string) string {
	if n, ok := countryCodes[strings.ToUpper(cc)]; ok {
		return n
	}
	return cc
}

var countryCodes = map[string]string{
	"DE": "Germany", "FR": "France", "NL": "Netherlands", "GB": "United Kingdom",
	"SE": "Sweden", "PL": "Poland", "CH": "Switzerland", "AT": "Austria",
	"BE": "Belgium", "DK": "Denmark", "NO": "Norway", "FI": "Finland",
	"IE": "Ireland", "ES": "Spain", "IT": "Italy", "PT": "Portugal",
	"CZ": "Czechia", "RO": "Romania", "HU": "Hungary", "BG": "Bulgaria",
	"UA": "Ukraine", "TR": "Turkey", "US": "United States", "CA": "Canada",
	"BR": "Brazil", "IN": "India", "JP": "Japan", "SG": "Singapore",
	"AU": "Australia", "AE": "United Arab Emirates", "IL": "Israel",
	"LT": "Lithuania", "LV": "Latvia", "EE": "Estonia", "SK": "Slovakia",
	"SI": "Slovenia", "HR": "Croatia", "RS": "Serbia", "GR": "Greece",
	"LU": "Luxembourg", "IS": "Iceland", "MD": "Moldova", "AL": "Albania",
	"AM": "Armenia", "GE": "Georgia", "KZ": "Kazakhstan", "HK": "Hong Kong",
	"KR": "South Korea", "TW": "Taiwan", "ZA": "South Africa", "NG": "Nigeria",
	"KE": "Kenya", "EG": "Egypt", "SA": "Saudi Arabia", "MX": "Mexico",
	"AR": "Argentina", "CL": "Chile", "CO": "Colombia", "PE": "Peru",
}

// quickProbe checks whether an endpoint carries traffic, with a short bound.
// Used to pick a starting endpoint so Start does not commit to a dead one.
func quickProbe(ctx context.Context, cfg *Config, endpoint string, h2 bool, sni, frag string) (bool, string) {
	return quickProbeOpts(ctx, cfg, endpoint, dialOptions{endpoint: endpoint, useH2: h2, sni: sni, frag: frag})
}

// quickProbeOpts probes an endpoint with exactly the options the real dial
// will use. The plain quickProbe dropped fingerprint and CDN, so an endpoint
// walk under `-fingerprint chrome -cdn ...` probed with the default Go hello
// (which the edge answers with 400 in 26ms) and skipped every working
// endpoint as dead.
func quickProbeOpts(ctx context.Context, cfg *Config, endpoint string, o dialOptions) (bool, string) {
	vctx, cancel := context.WithTimeout(ctx, 14*time.Second)
	defer cancel()
	o.endpoint = endpoint
	if o.useCDN && o.cdn.Addr == "" {
		o.cdn.Addr = net.JoinHostPort(endpoint, "443")
	}
	r := validate(vctx, cfg, o, "1.1.1.1", 1280)
	return r.OK, r.Reason
}

// validateOver runs the trace probe on a transport that is already up, so any
// engine can be measured with the same yardstick.
func validateOver(ctx context.Context, tr ipTransport, cfg *Config, dns string, mtu int) validateResult {
	return validateOverEngine(ctx, tr, cfg, nil, "", dns, mtu)
}

func validateOverEngine(ctx context.Context, tr ipTransport, cfg *Config, h *engineHandle, engine, dns string, mtu int) validateResult {
	ctx, cancel := context.WithTimeout(ctx, 35*time.Second)
	defer cancel()
	done := make(chan validateResult, 1)
	go func() { done <- validateOverInner(ctx, tr, stackConfig(cfg, h, engine), dns, mtu) }()
	select {
	case r := <-done:
		return r
	case <-ctx.Done():
		return validateResult{Reason: "no answer within 35s (tunnel did not carry the probe)"}
	}
}

func validateOverInner(ctx context.Context, tr ipTransport, cfg *Config, dns string, mtu int) validateResult {
	res := validateResult{}
	// The transport belongs to the caller: closing it here killed the tunnel
	// the check was running on, which is why "-validate -engine wg" always
	// failed after 35s.
	st, err := newStack(tr, cfg, dns, mtu)
	if err != nil {
		res.Reason = "stack: " + err.Error()
		return res
	}
	defer st.Close()
	ctx, cancel := context.WithTimeout(ctx, 30*time.Second)
	defer cancel()
	_, body, err := httpGet(ctx, st, "https://1.1.1.1/cdn-cgi/trace")
	if err != nil {
		res.Reason = "probe: " + err.Error()
		return res
	}
	// An empty body proves nothing: only a parsed egress counts as carrying
	// traffic. Requiring ip= stops a 204/empty answer being read as success.
	res.Reason = "the probe came back empty"
	for _, line := range strings.Split(strings.TrimSpace(body), "\n") {
		k, v, ok := strings.Cut(strings.TrimSpace(line), "=")
		if !ok {
			continue
		}
		switch k {
		case "ip":
			res.EgressIP = v
		case "warp":
			if v != "" {
				res.Warp = v
				res.OK = v == "on"
			}
		case "loc":
			res.Loc = v
			res.Country = countryName(v)
		case "colo":
			res.Colo = v
		}
	}
	switch {
	case res.EgressIP == "":
		res.OK = false
		res.Reason = "the tunnel answered without a trace body (no ip= line)"
	case res.Warp == "on":
		res.OK = true
		res.Reason = "carries traffic, exit is WARP"
	default:
		res.OK = true
		res.Reason = "carries traffic (warp=" + res.Warp + ")"
	}
	return res
}

func (a *app) validateNow(ctx context.Context) (validateResult, error) {
	a.mu.Lock()
	cfg, opts := a.cfg, a.options
	a.mu.Unlock()
	if cfg == nil {
		return validateResult{}, errors.New("no device yet")
	}
	if opts.Endpoint == "" {
		opts.Endpoint = cfg.EndpointH2V4
	}
	a.setPhase("validating", "")
	// Honour what the user chose. Forcing useH2 here probed a carrier the
	// proxy would not use, and ignoring Upstream probed without the hop.
	front, useFront, ferr := cdnFrontFor(opts.CDN)
	if ferr != nil {
		a.setPhase("error", ferr.Error())
		return validateResult{}, ferr
	}
	fp := opts.Fingerprint
	if useFront && front.Fingerprint != "" && fp == "off" {
		fp = front.Fingerprint
	}
	res := validate(ctx, cfg, dialOptions{
		endpoint: opts.Endpoint, useH2: opts.UseH2, sni: opts.SNI,
		frag: opts.Frag, upstream: opts.Upstream,
		fingerprint: fp, cdn: front, useCDN: useFront,
	}, opts.DNS, opts.MTU)
	a.mu.Lock()
	a.valid = res
	a.mu.Unlock()
	a.logf("validate %s: ok=%v %s", res.Addr, res.OK, res.Reason)
	a.resumePhase()
	return res, nil
}

func (a *app) start(ctx context.Context, opts options) error {
	a.lifecycle.Lock()
	defer a.lifecycle.Unlock()
	if err := opts.normalise(); err != nil {
		return err
	}
	if opts.Engine == "wg" && opts.Upstream != "" {
		return errors.New("WireGuard does not implement upstream proxy chaining; use direct WireGuard or MASQUE over the upstream")
	}
	if opts.Carrier == "psiphon" && opts.Engine != "masque" && opts.Engine != "mim" {
		return errors.New("Psiphon-first carrier is supported for masque and mim engines")
	}
	a.mu.Lock()
	if a.running {
		a.mu.Unlock()
		return errors.New("already running")
	}
	// Endpoint probes run at start-up (picking the best edge, warming): they must
	// use the same proxy the user asked the tunnel itself to use.
	setUpstreamForProbes(opts.Upstream)
	cfg := a.cfg
	a.mu.Unlock()
	if opts.Engine == "" {
		opts.Engine = "masque"
	}
	// The device check has to come *after* the engine is known: lantern brings
	// its own servers and its own login, and needing a WARP key to start it was
	// a CLI-only affordance the GUI never had. A placeholder is used so the
	// checks below stay simple; nothing on the lantern path reads it.
	if cfg == nil {
		// sstp needs no WARP device either: its identity is the user name and
		// password on the server, not a key minted here.
		switch opts.Engine {
		case "lantern", "sstp":
		default:
			return errors.New("no device yet: press Generate WARP key")
		}
		cfg = &Config{}
	}
	if opts.Engine == "sstp" && opts.SSTPHost != "" {
		// Say the truth in the log and the status line: the endpoint is the
		// SSTP server, not a Cloudflare edge.
		opts.Endpoint = opts.SSTPHost
	}
	if opts.Endpoint == "" {
		opts.Endpoint = cfg.EndpointH2V4
	}
	if opts.Endpoint == "" {
		opts.Endpoint = defaultH2V4
	}
	if opts.MTU < 1280 {
		opts.MTU = 1280
	}
	// Lantern is the one engine that needs no WARP device at all: it has its
	// own servers and its own login.
	if opts.Engine != "lantern" {
		if (opts.Engine == "masque" || opts.Engine == "mim" || opts.Engine == "psiphon" ||
			opts.Engine == "psiphon-rev") && cfg.PrivateKey == "" {
			return errors.New("this device has no MASQUE key: run -register (engine wg uses a different key)")
		}
		if opts.Engine == "wg" && cfg.WGPrivate == "" {
			// "press Generate WARP key" creates a *MASQUE* key, which cannot
			// work here. Name the command that actually mints a WireGuard one.
			return errors.New("engine wg needs a WireGuard key, which is a different key from the MASQUE one: run -register-wg")
		}
	}
	if (opts.Engine == "psiphon" || opts.Engine == "psiphon-rev") && opts.Psiphon == "" {
		return errors.New("engine psiphon needs the path to a Psiphon client (-psiphon)")
	}
	// Resolve the CDN front door once, so a typo fails before anything starts.
	front, useFront, ferr := cdnFrontFor(opts.CDN)
	if ferr != nil {
		return ferr
	}
	if useFront && opts.Engine == "lantern" {
		return errors.New("-cdn does not apply to -engine lantern: that traffic is Lantern's own, the client already decides how it looks on the wire. Use -engine masque -cdn ...")
	}
	if useFront && front.Fingerprint != "" && opts.Fingerprint == "off" {
		opts.Fingerprint = front.Fingerprint
		a.logf("CDN %s: fronting %s (SNI %s), TLS fingerprint %s", front.Name, front.Addr, front.SNI, opts.Fingerprint)
	}
	if opts.Engine == "lantern" && opts.Mode == "tun" {
		return errors.New("engine lantern is proxy-only: the Lantern client exposes TCP SOCKS, so there is no tunnel to put behind a TUN adapter. Use -proxy (or the GUI in proxy mode)")
	}
	if opts.Engine == "lantern" && opts.Lantern == "" {
		opts.Lantern = lanternDefaultBin(opts.LanternData)
		if opts.Lantern == "" {
			return errors.New("engine lantern needs the client: put lantern-headless next to this program or pass -lantern /path/to/lantern-headless")
		}
	}
	a.mu.Lock()
	a.options = opts
	a.running = true
	a.since = time.Now()
	a.errMsg = ""
	a.gen++
	myGen := a.gen
	done := make(chan struct{})
	a.runDone = done
	a.mu.Unlock()
	a.setPhase("connecting", "")

	runCtx, cancel := context.WithCancel(ctx)
	// The engine gets its own context. The per-attempt timeout below is way
	// shorter than a Psiphon bootstrap, and cancelling the engine's context is
	// exactly what kills the child client — that is how "psiphon exits right
	// after it comes up" happened.
	engCtx, engCancel := context.WithCancel(runCtx)
	a.mu.Lock()
	a.cancel = cancel
	a.mu.Unlock()

	go func() {
		defer close(done)
		var eng *engineHandle
		defer func() {
			cancel()
			engCancel()
			// Close the *current* handle: after a reconnect a.eng points at a
			// newer one than the local eng captured at bring-up.
			a.mu.Lock()
			latest := a.eng
			latestTr := a.tr
			a.mu.Unlock()
			if latestTr != nil {
				_ = latestTr.Close()
			}
			if latest != nil {
				latest.close()
			}
			if eng != nil {
				eng.close() // idempotent, covers the case a.eng was never set
			}
			a.mu.Lock()
			if a.gen == myGen {
				a.running = false
				a.cancel = nil
				a.tr = nil
				a.eng = nil
				a.inner = nil
				// Only fall back to idle if nothing more specific was decided:
				// this used to overwrite "error" with "idle" one line after the
				// failure was reported, so the GUI showed a dead proxy as ready.
				if a.phase != "error" {
					a.phase = "idle"
				}
			}
			a.mu.Unlock()
		}()

		// Try the chosen endpoint first, then the rest of the pool. One edge
		// answering 400 or timing out is normal, not a reason to give up.
		cands := []string{opts.Endpoint}
		if opts.Engine == "masque" || opts.Engine == "wg" || opts.Engine == "mim" {
			for _, r := range a.scanSnapshot() {
				if r.OK && r.IP != opts.Endpoint {
					cands = append(cands, r.IP)
					if len(cands) >= 6 {
						break
					}
				}
			}
			if len(cands) == 1 {
				for _, r := range pool() {
					if r.IP != opts.Endpoint {
						cands = append(cands, r.IP)
						if len(cands) >= 5 {
							break
						}
					}
				}
			}
		}

		// Each attempt is bounded. A gateway that accepts the carrier and then
		// stalls used to block Start for minutes with no log output.
		tryConnect := func(ep string) (ipTransport, *engineHandle, error) {
			// A *timeout*, not a deferred cancel: an h2 CONNECT-IP stream
			// lives inside the context that created it, so cancelling on the
			// way out of this function closes the tunnel that just came up.
			// bringUp returning is not the end of the dial — the stream is.
			tr, h, err := bringUpBounded(engCtx, cfg, engineOpts{
				engine: opts.Engine, carrier: opts.Carrier, endpoint: ep, h2: opts.UseH2,
				sni: opts.SNI, frag: opts.Frag, upstream: opts.Upstream,
				psiphon: opts.Psiphon, psiphonData: opts.PsiphonData, region: opts.Region, inner: opts.Inner,
				lantern: opts.Lantern, lanternData: opts.LanternData, lanternAuth: opts.LanternAuth,
				lanternPorts: lanternPorts{Socks: lanternClientSocks, HTTP: lanternClientHTTP},
				fingerprint:  opts.Fingerprint, cdn: front, useCDN: useFront,
				mtu: opts.MTU, wgPort: opts.WGPort,
				sstp: sstpConfig{Host: opts.SSTPHost, User: opts.SSTPUser, Pass: opts.SSTPPass},
				save: func(s2 *Config) error {
					a.mu.Lock()
					if a.cfg != nil {
						a.cfg.Secondary = s2
						cfg = a.cfg
					}
					a.mu.Unlock()
					return saveConfig(a.dir, cfg)
				},
			})
			return tr, h, err
		}
		tr, h, err := tryConnect(opts.Endpoint)
		if err != nil && len(cands) > 1 {
			a.logf("connect failed on %s: %v", opts.Endpoint, err)
			for i, ep := range cands[1:] {
				if runCtx.Err() != nil {
					return
				}
				a.logf("trying the next endpoint, %s (%d/%d)", ep, i+2, len(cands))
				if errors.Is(err, errIdentityRejected) || errIsBadRequest(err) {
					// Every edge shares the identity: a 400 will be a 400 there
					// too, and each attempt digs the rate limit deeper.
					a.logf("stopping the endpoint walk: the edge is rejecting this identity (400)")
					break
				}
				ok, reason := quickProbeOpts(runCtx, cfg, ep, dialOptions{
					useH2: opts.UseH2, sni: opts.SNI, frag: opts.Frag,
					fingerprint: opts.Fingerprint, cdn: front, useCDN: useFront,
				})
				if !ok {
					a.logf("  %s: %s", ep, reason)
					continue
				}
				tr, h, err = tryConnect(ep)
				if err == nil {
					opts.Endpoint = ep
					a.mu.Lock()
					a.options.Endpoint = ep
					a.mu.Unlock()
					a.logf("connected on %s", ep)
					break
				}
				a.logf("  %s: %v", ep, err)
			}
		}
		if err != nil {
			msg := err.Error()
			if errors.Is(err, errIdentityRejected) || errIsBadRequest(err) {
				msg += "\n\n  The edge rejected the CONNECT-IP request. Usually the device was " +
					"deleted or rate-limited: press Generate WARP key once (it will ask before " +
					"spending a new device), then Start again."
			}
			a.logf("connect failed: %v", err)
			a.setPhase("error", msg)
			return
		}
		defer func() {
			if tr != nil {
				_ = tr.Close()
			}
		}()
		eng = h
		a.alive.reset()
		a.mu.Lock()
		a.tr = tr
		a.eng = h
		a.inner = h.inner
		// A fresh session starts its own warm-up clock. Without this the
		// second Start inherited the first session's "has carried traffic"
		// flag and its old upAt, so a new session got no grace at all and was
		// torn down again in a loop.
		a.carried.Store(false)
		a.upAt = time.Now()
		a.mu.Unlock()
		a.logf("engine %s up (endpoint %s)", opts.Engine, opts.Endpoint)

		if opts.Mode == "tun" {
			a.setPhase("running", "")
			a.logf("TUN mode: iface %s, engine %s", opts.Iface, opts.Engine)
			// TUN mode already carries DNS inside the tunnel: the adapter's
			// resolver is only reachable through WARP, so there is nothing to
			// leak. A second netstack on this transport would fight the TUN
			// pumps for packets, so no DoH resolver is attached here.
			a.logf("DNS: TUN carries queries inside the tunnel (adapter DNS)")
			if err := runTUN(runCtx, stackConfig(cfg, h, opts.Engine), tr, opts.Iface, opts.MTU, opts.Full, opts.Endpoint, opts.DoH, opts.DoHListen); err != nil && runCtx.Err() == nil {
				a.setPhase("error", err.Error())
				a.logf("tun stopped: %v", err)
			}
			return
		}

		// Psiphon-in-MASQUE keeps the exit at Psiphon, so the local proxies
		// hand flows to Psiphon's SOCKS port, not straight to the stack.
		if opts.Engine == "psiphon-rev" && h.ps != nil {
			var relaunches atomic.Int64
			pd := newPsiphonDialer(h.ps, func() (*psiphonProc, error) {
				// The client has to be re-launched inside the same tunnel, in a
				// data directory of its own: the previous run's bolt database
				// stays locked until its process is gone.
				n := relaunches.Add(1)
				dir := opts.PsiphonData
				if dir != "" {
					dir = filepath.Join(dir, fmt.Sprintf("run-%d", n))
				}
				return startPsiphonInTunnel(engCtx, opts.Psiphon, opts.Region, h.inner, dir, a.logf)
			}, a.logf)
			if err := a.serveVia(runCtx, pd, opts, "psiphon inside MASQUE"); err != nil {
				return
			}
			a.setPhase("running", "")
			<-runCtx.Done()
			return
		}
		// Engine lantern: a completely separate client with its own servers.
		// Flows go to its SOCKS port; there is no WARP stack to run.
		if opts.Engine == "lantern" && h != nil && h.ps != nil {
			a.logf("engine lantern: user traffic leaves through the Lantern client (no WARP session)")
			var relaunches atomic.Int64
			pd := newPsiphonDialer(h.ps, func() (*psiphonProc, error) {
				n := relaunches.Add(1)
				dir := opts.LanternData
				if dir != "" {
					dir = filepath.Join(dir, fmt.Sprintf("run-%d", n))
				}
				lp := lanternPorts{Socks: lanternClientSocks, HTTP: lanternClientHTTP}
				return launchLantern(engCtx, opts.Lantern, dir, lp.Socks, lp.HTTP, a.logf)
			}, a.logf)
			if err := a.serveVia(runCtx, pd, opts, "Lantern exit"); err != nil {
				return
			}
			a.setPhase("running", "")
			<-runCtx.Done()
			return
		}

		// Engine psiphon: MASQUE is the *carrier* for Psiphon's own connection
		// to its servers; user traffic must leave through Psiphon's local SOCKS
		// port. It used to log "psiphon exit via ..." and then fall through to
		// the MASQUE stack, so traffic never touched Psiphon at all.
		if opts.Engine == "psiphon" && h.ps != nil {
			a.logf("engine psiphon: user traffic leaves through the Psiphon client's SOCKS port")
			var relaunches atomic.Int64
			pd := newPsiphonDialer(h.ps, func() (*psiphonProc, error) {
				// Plain Psiphon: re-launch it on the host network, exactly as
				// bringUp did the first time, in a fresh data directory.
				n := relaunches.Add(1)
				dir := opts.PsiphonData
				if dir != "" {
					dir = filepath.Join(dir, fmt.Sprintf("run-%d", n))
				}
				return launchPsiphon(engCtx, opts.Psiphon, opts.Region, "", dir, a.logf)
			}, a.logf)
			// This is the documented behaviour: Psiphon exits, MASQUE is only
			// the carrier for the client's own connection. The header used to
			// describe it the other way round, which is where "the psiphon
			// engine does not do what its documentation says" came from. The
			// session stays open on purpose: it is the health signal the
			// reconnect watcher uses, and closing it would leave a relaunched
			// client with no carrier check at all.
			if err := a.serveVia(runCtx, pd, opts, "Psiphon exit (carried by "+opts.Engine+")"); err != nil {
				return
			}
			a.setPhase("running", "")
			<-runCtx.Done()
			return
		}

		mtu := opts.MTU
		if h != nil && h.mtu > 0 && h.mtu < mtu {
			mtu = h.mtu
			a.logf("stack MTU set to %d to fit the outer link", mtu)
		}
		sc := stackConfig(cfg, h, opts.Engine)
		if os.Getenv("WARPNEST_DEBUG_STACK") != "" {
			a.logf("stack: engine=%s h=%v cfgIPv4=%q scIPv4=%q dns=%q mtu=%d",
				opts.Engine, h != nil, cfg.IPv4, sc.IPv4, opts.DNS, mtu)
		}
		st, err := newStack(tr, sc, opts.DNS, mtu)
		if err != nil {
			a.setPhase("error", err.Error())
			a.logf("stack: %v", err)
			return
		}
		defer func() {
			a.mu.Lock()
			current := a.tr
			a.mu.Unlock()
			if current != nil {
				_ = current.Close()
			}
			st.Close()
		}()
		// DoH rides the same tunnel. A second CONNECT-IP session from one
		// device is refused by the edge (that is why the mim inner hop needs
		// its own identity), so there is exactly one session per run.
		var r *dohResolver
		switch {
		case len(sc.PlainDNS) > 0 && st != nil:
			// The link handed out its own resolver over IPCP (SSTP does).
			// Plain UDP/53 through the tunnel, DoH only as a fallback. Doing
			// it the other way round was broken in the field: the exit had
			// :443 to every DoH provider filtered, so every query burned 5 s
			// and failed, and the tunnel looked like it had no DNS at all.
			a.logf("DNS: plain DNS through the tunnel via %s (the server assigned it)", strings.Join(sc.PlainDNS, ", "))
			r = attachDoHPref(ipDialer{st}, opts.DoH, sc.PlainDNS, a.logf)
		case opts.DoHVia == "tunnel" && st != nil:
			a.logf("DNS: DoH through the tunnel (opt-in; shares the carrier with your traffic)")
			r = st.attachDoH(opts.DoH, a.logf)
		default:
			r = attachDoHHost(opts.DoH, a.logf)
		}
		if r != nil {
			// Give the front ends the same resolver, even when it runs on the
			// host: the point is that the *name resolution a user triggers*
			// goes over HTTPS, not that it goes through WARP.
			if st != nil {
				st.resolver = r
				st.resolverOwned = opts.DoHVia != "tunnel"
			}
			go func() {
				if len(r.plain) > 0 {
					line, ok := r.probePlain(runCtx)
					if ok {
						a.logf("DNS: plain DNS ready via %s (%s)", r.PlainBest(), line)
						return
					}
					a.logf("DNS: the assigned resolver %s did not answer (%s); falling back to DoH",
						strings.Join(r.plain, ", "), r.LastError())
				}
				line, ok := r.probe(runCtx)
				if ok {
					a.logf("DNS: DoH ready via %s (%s)", r.Best(), line)
				} else {
					a.logf("DNS: no DoH server answered (%s) — names use the tunnel's own DNS", r.LastError())
				}
			}()
			if opts.DoHListen != "" && opts.DoHListen != "off" {
				pc, derr := serveDoHDNS(runCtx, r, opts.DoHListen)
				if derr != nil {
					a.logf("DNS: cannot listen on %s: %v", opts.DoHListen, derr)
				} else if r.Mode() == "plain" {
					a.logf("DNS: local DNS on %s answered by the tunnel's own resolver (plain DNS)", pc.LocalAddr())
				} else {
					a.logf("DNS: local DNS on %s answered over DoH", pc.LocalAddr())
				}
			}
		} else {
			a.logf("DNS: DoH disabled by settings")
		}

		// Warm the tunnel before anyone is told it is ready. A brand-new
		// CONNECT-IP session swallows its first few SYNs (measured: the first
		// two connections after start could each burn a 40s connect timeout),
		// and the first thing a user does is open a page. A few throwaway
		// requests here make the visible connection instant.
		if opts.NoWarm {
			a.logf("warm-up probes disabled (-warm=false)")
		} else {
			go a.warmTunnel(runCtx, st, opts)
		}

		// "running" is set *after* the listeners are up: waitReady returns on
		// this phase, and the CLI used to read it (and print the proxy
		// addresses) before serveProxies had bound anything.
		if err := a.serveProxies(runCtx, st, opts); err != nil {
			// Port in use, permission denied, and so on. Returning here lets
			// the deferred cleanup run; previously the goroutine carried on in
			// phase=error with running=true, so the GUI could neither stop it
			// nor start it again.
			a.setPhase("error", "the local proxy could not start: "+err.Error())
			return
		}
		a.setPhase("running", "")
		a.watchTunnel(runCtx, tr, st)
	}()
	return nil
}

// warmTunnel keeps trying until the fresh tunnel actually carries a request,
// and reports how long that took. Measured behaviour of a brand-new CONNECT-IP
// session here: the edge swallows traffic for roughly the first minute (SYNs go
// unanswered, then retransmit), and only then does everything become instant.
// Knowing that in the log is useful; discovering it by watching a page spin is
// not.
func (a *app) warmTunnel(ctx context.Context, st *Stack, opts options) {
	start := time.Now()
	targets := []string{
		"https://www.cloudflare.com/cdn-cgi/trace",
		"https://connectivitycheck.gstatic.com/generate_204",
	}
	deadline := start.Add(150 * time.Second)
	for i := 0; time.Now().Before(deadline) && ctx.Err() == nil; i++ {
		// A dial into a fresh userspace stack can ignore its context, so the
		// probe runs on its own goroutine and is simply abandoned after the
		// budget. An abandoned connect is cheap; blocking is not.
		type out struct {
			code int
			err  error
		}
		ch := make(chan out, 1)
		go func(u string) {
			cctx, cancel := context.WithTimeout(context.Background(), 8*time.Second)
			defer cancel()
			code, _, err := httpGet(cctx, st, u)
			ch <- out{code, err}
		}(targets[i%len(targets)])
		var r out
		select {
		case r = <-ch:
		case <-time.After(9 * time.Second):
			r.err = errors.New("no answer")
		}
		if r.err == nil && r.code > 0 {
			a.carried.Store(true)
			a.logf("tunnel carries traffic after %dms", time.Since(start).Milliseconds())
			return
		}
		if i == 0 {
			a.logf("tunnel is up; the edge is not forwarding yet, waiting for it to settle")
		}
		select {
		case <-ctx.Done():
			return
		case <-time.After(5 * time.Second):
		}
	}
	if ctx.Err() == nil {
		a.logf("note: the tunnel has still not carried a test request after %dms", time.Since(start).Milliseconds())
	}
}

// transportDead asks the transport itself first; that answer is instant and
// does not depend on any socket unblocking.
func transportDead(tr ipTransport) (bool, string) {
	if hp, ok := tr.(healthProbe); ok {
		if err := hp.healthy(); err != nil {
			return true, err.Error()
		}
	}
	return false, ""
}

// probeTunnel runs the HTTP probe on a goroutine and gives the *underyling*
// tunnel a firm deadline. gVisor sockets silently ignore SetDeadline and Close
// while a read is parked, so waiting on the socket itself deadlocks: instead
// the probe is abandoned and a late answer is treated as death of that probe.
func (a *app) probeTunnel(ctx context.Context, stack *Stack, tr ipTransport) (bool, string) {
	// A probe left parked by an earlier tick cannot answer for this one: give
	// up on it here and start a fresh one with its own deadline. Waiting for
	// the old goroutine is what produced a permanent "probe backlog" on a
	// tunnel that had simply been idle for a few seconds.
	done := make(chan error, 1)
	go func() {
		pctx, cancel := context.WithTimeout(ctx, 15*time.Second)
		defer cancel()
		code, _, err := httpGet(pctx, stack, "https://www.cloudflare.com/cdn-cgi/trace")
		if err == nil && code == 0 {
			err = errors.New("no HTTP status from the tunnel")
		}
		done <- err
	}()
	const wait = 17 * time.Second
	select {
	case err := <-done:
		if err == nil {
			a.alive.reset()
			a.carried.Store(true)
			return false, ""
		}
		return true, err.Error()
	case <-ctx.Done():
		return true, "stopping"
	case <-time.After(wait):
		return true, "no answer from the tunnel within " + wait.String()
	}
}

// checkListenAddr refuses a listener that anything on the network could use.
func checkListenAddr(what, addr string) error {
	if os.Getenv("WARPNEST_ALLOW_OPEN_PROXY") == "1" {
		return nil
	}
	host, _, err := net.SplitHostPort(addr)
	if err != nil {
		host = addr
	}
	if host == "" || host == "0.0.0.0" || host == "::" || host == "[::]" {
		return fmt.Errorf("%s listening on %q would be an OPEN PROXY: anyone who can reach this machine gets your tunnel. "+
			"Use 127.0.0.1:%s, or set WARPNEST_ALLOW_OPEN_PROXY=1 if you really mean it", what, addr, portOf(addr, "1080"))
	}
	ip := net.ParseIP(strings.Trim(host, "[]"))
	if !strings.EqualFold(host, "localhost") && (ip == nil || !ip.IsLoopback()) {
		return fmt.Errorf("%s must listen on loopback; set WARPNEST_ALLOW_OPEN_PROXY=1 to allow %q", what, addr)
	}
	return nil
}

func portOf(addr, def string) string {
	if _, p, err := net.SplitHostPort(addr); err == nil && p != "" {
		return p
	}
	return def
}

// waitReady blocks until the app leaves the transient phases, so the command
// line can print the real result (or the real error) instead of racing it.
func (a *app) waitReady(d time.Duration) {
	deadline := time.Now().Add(d)
	for time.Now().Before(deadline) {
		a.mu.Lock()
		ph := a.phase
		a.mu.Unlock()
		// "idle" means it never left the start gate, so keep waiting: the
		// wrapper goroutine reports "idle" for a while before it has anything
		// to say, and treating that as "stopped" made the CLI declare failure
		// on a run that came up a second later.
		switch ph {
		case "running", "error":
			return
		}
		time.Sleep(200 * time.Millisecond)
	}
}

// watchTunnel keeps an eye on a running tunnel and, if it dies, rebuilds it in
// place. Before this, a dropped transport left the proxy listening on a stack
// that had no carrier and every request hung until the user pressed Start
// again — which is the "it worked for a few seconds and then stopped" report.
func (a *app) watchTunnel(ctx context.Context, tr ipTransport, stack *Stack) {
	tick := time.NewTicker(15 * time.Second)
	defer tick.Stop()
	fails := 0
	reconnectAttempt := 0
	var warmNagged time.Time
	advised := false
	// Warm-up grace: a freshly built stack needs a few seconds before its
	// first connection can succeed, and probing into that window produced
	// false strikes on a tunnel that was fine.
	select {
	case <-ctx.Done():
		return
	case <-time.After(75 * time.Second):
	}
	for {
		select {
		case <-ctx.Done():
			return
		case <-tick.C:
		}
		// Two independent signals, because one is not enough:
		//  1. the transport knows its carrier is dead (HTTP/2 / H3 stream
		//     closed, or the WireGuard handshake went silent);
		//  2. a probe started long ago never came back.
		// The probe costs a real tunnelled HTTPS request, so it runs every 15s
		// rather than every 5s: five consecutive failures still trips a rebuild in
		// about 75s, which is well inside the reconnect budget.
		dead, why := transportDead(tr)
		hard := dead // the carrier itself says it is gone: that is always a strike
		if !dead {
			dead, why = a.probeTunnel(ctx, stack, tr)
			if why == "context canceled" || why == "stopping" {
				continue // leftover probe from an earlier tick, not a strike
			}
		}
		// Warm-up is not death. A fresh CONNECT-IP session legitimately answers
		// nothing for up to ~90s (measured: the edge swallows the first SYNs
		// while the tunnel settles). Counting those as strikes tore down a
		// perfectly good tunnel a minute after Start and rebuilt it, over and
		// over — the "it works, then stops" report was this. Only a carrier
		// that reports itself dead is a strike while nothing has carried yet.
		if dead && !hard && !a.carried.Load() {
			a.mu.Lock()
			up := a.upAt
			a.mu.Unlock()
			// 10 minutes: a fresh identity on a busy network has been seen to
			// stay silent for ~7 (this sandbox), and tearing down a warming
			// tunnel is worse than waiting. A carrier that reports itself dead
			// still strikes immediately, and a strike list that grows after
			// something *has* carried traffic still rebuilds as before.
			// One actionable line at three minutes: by then the session has been
			// accepted and is not forwarding, which is the signature of a
			// throttled identity, not of a slow edge.
			if !a.carried.Load() && time.Since(up) > 3*time.Minute && !advised {
				advised = true
				a.logf("this session has been accepted for %s and has not forwarded one byte. "+
					"In order of likelihood: (1) this WARP identity is being throttled — press Generate WARP key for a fresh one; "+
					"(2) the network is filtering the tunnel — try -fingerprint chrome (see the README table); "+
					"(3) UDP is blocked, so make sure HTTP/2 is on (-h2, the default).",
					time.Since(up).Round(time.Second))
			}
			if time.Since(up) < 10*time.Minute {
				// Say it every two minutes, not every 17 seconds. Warning on
				// every tick pushed the actual events (scan results, errors,
				// the one line that matters) out of a 300-line buffer, and no
				// information was gained by the repetition.
				if time.Since(warmNagged) > 2*time.Minute {
					warmNagged = time.Now()
					a.logf("still warming up (%s) — %s in, no strike yet; the edge has not started forwarding",
						why, short2(time.Since(up).Round(time.Second).String()))
				}
				fails = 0
				continue
			}
		}
		if !dead {
			if fails > 0 {
				a.logf("tunnel responded again after %d failed check(s)", fails)
			}
			fails = 0
			continue
		}
		if ctx.Err() != nil {
			return
		}
		fails++
		// Five strikes, not three: the comment here used to disagree with the
		// code, and a single slow edge should not tear down a working tunnel.
		a.logf("tunnel check failed (%d/5): %s", fails, why)
		if fails < 5 {
			continue
		}

		// Five strikes: rebuild.
		a.mu.Lock()
		opts := a.options
		cfg := a.cfg
		a.mu.Unlock()
		if cfg == nil {
			return
		}
		backoff := 3 * time.Second
		for i := 0; i < reconnectAttempt && backoff < 60*time.Second; i++ {
			backoff *= 2
		}
		a.logf("tunnel is down; reconnecting in %s (endpoint %s, engine %s)", backoff, opts.Endpoint, opts.Engine)
		a.setPhase("reconnecting", "")
		select {
		case <-ctx.Done():
			return
		case <-time.After(backoff):
		}

		// Try the current endpoint, then walk the pool: a gateway that keeps
		// dropping is worth abandoning, which is what Aether does too.
		cands := []string{opts.Endpoint}
		for _, r := range a.scanSnapshot() {
			if r.OK && r.IP != opts.Endpoint {
				cands = append(cands, r.IP)
			}
			if len(cands) >= 4 {
				break
			}
		}
		// Close the previous session BEFORE bringing a new one up. The comment
		// here always claimed this and the code did the opposite (it cleared
		// a.eng, then brought the new one up, then closed the old one), so the
		// edge saw two live sessions for one identity and answered 400 — and
		// if every candidate failed, the old handle was never closed at all.
		// Transport.Close, wgDevice.Close and engineHandle.close are all
		// idempotent, so closing twice is safe for the paths below.
		a.mu.Lock()
		oldH := a.eng
		a.eng = nil
		a.mu.Unlock()
		if tr != nil {
			_ = tr.Close()
		}
		if oldH != nil {
			oldH.close()
		}
		reconnected := false
		fails = 0 // a failed rebuild must not inherit the old strike count
		for _, ep := range cands {
			if ctx.Err() != nil {
				return
			}
			a.logf("  reconnecting to %s", ep)
			// Each attempt is bounded. start() gives bringUp 180s; the
			// reconnect path had no limit at all, so a black-holed endpoint
			// could park the watcher forever with the proxy still answering
			// nothing. WithTimeout on a child context, deliberately *not* a
			// cancel of the live engine context: cancelling that is what kills
			// a Psiphon child or a Lantern client right after it comes up.
			newTr, h, err := bringUpBounded(ctx, cfg, engineOpts{
				engine: opts.Engine, carrier: opts.Carrier, endpoint: ep, h2: opts.UseH2, sni: opts.SNI,
				frag: opts.Frag, upstream: opts.Upstream, psiphon: opts.Psiphon,
				psiphonData: opts.PsiphonData,
				lantern:     opts.Lantern, lanternData: opts.LanternData, lanternAuth: opts.LanternAuth,
				lanternPorts: lanternPorts{Socks: lanternClientSocks, HTTP: lanternClientHTTP},
				fingerprint:  opts.Fingerprint, cdn: frontFor(opts.CDN), useCDN: cdnOn(opts.CDN),
				region: opts.Region, inner: opts.Inner, mtu: opts.MTU, wgPort: opts.WGPort,
				sstp: sstpConfig{Host: opts.SSTPHost, User: opts.SSTPUser, Pass: opts.SSTPPass},
			})
			// The attempt succeeded: stop the timer, never cancel. An h2
			// CONNECT-IP stream lives inside the context that created it, so
			// cancelling on success would kill the session that just worked.
			if err != nil {
				a.logf("  %s: %v", ep, short2(err.Error()))
				continue
			}
			a.alive.reset()
			a.mu.Lock()
			a.tr = newTr
			a.eng = h
			a.options.Endpoint = ep
			// Same reset as a fresh Start: a rebuilt session earns its warm-up
			// grace all over again, or it collects strikes while it settles.
			a.carried.Store(false)
			a.upAt = time.Now()
			a.mu.Unlock()
			// Point the running stack at the new carrier. Without this the
			// reconnect "succeeded" but every packet still went to the dead one.
			if stack != nil {
				stack.startPumps(newTr)
			}
			a.setPhase("running", "")
			a.logf("reconnected on %s", ep)
			fails = 0
			reconnected = true
			tr = newTr
			break
		}
		if !a.carried.Load() {
			a.logf("this session has never forwarded a packet, which is what Cloudflare does while it "+
				"rate-limits an identity. If this repeats, press Generate WARP key for a fresh device "+
				"(%d/%d reconnect attempts)", reconnectAttempt+1, 4)
		}
		if !reconnected {
			reconnectAttempt++
			if reconnectAttempt >= 4 {
				a.setPhase("error", "the tunnel dropped and every endpoint failed: press Start to try again")
				a.logf("could not reconnect after 4 attempts; stopped so the proxy does not hang silently")
				return
			}
			a.logf("reconnect attempt %d failed; will try again", reconnectAttempt)
			fails = 2 // go straight back to reconnecting on the next tick
			continue
		}
		reconnectAttempt = 0
	}
}

// ------------------------------------------------------- CDN fronting (edge)
//
// Lantern's other core technique: never look like a proxy on the wire. Its
// fronting dials a *CDN host name* with that CDN's own SNI and sends a Host
// header naming the same site, so a censor watching for "VPN traffic" sees a
// request to a normal web property. This is the same idea, generalised:
//
//   client --TLS to cdn-edge.example (CDN's cert, CDN's SNI)--> CDN PoP
//        --CDN internal--> your origin relay --CONNECT-IP--> WARP edge
//
// Two things it buys you:
//  1. the censor sees a connection to a big CDN, not to a VPN endpoint;
//  2. TLS is terminated at the CDN, so the ClientHello fingerprint that
//     reaches the origin is the CDN's, not yours.
//
// What it does NOT do: change where WARP exits. The exit is still the
// Cloudflare datacentre nearest to the *relay*. If the relay sits in Frankfurt,
// you get a German exit no matter which CDN carried you there. Fronting is for
// reachability, not for picking a country.
//
// The relay has to speak CONNECT-IP to the WARP edge, because that is what this
// program does; a CDN edge function cannot, so it forwards to a relay you run
// (see -cdn-config for the snippets). The request shape below is what the relay
// must accept: a plain TLS connection with Host: <cdn host>, carrying HTTP/2,
// on which CONNECT-IP runs exactly as it would against the edge.

type cdnFront struct {
	Name        string `json:"name"`
	SNI         string `json:"sni"`  // what the CDN expects in the ClientHello
	Host        string `json:"host"` // Host header = the CDN property
	Addr        string `json:"addr"` // where to dial (defaults to SNI:443)
	Path        string `json:"path"` // optional prefix for the relay
	Fingerprint string `json:"fingerprint"`
}

// cdnPresets are front-door shapes that exist today. Vercel and Netlify both
// document "external rewrites"/proxying, which is what makes them usable as a
// front door; Fastly does it with a VCL backend. None of them will open a raw
// TCP tunnel, so all of them forward to your relay over HTTPS.
func cdnPresets() map[string]cdnFront {
	return map[string]cdnFront{
		"vercel": {
			Name:        "vercel",
			SNI:         "warpnest.vercel.app",
			Host:        "warpnest.vercel.app",
			Addr:        "76.76.21.21:443",
			Path:        "/relay",
			Fingerprint: "chrome",
		},
		"netlify": {
			Name:        "netlify",
			SNI:         "warpnest.netlify.app",
			Host:        "warpnest.netlify.app",
			Addr:        "75.2.60.5:443",
			Path:        "/relay",
			Fingerprint: "firefox",
		},
		"fastly": {
			Name:        "fastly",
			SNI:         "warpnest.global.ssl.fastly.net",
			Host:        "warpnest.global.ssl.fastly.net",
			Addr:        "151.101.1.6:443",
			Path:        "/relay",
			Fingerprint: "safari",
		},
		// "cloudflare" is not a front door at all: it is WARP's own hostname,
		// kept so the fingerprint preset is reachable from one flag. Addr is
		// left empty on purpose so it follows whichever endpoint the walk
		// picked; hard-coding 162.159.198.2 here made every retry in the
		// endpoint loop dial the same address again.
		"cloudflare": {
			Name:        "cloudflare",
			SNI:         masqueSNI,
			Host:        masqueSNI,
			Fingerprint: "random",
		},
	}
}

// cdnOn/cdnFrontFor are the two halves used where the resolved values are not
// in scope (the reconnect path): resolving twice is cheap and keeps the code
// honest about the spec string being the single source of truth.
func cdnOn(spec string) bool {
	_, ok, err := cdnFrontFor(spec)
	return err == nil && ok
}

func frontFor(spec string) cdnFront {
	f, _, err := cdnFrontFor(spec)
	if err != nil {
		return cdnFront{}
	}
	return f
}

// cdnFrontFor resolves -cdn into a concrete front door. A bare name picks a
// preset; "https://host/path" or "host:port" is used verbatim.
func cdnFrontFor(spec string) (cdnFront, bool, error) {
	if spec == "" || spec == "off" {
		return cdnFront{}, false, nil
	}
	if p, ok := cdnPresets()[strings.ToLower(spec)]; ok {
		return p, true, nil
	}
	u, err := url.Parse(spec)
	if err != nil || u.Host == "" {
		return cdnFront{}, false, fmt.Errorf("-cdn %q: use a preset (vercel|netlify|fastly|cloudflare) or https://host/path", spec)
	}
	host := u.Hostname()
	port := u.Port()
	if port == "" {
		port = "443"
	}
	return cdnFront{
		Name: "custom", SNI: host, Host: u.Host, Addr: net.JoinHostPort(host, port),
		Path: strings.TrimSuffix(u.Path, "/"), Fingerprint: "chrome",
	}, true, nil
}

// cdnConfigFor prints the deployment-side configuration for a front door. The
// destination is the relay the user runs; nothing here contacts Vercel or
// Netlify, it only writes the file they ask you to commit.
func cdnConfigFor(kind, dest string) (string, string, error) {
	if dest == "" {
		dest = "https://YOUR-RELAY.example:8443"
	}
	switch strings.ToLower(kind) {
	case "vercel":
		return "vercel.json", `{
  "$schema": "https://openapi.vercel.sh/vercel.json",
  "rewrites": [
    { "source": "/relay/:path*", "destination": "` + dest + `/:path*" },
    { "source": "/relay", "destination": "` + dest + `" }
  ]
}
`, nil
	case "netlify":
		return "netlify.toml", `# Netlify proxies /relay/* to your relay (see "Proxying").
[[redirects]]
  from = "/relay/*"
  to = "` + dest + `/:splat"
  status = 200
  force = true
  headers = { X-Forwarded-Host = "warpnest" }
`, nil
	case "fastly":
		return "fastly.vcl", `# Fastly VCL: a backend + a route for the relay path.
backend F_relay {
  .host = "` + strings.TrimPrefix(strings.TrimPrefix(dest, "https://"), "http://") + `";
  .port = "443";
  .ssl_check_cert = always;
  .ssl_sni_hostname = "` + strings.TrimPrefix(strings.TrimPrefix(dest, "https://"), "http://") + `";
  .between_bytes_timeout = 600s;
  .first_byte_timeout = 600s;
}
sub vcl_recv {
  if (req.url ~ "^/relay") {
    set req.backend = F_relay;
    set req.url = regsub(req.url, "^/relay", "");
    return (pass);   # never cache a tunnel
  }
}
`, nil
	case "cloudflare":
		return "cloudflare-notes.txt", `# No file is needed for Cloudflare: -cdn cloudflare only retargets the dial at
# the edge and lets the fingerprint do the work. Kept for symmetry with the
# other front doors. Relays, if you use one, point at: ` + dest + `
#
# Cloudflare has no need for this file: the tool already speaks CONNECT-IP
# to a Cloudflare edge directly. This "front door" only exists so the CDN and
# the VPN edge are the same network (which is what makes the traffic look like
# ordinary Cloudflare traffic).
`, nil
	}
	return "", "", fmt.Errorf("unknown CDN %q (vercel|netlify|fastly|cloudflare)", kind)
}

// ------------------------------------------------------------ Lantern engine
//
// Lantern (github.com/getlantern/lantern-headless-client) is a *separate*
// client, and deliberately so: it owns its own server list, its own login and
// its own choice of protocol (fronted TLS today, proxyless/direct tomorrow).
// Nothing here re-implements any of that. The engine starts the official
// binary, waits until it reports a working proxy, and then hands user flows to
// its local SOCKS port — the same contract the psiphon engine uses, so the
// existing proxy front end, DoH layer and TUN mode all work unchanged.
//
// Two ways to get a working exit:
//   - anonymous (no auth): Lantern's free tier, capped by transferred bytes.
//   - `-lantern-auth email:password`: once, then the token in the data dir is
//     reused. -lantern-auth signup:email:password creates the account.
//
// The servers themselves are not ours to configure: they arrive as a signed
// config from Lantern's own config service (global.yaml + user.conf in the
// data directory). Adding "Lantern's server list" manually is not possible and
// is not how the client works — see lanternAddServersGuide.

const (
	defaultLanternSocks = "127.0.0.1:12346"
	defaultLanternHTTP  = "127.0.0.1:12345"
)

var lanternClientSocks = defaultLanternSocks
var lanternClientHTTP = defaultLanternHTTP

// lanternPorts is the pair the child was told to bind, so a restart reuses it.
type lanternPorts struct {
	Socks string `json:"socks"`
	HTTP  string `json:"http"`
}

func lanternDefaultBin(dataDir string) string {
	exe := "lantern-headless"
	if runtime.GOOS == "windows" {
		exe = "lantern-headless.exe"
	}
	cands := []string{}
	if dataDir != "" {
		cands = append(cands, filepath.Join(dataDir, exe))
	}
	// Next to this program, which is where -lantern-install puts it.
	if self, err := os.Executable(); err == nil {
		d := filepath.Dir(self)
		cands = append(cands, filepath.Join(d, exe), filepath.Join(d, "lantern", exe))
	}
	cands = append(cands, exe)
	if h, err := os.UserHomeDir(); err == nil {
		cands = append(cands, filepath.Join(h, ".lantern-headless", exe))
	}
	for _, c := range cands {
		if _, err := os.Stat(c); err == nil {
			return c
		}
	}
	return ""
}

// lanternAuth performs the one-off login. Lantern stores the resulting token
// in <data>/user.conf, so this only has to succeed once per data directory.
func lanternAuth(ctx context.Context, binary, dataDir, cred string, logf func(string, ...any)) error {
	if cred == "" {
		return nil
	}
	var args []string
	switch {
	case strings.HasPrefix(cred, "signup:"):
		rest := strings.TrimPrefix(cred, "signup:")
		email, pass, _ := strings.Cut(rest, ":")
		if email == "" || pass == "" {
			return errors.New("use -lantern-auth signup:email:password")
		}
		args = []string{"auth", "signup", "--email", email, "--password", pass}
	case strings.Contains(cred, ":"):
		email, pass, _ := strings.Cut(cred, ":")
		args = []string{"auth", "login", "--email", email, "--password", pass}
	default:
		return fmt.Errorf("-lantern-auth %q: expected email:password or signup:email:password", cred)
	}
	cctx, cancel := context.WithTimeout(ctx, 60*time.Second)
	defer cancel()
	cmd := exec.CommandContext(cctx, binary, append([]string{"--data-path", dataDir}, args...)...)
	out, err := cmd.CombinedOutput()
	if err != nil {
		return fmt.Errorf("lantern auth: %w: %s", err, strings.TrimSpace(string(out)))
	}
	logf("lantern: authenticated with %s (token stored in %s)", strings.Split(cred, ":")[0], dataDir)
	return nil
}

// launchLantern starts the official headless client on the given ports and
// waits until it says it has a working proxy. Its SOCKS port is TCP-only (it
// answers 0x07 to UDP ASSOCIATE), which is why the UDP front end is disabled
// for this engine.
func launchLantern(ctx context.Context, binary, dataDir, socksAddr, httpAddr string, logf func(string, ...any)) (*psiphonProc, error) {
	if binary == "" {
		return nil, errors.New("engine lantern needs the lantern-headless binary: -lantern /path/to/lantern-headless")
	}
	if _, err := os.Stat(binary); err != nil {
		return nil, fmt.Errorf("lantern binary %s: %w (download a release from the lantern-headless-client releases page and point -lantern at it)", binary, err)
	}
	if dataDir == "" {
		dataDir = filepath.Join(filepath.Dir(binary), "lantern-data")
	}
	if err := os.MkdirAll(dataDir, 0o700); err != nil {
		return nil, fmt.Errorf("lantern data dir %s: %w", dataDir, err)
	}
	rl := &ringLog{}
	childCtx, childCancel := context.WithCancel(context.Background())
	args := []string{
		"--data-path", dataDir,
		"start",
		"--socks-proxy-addr", socksAddr,
		"--http-proxy-addr", httpAddr,
	}
	cmd := exec.CommandContext(childCtx, binary, args...)
	cmd.Stdout = rl
	cmd.Stderr = rl
	logf("lantern: starting %s (socks %s, http %s)", binary, socksAddr, httpAddr)
	if err := cmd.Start(); err != nil {
		childCancel()
		return nil, err
	}
	p := &psiphonProc{cmd: cmd, socks: socksAddr, http: httpAddr, done: make(chan error, 1), logBuf: rl, onStop: childCancel}
	go func() {
		err := cmd.Wait()
		p.exitMu.Lock()
		p.exited, p.exitErr = true, err
		p.exitMu.Unlock()
		p.done <- err
	}()
	// Readiness: the client prints "Proxy is ready to receive connections".
	// Successfully dialing is NOT the same thing — measured in this sandbox, the
	// proxyless dialer can succeed straight to the origin — so the check is the
	// banner plus a real request through the SOCKS port.
	deadline := time.Now().Add(120 * time.Second)
	for time.Now().Before(deadline) {
		select {
		case err := <-p.done:
			return nil, fmt.Errorf("lantern exited: %v — %s", err, lanternDiagnosis(rl.tail(8)))
		default:
		}
		// The banner is the fast path, the self-test is the truth: Lantern's
		// spinner writes its status with carriage returns, and a client that is
		// already listening must not wait for a string we happen to parse.
		banner := strings.Contains(rl.tail(40), "Proxy is ready")
		if line, ok := psiphonSelfTest(socksAddr); ok {
			if banner {
				logf("lantern: ready (%s)", line)
			} else {
				logf("lantern: ready, the client's SOCKS port answers (%s)", line)
			}
			return p, nil
		}
		select {
		case <-ctx.Done():
			p.stop()
			return nil, ctx.Err()
		case <-time.After(500 * time.Millisecond):
		}
	}
	p.stop()
	return nil, fmt.Errorf("lantern did not open a working proxy within 120s — %s", lanternDiagnosis(rl.tail(8)))
}

// lanternDiagnosis turns the client's own last lines into an explanation,
// because "exited 1" says nothing and the real reason is always in the log.
func lanternDiagnosis(last string) string {
	lines := strings.Split(last, " | ")
	j := strings.ToLower(last)
	switch {
	case strings.Contains(j, "no such host"), strings.Contains(j, "dial tcp"), strings.Contains(j, "network is unreachable"):
		return "the client cannot reach Lantern's config service from this network (last lines: " + short2(lines[len(lines)-1]) + ")"
	case strings.Contains(j, "auth"), strings.Contains(j, "login"), strings.Contains(j, "token"):
		return "authentication problem: try -lantern-auth email:password (last lines: " + short2(lines[len(lines)-1]) + ")"
	case strings.Contains(j, "address already in use"):
		return "one of the proxy ports is already taken; change -lantern-socks / -lantern-http"
	}
	if len(lines) == 0 {
		return "the client produced no output"
	}
	return short2(strings.Join(lines[max(0, len(lines)-3):], " | "))
}

// lanternInstall downloads the official release for this OS/arch, verifies it
// against the checksums published with that release, and unpacks just the
// binary next to the program. Nothing is fetched from anywhere else, and a
// checksum mismatch is a hard error.
func lanternInstall(ctx context.Context, destDir string, allowUnverified bool, logf func(string, ...any)) (string, error) {
	type asset struct {
		Name string `json:"name"`
		URL  string `json:"browser_download_url"`
	}
	var rel struct {
		Tag    string  `json:"tag_name"`
		Assets []asset `json:"assets"`
	}
	if err := getJSON(ctx, "https://api.github.com/repos/getlantern/lantern-headless-client/releases/latest", &rel); err != nil {
		return "", fmt.Errorf("ask GitHub for the latest Lantern release: %w", err)
	}
	osName := runtime.GOOS
	arch := runtime.GOARCH
	want := fmt.Sprintf("lantern-headless_%s_%s_%s.", strings.TrimPrefix(rel.Tag, "v"), osName, arch)
	var bin, sum string
	for _, a := range rel.Assets {
		switch {
		case strings.HasPrefix(a.Name, want) && (strings.HasSuffix(a.Name, ".tar.gz") || strings.HasSuffix(a.Name, ".zip")):
			bin = a.URL
		case strings.HasSuffix(a.Name, "_checksums.txt"):
			sum = a.URL
		}
	}
	if bin == "" {
		return "", fmt.Errorf("no %s/%s build in release %s", osName, arch, rel.Tag)
	}
	logf("lantern: downloading %s", path.Base(bin))
	blob, err := httpGetBytes(ctx, bin)
	if err != nil {
		return "", err
	}
	// Fail closed. This used to run whatever it downloaded whenever the
	// checksums file was missing, could not be fetched, or simply had no entry
	// for this asset — i.e. exactly the cases where verification matters. The
	// only way past it is the explicit -lantern-insecure flag.
	got := fmt.Sprintf("%x", sha256.Sum256(blob))
	verified := false
	switch {
	case sum == "":
		if !allowUnverified {
			return "", fmt.Errorf("the release publishes no checksums file; refusing to run an unverified binary (pass -lantern-insecure to override)")
		}
		logf("lantern: WARNING: no checksums published, running unverified because -lantern-insecure was given")
	default:
		sums, serr := httpGetBytes(ctx, sum)
		if serr != nil {
			if !allowUnverified {
				return "", fmt.Errorf("fetch the checksums file: %w (pass -lantern-insecure to override)", serr)
			}
			logf("lantern: WARNING: could not fetch checksums (%v), running unverified", serr)
			break
		}
		name := path.Base(bin)
		want := ""
		for _, line := range strings.Split(string(sums), "\n") {
			f := strings.Fields(line)
			if len(f) == 2 && strings.TrimPrefix(f[1], "*") == name {
				want = strings.ToLower(f[0])
			}
		}
		if want == "" {
			if !allowUnverified {
				return "", fmt.Errorf("the checksums file has no entry for %s; refusing to run it (pass -lantern-insecure to override)", name)
			}
			logf("lantern: WARNING: no checksum entry for %s, running unverified", name)
			break
		}
		if want != got {
			// Never overridable: a mismatch is a corrupt or tampered download.
			return "", fmt.Errorf("checksum mismatch for %s: published %s, downloaded %s", name, want, got)
		}
		verified = true
		logf("lantern: checksum verified (%s…)", got[:16])
	}
	_ = verified
	if err := os.MkdirAll(destDir, 0o700); err != nil {
		return "", err
	}
	name := "lantern-headless"
	if osName == "windows" {
		name += ".exe"
	}
	out := filepath.Join(destDir, name)
	if err := extractBinary(blob, path.Base(bin), name, out); err != nil {
		return "", err
	}
	return out, nil
}

// extractBinary pulls one entry out of a .tar.gz or .zip.
func extractBinary(blob []byte, archiveName, entry, dest string) error {
	var data []byte
	if strings.HasSuffix(archiveName, ".zip") {
		zr, err := zip.NewReader(bytes.NewReader(blob), int64(len(blob)))
		if err != nil {
			return err
		}
		for _, f := range zr.File {
			if path.Base(f.Name) != entry {
				continue
			}
			rc, err := f.Open()
			if err != nil {
				return err
			}
			data, err = io.ReadAll(rc)
			rc.Close()
			if err != nil {
				return err
			}
		}
	} else {
		gz, err := gzip.NewReader(bytes.NewReader(blob))
		if err != nil {
			return err
		}
		defer gz.Close()
		tr := tar.NewReader(gz)
		for {
			h, err := tr.Next()
			if err == io.EOF {
				break
			}
			if err != nil {
				return err
			}
			if path.Base(h.Name) == entry {
				data, err = io.ReadAll(tr)
				if err != nil {
					return err
				}
			}
		}
	}
	if len(data) == 0 {
		return fmt.Errorf("%s not found in the archive", entry)
	}
	tmp := dest + ".tmp"
	if err := os.WriteFile(tmp, data, 0o755); err != nil {
		return err
	}
	return os.Rename(tmp, dest)
}

func getJSON(ctx context.Context, url string, v any) error {
	b, err := httpGetBytes(ctx, url)
	if err != nil {
		return err
	}
	return json.Unmarshal(b, v)
}

func httpGetBytes(ctx context.Context, url string) ([]byte, error) {
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "warpnest")
	resp, err := (&http.Client{Timeout: 120 * time.Second}).Do(req)
	if err != nil {
		return nil, err
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return nil, fmt.Errorf("%s: HTTP %d", url, resp.StatusCode)
	}
	return io.ReadAll(io.LimitReader(resp.Body, 200<<20))
}

// lanternAddServersGuide is the honest answer to "use Lantern's servers":
// they cannot be added by hand. The client fetches a signed list and picks
// from it; what a user can do is choose *where* Lantern exits, with -region
// (sent as the X-Lantern-... locale hint) or by logging in (PRO servers).
func lanternAddServersGuide() string {
	return "Lantern's servers are fetched as a signed config from Lantern's own service and chosen by the " +
		"client; there is no supported way to add them to another app, and WARP cannot dial them. " +
		"Use this engine to run the real client and point your proxy at it: -engine lantern"
}

// socksDialer dials new flows through a local SOCKS5 proxy.
type socksDialer string

func (d socksDialer) dial(ctx context.Context, network, addr string) (net.Conn, error) {
	if network != "tcp" && network != "tcp4" && network != "tcp6" {
		return nil, fmt.Errorf("a SOCKS5 front end only carries TCP")
	}
	return dialUpstream(ctx, "socks5://"+string(d), addr)
}

// serveProxies is the SOCKS5 + HTTP front end on a stack.
func (a *app) serveProxies(ctx context.Context, st *Stack, opts options) error {
	// The front ends dial through a raw stack dialer; the per-flow retry lives
	// in handleSOCKS / httpProxy.ServeHTTP, where a stalled flow actually
	// matters. (Passing a *Stack here would make them take the retrying path
	// twice, doubling every timeout.)
	raw := rawDialer{st}
	socksLn, socksAddr, err := serveSOCKS(ctx, raw, opts.Socks)
	if err != nil {
		a.setPhase("error", err.Error())
		a.logf("socks: %v", err)
		return err
	}
	httpSrv, httpAddr, err := serveHTTPProxy(ctx, raw, opts.HTTP)
	if err != nil {
		_ = socksLn.Close()
		return fmt.Errorf("http proxy on %s: %w", opts.HTTP, err)
	} else if httpSrv != nil {
		a.mu.Lock()
		a.httpAdr = httpAddr
		a.mu.Unlock()
	}
	a.mu.Lock()
	a.proxyAdr = socksAddr
	a.mu.Unlock()
	a.logf("proxy up: socks5 %s, http %s  (engine %s)", socksAddr, httpAddr, opts.Engine)
	return nil
}

// serveVia exposes the local proxies while sending new flows to an already
// running upstream SOCKS proxy (a Psiphon client living inside the tunnel).
func (a *app) serveVia(ctx context.Context, d dialer, opts options, label string) error {
	// No netstack here: flows go to an upstream SOCKS port. The Stack is a
	// shell with the dialer hook set, which is what the SOCKS front end needs to
	// do UDP ASSOCIATE through the same path (it used to be handed a rawDialer
	// with a nil stack and crashed on a nil dereference). With no .net, the UDP
	// path answers "command not supported" instead of crashing.
	var st dialer = rawDialer{s: &Stack{dialerHook: d}}
	socksLn, socksAddr, err := serveSOCKS(ctx, st, opts.Socks)
	if err != nil {
		a.setPhase("error", err.Error())
		return err
	}
	// The HTTP proxy was silently skipped on this path, so a browser pointed at
	// 8080 got nothing while SOCKS worked.
	_, httpAddr, httpErr := serveHTTPProxy(ctx, st, opts.HTTP)
	if httpErr != nil {
		_ = socksLn.Close()
		a.setPhase("error", httpErr.Error())
		return httpErr
	}
	a.mu.Lock()
	a.proxyAdr = socksAddr
	a.httpAdr = httpAddr
	a.mu.Unlock()
	a.logf("proxy up: socks5 %s, http %s -> %s", socksAddr, httpAddr, label)
	return nil
}

// dialer is anything that can open a TCP connection by name.
type dialer interface {
	dial(ctx context.Context, network, addr string) (net.Conn, error)
}

// udpDialer is implemented by the tunnelled dialers (itsDialer/ipDialer):
// the link carries UDP itself, which is what plain DNS needs. It is a wider
// interface on purpose — callers type-assert, so hostDialer keeps working
// unchanged.
type udpDialer interface {
	dialUDP(ctx context.Context, addr string) (net.Conn, error)
}

// errNoUDP is returned by a dialer that only speaks TCP (the host, for one).
var errNoUDP = errors.New("dialer does not carry UDP")

// itsDialer sends flows through a stack, i.e. through the tunnel.
type itsDialer struct{ s *Stack }

func (d itsDialer) dial(ctx context.Context, network, addr string) (net.Conn, error) {
	return d.s.dial(ctx, network, addr)
}

func (d itsDialer) dialUDP(ctx context.Context, addr string) (net.Conn, error) {
	return d.s.dialUDP(ctx, addr)
}

// psiphonDialer hands flows to a Psiphon client's SOCKS port, and replaces the
// client when it exits or stops carrying traffic. Without this the port stays
// bound to a dead child and every request answers "reply 1" until the user
// restarts by hand.
type psiphonDialer struct {
	proc       *psiphonProc
	relaunch   func() (*psiphonProc, error)
	mu         sync.Mutex
	rel        sync.Mutex // serialises relaunch only
	relaunches int
	logf       func(string, ...any)
}

func newPsiphonDialer(p *psiphonProc, relaunch func() (*psiphonProc, error), logf func(string, ...any)) *psiphonDialer {
	return &psiphonDialer{proc: p, relaunch: relaunch, logf: logf}
}

func (d *psiphonDialer) dial(ctx context.Context, network, addr string) (net.Conn, error) {
	d.mu.Lock()
	p := d.proc
	d.mu.Unlock()
	if p != nil && p.tunnelUp() {
		return socksDialer(p.socks).dial(ctx, network, addr)
	}
	// Tunnel gone. Only one goroutine may relaunch: without this lock every
	// concurrent flow saw "down" at the same moment, each incremented the
	// counter, and each stop()ed a client another goroutine had just started.
	d.rel.Lock()
	defer d.rel.Unlock()
	// Re-read after taking the lock: someone else may have fixed it while we
	// waited, in which case there is nothing to do.
	d.mu.Lock()
	p = d.proc
	d.mu.Unlock()
	if p != nil && p.tunnelUp() {
		return socksDialer(p.socks).dial(ctx, network, addr)
	}
	if d.relaunch != nil && d.relaunches < 3 {
		d.mu.Lock()
		d.relaunches++
		left := d.relaunches
		d.mu.Unlock()
		d.logf("psiphon: the client stopped carrying traffic; restarting it (%d/3)", left)
		// Kill the old client first: it still holds the bolt database in its
		// data directory, and a second client pointed at the same directory
		// exits immediately with status 1 and no output.
		if p != nil {
			p.stop()
		}
		if np, err := d.relaunch(); err == nil {
			if line, ok := np.waitForTunnel(60 * time.Second); ok {
				d.mu.Lock()
				d.proc = np
				// A successful relaunch resets the budget: the counter is
				// meant to stop a crash loop, not to cap restarts per process
				// lifetime (after 3 the client was never restarted again).
				d.relaunches = 0
				d.mu.Unlock()
				d.logf("psiphon: back up (%s)", line)
				return socksDialer(np.socks).dial(ctx, network, addr)
			}
			np.stop()
			d.logf("psiphon: the restarted client still cannot carry a request")
		} else {
			d.logf("psiphon: restart failed: %v", err)
		}
	}
	if p == nil {
		return nil, errors.New("psiphon: no client")
	}
	return socksDialer(p.socks).dial(ctx, network, addr)
}

// ---------------------------------------------------------------- DoH resolver

// dohServers is the built-in list. Every entry speaks DNS-over-HTTPS
// (RFC 8484: application/dns-message over POST), so one code path serves all
// of them. They are probed for latency and the winner becomes the resolver for
// both the local proxies and TUN mode.
//
// The list is intentionally diverse: two anycast AdGuard instances, Quad9,
// Cloudflare, Mullvad, and a handful of independent European operators. If the
// network blocks or poisons one, another answers.
var dohServers = []string{
	"https://cubedns.com/dns-query",
	"https://94.140.15.16/dns-query",
	"https://94.140.15.15/dns-query",
	"https://dns.kernel-error.de/dns-query",
	"https://adfreedns.top/dns-query",
	"https://dns.artikel10.org/dns-query",
	"https://frd4wvnobp.cloudflare-gateway.com/dns-query",
	"https://dnsbunker.org/dns-query",
	"https://dus01.dnscry.pt/dns-query",
	"https://94.140.14.14/dns-query",
	"https://ams02.dnscry.pt/dns-query",
	"https://185.222.222.222/dns-query",
	"https://max.rethinkdns.com/dns-query",
	"https://doh.sb/dns-query",
	"https://de-fra.doh.sb/dns-query",
	"https://dns.vault81.de/dns-query",
	"https://ad.tzockt.beer/dns-query",
	"https://dns.redvau.lt/dns-query",
	"https://dns.crystalyx.net/dns-query",
	"https://fra02.dnscry.pt/dns-query",
	"https://cloudflare-dns.com/dns-query",
	"https://dns.quad9.net/dns-query",
	"https://dns.google/dns-query",
	"https://dns.mullvad.net/dns-query",
	"https://doh.libredns.gr/dns-query",
	"https://dns.ffmuc.net/dns-query",
}

// hostDialer dials on the host network without going through a Stack.
type hostDialer struct{}

func (hostDialer) dial(ctx context.Context, network, addr string) (net.Conn, error) {
	d := &net.Dialer{Timeout: 10 * time.Second}
	return d.DialContext(ctx, network, addr)
}

// dohResolver is a net.Resolver backed by DNS-over-HTTPS over an arbitrary
// dialer (a tunnel, usually). Plain UDP:53 is either blocked or answered by
// whoever controls the path; this is not.
// cachedAnswer holds one DoH reply for a few seconds. Browsers ask the same
// names over and over; re-asking every time just multiplies load on the tunnel.
type cachedAnswer struct {
	body []byte
	exp  time.Time
}

type dohResolver struct {
	urls []string
	d    dialer
	// bootstrap finds the DoH server's own host name. It must NEVER go through
	// this resolver: doing so recursed (resolve host -> DoH -> resolve host)
	// and ate a gigabyte of memory in under two seconds.
	bootstrap func(context.Context, string) ([]string, error)
	mu        sync.Mutex
	best      string
	bestMs    int64
	fail      map[string]int
	res       *net.Resolver
	lastErr   string
	cache     map[string]cachedAnswer
	dead      map[string]time.Time
	sem       chan struct{}
	logf      func(string, ...any)
	// mode is the setting this resolver was built from, so a stack can rebuild
	// it after a reconnect.
	mode string
	// plain is the ordered list of UDP/53 servers to try with dns(), and
	// plainBest is the last one that answered. Empty means this resolver only
	// knows DoH — the caller then falls back to it.
	plain     []string
	plainBest string
}

func newDoHResolver(d dialer, bootstrap func(context.Context, string) ([]string, error), urls []string, logf func(string, ...any)) *dohResolver {
	if d == nil {
		// A nil dialer used to panic inside a goroutine, which is unrecoverable
		// and prints a stack trace instead of a message. Say it plainly.
		panic("newDoHResolver: nil dialer (use hostDialer{} to go out over the host, ipDialer{stack} through a tunnel)")
	}
	if len(urls) == 0 {
		urls = dohServers
	}
	if bootstrap == nil {
		bootstrap = net.DefaultResolver.LookupHost
	}
	// IP-literal servers first: they need no name lookup at all, and name
	// lookup is exactly what is unavailable when a network hijacks DNS (plain
	// UDP/53 through the tunnel does not work; only HTTPS does).
	sorted := make([]string, 0, len(urls))
	var hostOnly []string
	for _, u := range urls {
		hp := strings.TrimPrefix(u, "https://")
		hp = strings.SplitN(hp, "/", 2)[0]
		if h, _, err := net.SplitHostPort(hp); err == nil {
			hp = h
		}
		if net.ParseIP(hp) != nil {
			sorted = append(sorted, u)
		} else {
			hostOnly = append(hostOnly, u)
		}
	}
	sorted = append(sorted, hostOnly...)
	urls = sorted
	r := &dohResolver{d: d, bootstrap: bootstrap, urls: urls, fail: map[string]int{}, logf: logf, cache: map[string]cachedAnswer{}, dead: map[string]time.Time{}}
	r.res = &net.Resolver{
		PreferGo:     true,
		StrictErrors: false,
		Dial:         r.dialForResolver,
	}
	return r
}

// resolvConfName is what net.Resolver passes as the address when it wants to
// speak DNS: "host:53" or "[::1]:53". Anything else means the caller already
// chose a server, which we ignore on purpose — every query goes to DoH.
func (r *dohResolver) dialForResolver(ctx context.Context, network, address string) (net.Conn, error) {
	if network == "udp" {
		// net.Resolver picks this because it implements PacketConn, so it
		// speaks the classic one-message-in-one-message-out exchange instead of
		// length-prefixed TCP framing.
		a, b := net.Pipe()
		go func() {
			defer b.Close()
			r.servePipeDatagram(context.Background(), b)
		}()
		return dgramPipe{a}, nil
	}
	a, b := net.Pipe()
	go func() {
		defer b.Close()
		r.servePipeStream(context.Background(), b)
	}()
	return a, nil
}

// dgramPipe adapts a net.Pipe to the Conn+PacketConn interface net.Resolver
// looks for. A pipe keeps the framing of a byte stream; datagram mode is only
// the *interface* signal, so no length prefix is used on the wire.
type dgramPipe struct{ c net.Conn }

func (d dgramPipe) Read(b []byte) (int, error)         { return d.c.Read(b) }
func (d dgramPipe) Write(b []byte) (int, error)        { return d.c.Write(b) }
func (d dgramPipe) Close() error                       { return d.c.Close() }
func (d dgramPipe) LocalAddr() net.Addr                { return d.c.LocalAddr() }
func (d dgramPipe) RemoteAddr() net.Addr               { return d.c.RemoteAddr() }
func (d dgramPipe) SetDeadline(t time.Time) error      { return d.c.SetDeadline(t) }
func (d dgramPipe) SetReadDeadline(t time.Time) error  { return d.c.SetReadDeadline(t) }
func (d dgramPipe) SetWriteDeadline(t time.Time) error { return d.c.SetWriteDeadline(t) }
func (d dgramPipe) ReadFrom(p []byte) (int, net.Addr, error) {
	n, err := d.c.Read(p)
	return n, fakeAddr{}, err
}
func (d dgramPipe) WriteTo(p []byte, _ net.Addr) (int, error) { return d.c.Write(p) }

type fakeAddr struct{}

func (fakeAddr) Network() string { return "doH" }
func (fakeAddr) String() string  { return "doh" }

// servePipeDatagram answers classic DNS messages (one query, one answer, no
// length prefix) over DoH.
func (r *dohResolver) servePipeDatagram(ctx context.Context, c net.Conn) {
	var buf [2048]byte
	for {
		n, err := c.Read(buf[:])
		if err != nil {
			if r.logf != nil && !errors.Is(err, io.EOF) {
				r.logf("DNS: resolver pipe closed: %v", err)
			}
			return
		}
		if n < 12 {
			continue
		}
		q := make([]byte, n)
		copy(q, buf[:n])
		// The transaction ID must survive: net.Resolver drops any answer whose
		// ID does not match the query, and then just waits for its timeout.
		ans, err := r.exchange(ctx, q)
		if err != nil {
			r.failMsg(err)
			f := make([]byte, 12)
			copy(f, q[:12])
			// QR set, RD copied, RCODE 2 (SERVFAIL): never 3, which claims the
			// name does not exist.
			f[2], f[3] = orWith(q, 0x80), 0x02
			_, _ = c.Write(f)
			continue
		}
		if len(ans) > len(buf)-1 {
			f := make([]byte, 12)
			copy(f, q[:12])
			// NOERROR + TC: the answer exists, it just did not fit.
			f[2], f[3] = orWith(q, 0x80|0x02), 0x00
			_, _ = c.Write(f)
			continue
		}
		if _, err := c.Write(ans); err != nil {
			return
		}
	}
}

// servePipeStream answers length-prefixed DNS messages, used when net.Resolver
// retries over TCP.
func (r *dohResolver) servePipeStream(ctx context.Context, c net.Conn) {
	for {
		hdr := make([]byte, 2)
		if _, err := io.ReadFull(c, hdr); err != nil {
			return
		}
		n := int(hdr[0])<<8 | int(hdr[1])
		if n == 0 || n > 4096 {
			return
		}
		q := make([]byte, n)
		if _, err := io.ReadFull(c, q); err != nil {
			return
		}
		ans, err := r.exchange(ctx, q)
		if err != nil {
			r.failMsg(err)
			f := make([]byte, 12)
			copy(f, q[:12])
			f[2], f[3] = orWith(q, 0x80), 0x02
			_, _ = c.Write(append([]byte{0, 12}, f...))
			continue
		}
		if _, err := c.Write(append([]byte{byte(len(ans) >> 8), byte(len(ans))}, ans...)); err != nil {
			return
		}
	}
}

// failMsg keeps one diagnostic line, so a resolver that never answers can be
// explained instead of surfacing as a bare "server misbehaving".
func (r *dohResolver) failMsg(err error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.lastErr = err.Error()
}

// Best names the server that last answered, for the log line.
func (r *dohResolver) Best() string {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.best == "" {
		return "(none yet)"
	}
	return r.best
}

// probe resolves one well-known name and returns what answered. Used right
// after the tunnel comes up so the log states whether DoH works, instead of
// leaving the user to guess why names fail.
func (r *dohResolver) probe(ctx context.Context) (string, bool) {
	cctx, cancel := context.WithTimeout(ctx, 20*time.Second)
	defer cancel()
	start := time.Now()
	if _, err := r.res.LookupHost(cctx, "cloudflare.com"); err != nil {
		r.failMsg(err)
		return "", false
	}
	return fmt.Sprintf("%dms", time.Since(start).Milliseconds()), true
}

// LastError reports why DoH is not answering.
func (r *dohResolver) LastError() string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.lastErr
}

// exchange sends one DNS wire message over DoH.
//
// It never abandons a connection attempt: an abandoned dial inside the
// userspace network stack keeps a half-open TCP session and eventually wedges
// the stack (that is exactly what "server misbehaving" and subsequent stalls
// were). Every attempt is cancelled through its context and joined before the
// next one starts, and forever-dead servers are remembered so they are not
// retried on every single query.
// resolveTCP opens the TCP connection a DoH query needs.
func resolveTCP(ctx context.Context, d dialer, addr string) (net.Conn, error) {
	return d.dial(ctx, "tcp", addr)
}

// dns is the plain-DNS half of the resolver: the tunnel's UDP link, port 53,
// no TLS. It is what the *only* DNS a SSTP session actually has is meant to
// be — the server assigns a resolver over IPCP (VPN Gate: 10.x.254.254) and
// that resolver answers plain UDP. Measured on a live VPN Gate session: all 26
// DoH endpoints time out (their :443 is filtered by the exit) while the
// assigned resolver is 1-4 ms away. Using DoH there was simply the wrong tool.
func (r *dohResolver) dns(ctx context.Context, q []byte) ([]byte, error) {
	ud, ok := r.d.(udpDialer)
	if !ok {
		return nil, errNoUDP
	}
	if len(r.plain) == 0 {
		return nil, errors.New("no plain-DNS server known")
	}
	var last error = errors.New("no plain-DNS server answered")
	for i, srv := range r.plain {
		if i >= 3 || ctx.Err() != nil {
			break
		}
		cctx, cancel := context.WithTimeout(ctx, 5*time.Second)
		ans, err := plainDNSAsk(cctx, ud, dnsSrvAddr(srv), q)
		cancel()
		if err == nil && len(ans) >= 12 {
			r.mu.Lock()
			r.plainBest = srv
			r.mu.Unlock()
			return ans, nil
		}
		if err != nil {
			last = fmt.Errorf("%s: %w", srv, err)
		}
	}
	return nil, last
}

// Mode says which path a name actually takes: the link's own UDP/53 resolver
// when one was configured, otherwise DoH.
func (r *dohResolver) Mode() string {
	if r != nil && len(r.plain) > 0 {
		return "plain"
	}
	return "doh"
}

// PlainBest is the UDP/53 server that last answered.
func (r *dohResolver) PlainBest() string {
	r.mu.Lock()
	defer r.mu.Unlock()
	return r.plainBest
}

// probePlain asks a real question over plain DNS and reports the latency, so
// the log says the truth about which path names actually take.
func (r *dohResolver) probePlain(ctx context.Context) (string, bool) {
	if len(r.plain) == 0 {
		return "", false
	}
	q, err := buildAQuery("cloudflare.com")
	if err != nil {
		return "", false
	}
	start := time.Now()
	cctx, cancel := context.WithTimeout(ctx, 6*time.Second)
	defer cancel()
	ans, err := r.dns(cctx, q)
	if err != nil || len(ans) < 12 {
		r.mu.Lock()
		if err != nil {
			r.lastErr = err.Error()
		}
		r.mu.Unlock()
		return "", false
	}
	return fmt.Sprintf("%d answer(s) for cloudflare.com in %s", countAAnswers(ans), time.Since(start).Round(time.Millisecond)), true
}

// buildAQuery makes a minimal recursive A query. Small enough to keep the
// hand-rolled encoder honest.
func buildAQuery(name string) ([]byte, error) {
	name = strings.TrimSuffix(name, ".")
	if name == "" {
		return nil, errors.New("empty name")
	}
	b := make([]byte, 12, 64)
	binary.BigEndian.PutUint16(b[0:], uint16(time.Now().UnixNano())) // ID
	binary.BigEndian.PutUint16(b[2:], 0x0100)                        // RD
	binary.BigEndian.PutUint16(b[4:], 1)                             // QDCOUNT
	for _, label := range strings.Split(name, ".") {
		if len(label) == 0 || len(label) > 63 {
			return nil, fmt.Errorf("bad label %q", label)
		}
		b = append(b, byte(len(label)))
		b = append(b, label...)
	}
	b = append(b, 0, 0, 1, 0, 1) // root, QTYPE=A, QCLASS=IN
	return b, nil
}

// countAAnswers is deliberately crude: it only has to be non-zero for a name
// that exists.
func countAAnswers(msg []byte) int {
	if len(msg) < 12 {
		return 0
	}
	return int(binary.BigEndian.Uint16(msg[6:]))
}

// dnsSrvAddr adds :53 when a server was stored as a bare address, which is how
// IPCP hands it over.
func dnsSrvAddr(s string) string {
	if _, _, err := net.SplitHostPort(s); err == nil {
		return s
	}
	return net.JoinHostPort(s, "53")
}

// plainDNSAsk is one request/response over a UDP flow carried by the tunnel.
func plainDNSAsk(ctx context.Context, ud udpDialer, server string, q []byte) ([]byte, error) {
	pc, err := ud.dialUDP(ctx, server)
	if err != nil {
		return nil, err
	}
	defer pc.Close()
	dl, _ := ctx.Deadline()
	_ = pc.SetDeadline(dl)
	if _, err := pc.Write(q); err != nil {
		return nil, err
	}
	buf := make([]byte, 1500)
	for {
		n, err := pc.Read(buf)
		if err != nil {
			return nil, err
		}
		if n < 12 || len(q) < 2 {
			continue
		}
		// UDP is not a stream: a reply for another query can arrive. Only the
		// one with this transaction ID belongs to this call.
		if buf[0] != q[0] || buf[1] != q[1] {
			continue
		}
		out := make([]byte, n)
		copy(out, buf[:n])
		return out, nil
	}
}

func (r *dohResolver) exchange(ctx context.Context, q []byte) ([]byte, error) {
	key := dnsCacheKey(q)
	r.mu.Lock()
	if ca, ok := r.cache[key]; ok && time.Now().Before(ca.exp) {
		// The cached message carries the transaction ID of the query that
		// filled it. Answering a later query with it makes the client's
		// resolver discard the reply and wait for its timeout, so rewrite the
		// ID here — on a copy, never on the cached slice.
		out := make([]byte, len(ca.body))
		copy(out, ca.body)
		if len(out) >= 2 && len(q) >= 2 {
			out[0], out[1] = q[0], q[1]
		}
		r.mu.Unlock()
		return out, nil
	}
	cands := make([]string, 0, len(r.urls))
	if r.best != "" {
		cands = append(cands, r.best)
	}
	now := time.Now()
	for _, u := range r.urls {
		if u == r.best {
			continue
		}
		if until, bad := r.dead[u]; bad && now.Before(until) {
			continue
		}
		cands = append(cands, u)
	}
	r.mu.Unlock()

	if len(cands) == 0 {
		// Every server is on a five-minute cooldown. Returning an error here
		// made a whole network outage permanent: once the last server got its
		// second strike, *every* later query failed instantly with "no DoH
		// server left" until the timer expired, and nothing reset it. Clear the
		// strike list and try again — the cooldown is an optimisation, not a
		// verdict.
		if r.logf != nil {
			r.logf("DNS: every server is on cooldown; clearing the strike list and retrying")
		}
		r.mu.Lock()
		r.dead = map[string]time.Time{}
		for k := range r.fail {
			r.fail[k] = 0
		}
		r.mu.Unlock()
		cands = append(cands, r.urls...)
		if len(cands) == 0 {
			return nil, errors.New("no DoH server left to try")
		}
	}
	var last error = errors.New("no DoH server answered")
	for i := 0; i < len(cands) && i < 3; i++ {
		u := cands[i]
		if ctx.Err() != nil {
			return nil, ctx.Err()
		}
		// 5s, not 3: one budget covers dial + TLS + query, and a cold TLS
		// handshake to a distant resolver regularly took longer than 3,
		// which marked good servers dead.
		cctx, cancel := context.WithTimeout(ctx, 5*time.Second)
		start := time.Now()
		ans, err := r.ask(cctx, u, q)
		cancel()
		if err == nil {
			r.mu.Lock()
			r.best = u
			r.fail[u] = 0
			delete(r.dead, u)
			// Only cache a NOERROR answer: caching SERVFAIL/NXDOMAIN pinned a
			// transient failure in place for a whole minute.
			if len(ans) >= 4 && ans[3]&0x0f == 0 {
				cp := make([]byte, len(ans))
				copy(cp, ans)
				r.cache[key] = cachedAnswer{body: cp, exp: time.Now().Add(60 * time.Second)}
			}
			if len(r.cache) > 512 {
				r.cache = map[string]cachedAnswer{}
			}
			r.mu.Unlock()
			return ans, nil
		}
		last = err
		r.mu.Lock()
		r.fail[u]++
		if r.fail[u] >= 2 {
			// Two strikes: skip it for five minutes instead of re-dialling a
			// black hole on every query.
			r.dead[u] = time.Now().Add(5 * time.Minute)
		}
		r.mu.Unlock()
		if r.logf != nil {
			r.logf("DNS: %s failed after %dms: %v", strings.TrimPrefix(u, "https://"), time.Since(start).Milliseconds(), err)
		}
	}
	return nil, last
}

// orWith copies the query's flag byte and ORs the caller's bits into it, so a
// synthesized answer keeps the client's own RD bit instead of inventing flags.
func orWith(q []byte, bits byte) byte {
	if len(q) < 3 {
		return bits
	}
	return q[2] | bits
}

// dnsCacheKey ignores the transaction ID, so two lookups of the same question
// share one answer.
func dnsCacheKey(q []byte) string {
	if len(q) < 2 {
		return string(q)
	}
	k := make([]byte, len(q))
	copy(k, q)
	k[0], k[1] = 0, 0
	return string(k)
}

// ask performs one RFC 8484 POST against a single server.
func (r *dohResolver) ask(ctx context.Context, server string, q []byte) ([]byte, error) {
	u, err := url.Parse(server)
	if err != nil {
		return nil, err
	}
	port := u.Port()
	if port == "" {
		port = "443"
	}
	// Resolve the server's own name: by IP if it has one, otherwise by the
	// tunnel's resolver. Re-entering this resolver would recurse.
	host := u.Hostname()
	addr := host
	if net.ParseIP(host) == nil {
		cctx, cc := context.WithTimeout(ctx, 12*time.Second)
		ips, lerr := r.lookup(cctx, host)
		cc()
		if lerr != nil || len(ips) == 0 {
			return nil, fmt.Errorf("%s: resolve: %w", host, lerr)
		}
		addr = ips[0]
	}
	cctx, cc := context.WithTimeout(ctx, 15*time.Second)
	defer cc()
	conn, err := resolveTCP(ctx, r.d, net.JoinHostPort(addr, port))
	if err != nil {
		return nil, fmt.Errorf("%s: %w", host, err)
	}
	defer conn.Close()
	_ = conn.SetDeadline(time.Now().Add(15 * time.Second))
	tc := tls.Client(conn, &tls.Config{
		ServerName: host,
		NextProtos: []string{"http/1.1"},
		MinVersion: tls.VersionTLS12,
	})
	if err := tc.HandshakeContext(cctx); err != nil {
		return nil, fmt.Errorf("%s: tls: %w", host, err)
	}
	body := bytes.NewReader(q)
	req, err := http.NewRequestWithContext(cctx, http.MethodPost, server, body)
	if err != nil {
		return nil, err
	}
	req.Host = u.Host
	req.Header.Set("Content-Type", "application/dns-message")
	req.Header.Set("Accept", "application/dns-message")
	req.Header.Set("User-Agent", "warpnest")
	if err := req.Write(tc); err != nil {
		return nil, fmt.Errorf("%s: write: %w", host, err)
	}
	resp, err := http.ReadResponse(bufio.NewReader(tc), req)
	if err != nil {
		return nil, fmt.Errorf("%s: read: %w", host, err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		_, _ = io.Copy(io.Discard, io.LimitReader(resp.Body, 1024))
		return nil, fmt.Errorf("%s: HTTP %d", host, resp.StatusCode)
	}
	ans, err := io.ReadAll(io.LimitReader(resp.Body, 8192))
	if err != nil {
		return nil, fmt.Errorf("%s: body: %w", host, err)
	}
	if len(ans) < 12 {
		return nil, fmt.Errorf("%s: short answer", host)
	}
	return ans, nil
}

// lookup resolves a name to IPs for reaching a DoH server itself. It uses the
// supplied bootstrap, then a DoH server that is already an IP literal (so the
// chain bootstraps without any plain DNS at all).
func (r *dohResolver) lookup(ctx context.Context, host string) ([]string, error) {
	if ip := net.ParseIP(host); ip != nil {
		return []string{host}, nil
	}
	if r.bootstrap != nil {
		if as, err := r.bootstrap(ctx, host); err == nil && len(as) > 0 {
			return as, nil
		}
	}
	for _, u := range r.urls {
		if !strings.HasPrefix(u, "https://") {
			continue
		}
		hostPart := strings.SplitN(strings.TrimPrefix(u, "https://"), "/", 2)[0]
		if net.ParseIP(hostPart) == nil {
			continue
		}
		ans, err := r.ask(ctx, u, dnsQueryA(host))
		if err != nil {
			continue
		}
		if ips := parseAAnswer(ans); len(ips) > 0 {
			return ips, nil
		}
	}
	return nil, fmt.Errorf("cannot resolve %s for DoH bootstrap", host)
}

// dnsQueryA builds a minimal recursive A query for host.
func dnsQueryA(host string) []byte {
	b := []byte{0, 0, 0x01, 0x00, 0x00, 0x01, 0, 0, 0, 0, 0, 0}
	for _, label := range strings.Split(strings.TrimSuffix(host, "."), ".") {
		if len(label) == 0 || len(label) > 63 {
			continue
		}
		b = append(b, byte(len(label)))
		b = append(b, label...)
	}
	b = append(b, 0, 0, 1, 0, 1)
	return b
}

// parseAAnswer walks the answer section and returns IPv4 addresses. Enough DNS
// for bootstrapping; the real lookups go through net.Resolver.
func parseAAnswer(m []byte) []string {
	if len(m) < 12 {
		return nil
	}
	qd := int(m[4])<<8 | int(m[5])
	an := int(m[6])<<8 | int(m[7])
	off := 12
	skip := func() bool {
		for off < len(m) {
			l := int(m[off])
			if l == 0 {
				off++
				return true
			}
			if l&0xc0 == 0xc0 {
				off += 2
				return true
			}
			off += 1 + l
		}
		return false
	}
	for i := 0; i < qd; i++ {
		if !skip() || off+4 > len(m) {
			return nil
		}
		off += 4
	}
	var out []string
	for i := 0; i < an; i++ {
		if !skip() || off+10 > len(m) {
			break
		}
		typ := int(m[off])<<8 | int(m[off+1])
		rdlen := int(m[off+8])<<8 | int(m[off+9])
		off += 10
		if off+rdlen > len(m) {
			break
		}
		if typ == 1 && rdlen == 4 {
			out = append(out, net.IP(m[off:off+4]).String())
		}
		off += rdlen
	}
	return out
}

// pickSecond chooses a second-hop edge that differs from the first, so the
// two hops do not land on the same anycast server.
func pickSecond(preferred, used string) string {
	for _, c := range []string{preferred, defaultH2V4, "162.159.198.1", "162.159.199.2", "162.159.198.24"} {
		if c != "" && c != used {
			return c
		}
	}
	return defaultH2V4
}

func shortID(id string) string {
	if len(id) > 8 {
		return id[:8] + "..."
	}
	return id
}

func short6(k string) string {
	if len(k) <= 12 {
		return k
	}
	return k[:10] + "…"
}

// startPsiphonInTunnel runs the Psiphon client with all its egress forced
// through an existing tunnel. Psiphon's own SOCKS port is then reachable at
// 127.0.0.1, but the client's own connection to its servers never leaves the
// tunnel, so on the network there is only one flow: ours.
func startPsiphonInTunnel(ctx context.Context, binary, region string, st *Stack, psiphonData string, logf func(string, ...any)) (*psiphonProc, error) {
	if binary == "" {
		return nil, fmt.Errorf("no Psiphon binary: pass -psiphon <path>")
	}
	if _, err := os.Stat(binary); err != nil {
		return nil, fmt.Errorf("psiphon binary %s: %w", binary, err)
	}
	// A local relay: the child speaks plain SOCKS5 to it, and every CONNECT
	// is opened on the tunnel stack instead of the host network.
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	// NOT ctx: that is the *dial attempt* context, which the caller cancels the
	// moment the engine comes up. Derived from it, the relay died one instant
	// after "proxy up" and every request through it failed (reply 1). The relay
	// lives as long as the client, and stops via p.onStop / relayCancel.
	relayCtx, relayCancel := context.WithCancel(context.Background())
	go func() {
		<-relayCtx.Done()
		_ = ln.Close()
	}()
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(c net.Conn) {
				defer c.Close()
				host, port, err := socksServerNegotiate(c)
				if err != nil {
				}
				if err != nil {
					return
				}
				target := net.JoinHostPort(host, port)
				// Resolve the name through the tunnel, not the host: a local
				// DNS answer pointing at loopback or a private range both
				// leaks the query and gets the packet dropped.
				if net.ParseIP(host) == nil {
					rctx, rcancel := context.WithTimeout(relayCtx, 15*time.Second)
					ips, rerr := st.resolveHost(rctx, host)
					rcancel()
					if rerr != nil || len(ips) == 0 {
						logf("psiphon: relay lookup %s failed: %v", host, rerr)
						_, _ = c.Write([]byte{5, 4, 0, 1, 0, 0, 0, 0, 0, 0})
						return
					}
					target = net.JoinHostPort(ips[0], port)
				}
				d := itsDialer{st}
				dctx, dcancel := context.WithTimeout(relayCtx, 20*time.Second)
				up, err := d.dial(dctx, "tcp", target)
				dcancel()
				if err != nil {
					logf("psiphon: relay dial %s failed: %v", target, err)
					_, _ = c.Write([]byte{5, 1, 0, 1, 0, 0, 0, 0, 0, 0})
					return
				}
				logf("psiphon: relay dial %s ok", target)
				_, _ = c.Write([]byte{5, 0, 0, 1, 0, 0, 0, 0, 0, 0})
				splice(c, up)
			}(c)
		}
	}()
	logf("psiphon: egress relay %s -> inside the tunnel", ln.Addr())
	p, err := launchPsiphon(ctx, binary, region, "socks5://"+ln.Addr().String(), psiphonData, logf)
	if err != nil {
		relayCancel()
		return nil, err
	}
	p.onStop = relayCancel
	return p, nil
}

// socksServerNegotiate answers the client half of a SOCKS5 CONNECT and
// returns the requested destination.
func socksServerNegotiate(c net.Conn) (string, string, error) {
	_ = c.SetDeadline(time.Now().Add(30 * time.Second))
	h := make([]byte, 2)
	if _, err := io.ReadFull(c, h); err != nil || h[0] != 5 {
		return "", "", fmt.Errorf("not socks5")
	}
	if _, err := io.ReadFull(c, make([]byte, int(h[1]))); err != nil {
		return "", "", err
	}
	if _, err := c.Write([]byte{5, 0}); err != nil {
		return "", "", err
	}
	req := make([]byte, 4)
	if _, err := io.ReadFull(c, req); err != nil || req[1] != 1 {
		return "", "", fmt.Errorf("not CONNECT")
	}
	var host string
	switch req[3] {
	case 1:
		b := make([]byte, 4)
		if _, err := io.ReadFull(c, b); err != nil {
			return "", "", err
		}
		host = net.IP(b).String()
	case 4:
		b := make([]byte, 16)
		if _, err := io.ReadFull(c, b); err != nil {
			return "", "", err
		}
		host = net.IP(b).String()
	case 3:
		l := make([]byte, 1)
		if _, err := io.ReadFull(c, l); err != nil {
			return "", "", err
		}
		b := make([]byte, int(l[0]))
		if _, err := io.ReadFull(c, b); err != nil {
			return "", "", err
		}
		host = string(b)
	default:
		return "", "", fmt.Errorf("bad atyp")
	}
	pb := make([]byte, 2)
	if _, err := io.ReadFull(c, pb); err != nil {
		return "", "", err
	}
	_ = c.SetDeadline(time.Time{})
	return host, strconv.Itoa(int(pb[0])<<8 | int(pb[1])), nil
}

func (a *app) stop() {
	a.lifecycle.Lock()
	defer a.lifecycle.Unlock()
	a.mu.Lock()
	cancel, tr, h, done := a.cancel, a.tr, a.eng, a.runDone
	a.cancel = nil
	a.eng = nil
	a.gen++
	a.proxyAdr, a.httpAdr = "", ""
	a.phase = "idle"
	a.errMsg = ""
	a.mu.Unlock()
	if cancel == nil {
		a.mu.Lock()
		a.running = false
		a.mu.Unlock()
		return
	}
	cancel()
	// Closing the transport is what unblocks the packet pumps: they sit in a
	// blocking ReadPacket and never notice a cancelled context.
	if tr != nil {
		_ = tr.Close()
	}
	// Then tear down the rest of the engine: outer hop, inner stack,
	// Psiphon child, WireGuard device.
	if h != nil {
		h.close()
	}
	// Only now: the listener goroutines close their sockets when the context is
	// cancelled, and clearing the flag first let a quick Start collide with the
	// old still-bound ports ("address already in use").
	if done != nil {
		<-done
	}
	a.mu.Lock()
	a.running = false
	a.tr, a.inner, a.runDone = nil, nil, nil
	a.phase, a.errMsg = "idle", ""
	a.proxyAdr, a.httpAdr = "", ""
	a.mu.Unlock()
	a.logf("stopped")
}

func openBrowser(u string) {
	var cmd *exec.Cmd
	switch runtime.GOOS {
	case "windows":
		cmd = exec.Command("rundll32", "url.dll,FileProtocolHandler", u)
	case "darwin":
		cmd = exec.Command("open", u)
	default:
		cmd = exec.Command("xdg-open", u)
	}
	_ = cmd.Start()
}

// ------------------------------------------------------------------- main

func firstLine(s string) string {
	if i := strings.IndexByte(s, '\n'); i >= 0 {
		return s[:i]
	}
	return s
}

func main() {
	var (
		regFlag        = flag.Bool("register", false, "register a new WARP device and write config.json")
		scanFlag       = flag.Bool("scan", false, "probe the embedded Cloudflare endpoint pool")
		validateFlag   = flag.Bool("validate", false, "prove the endpoint carries traffic")
		setupFlag      = flag.Bool("setup", false, "the whole first run once: key, protocol, Psiphon, search, validate, save as a profile")
		protoFlag      = flag.String("protocol", "masque", "masque | masque-in-masque | warp (with -setup)")
		psiphonOnFlag  = flag.Bool("psiphon-first", false, "with -setup: carry MASQUE/WARP through Psiphon (never the other way round)")
		locFlag        = flag.String("loc", "", "with -setup: Psiphon egress region, e.g. DE")
		doctorFlag     = flag.Bool("doctor", false, "check device, WARP API, edge reachability and DNS, and say which step fails")
		proxyFlag      = flag.Bool("proxy", false, "run SOCKS5 + HTTP proxy")
		tunFlag        = flag.Bool("tun", false, "attach a TUN adapter (root/Administrator)")
		guiFlag        = flag.Bool("gui", false, "serve the browser GUI")
		dirFlag        = flag.String("data", "", "state directory (default ~/.warpnest or %APPDATA%/warpnest)")
		listenFlag     = flag.String("listen", "127.0.0.1:8787", "GUI listen address")
		openFlag       = flag.Bool("open", true, "open the browser for -gui")
		endpointFlag   = flag.String("endpoint", "", "MASQUE endpoint IP")
		h2Flag         = flag.Bool("h2", true, "use HTTP/2 over TCP/443 (works where UDP is blocked)")
		fragFlag       = flag.String("frag", "off", "ClientHello split: off|split|random|chunks")
		socksFlag      = flag.String("socks", "127.0.0.1:1080", "SOCKS5 listen address")
		httpFlag       = flag.String("http", "127.0.0.1:8080", "HTTP proxy listen address")
		ifaceFlag      = flag.String("iface", "warpnest", "TUN interface name")
		mtuFlag        = flag.Int("mtu", 1280, "MTU")
		fullFlag       = flag.Bool("full", true, "route everything through the tunnel (-tun)")
		sniFlag        = flag.String("sni", masqueSNI, "MASQUE SNI")
		only443        = flag.Bool("only443", true, "scan 443 only")
		countryFlag    = flag.String("country", "", "ask for an exit country (DE, FR, NL, GB, SE, US ...)")
		engineFlag     = flag.String("engine", "masque", "masque | wg | mim | psiphon | psiphon-rev | lantern | sstp")
		upstreamFlag   = flag.String("upstream", "", "reach the edge through socks5:// or http:// host:port")
		dohFlag        = flag.String("doh", "auto", "DNS over HTTPS: auto | off | https://server/dns-query")
		dohViaFlag     = flag.String("doh-via", "host", "send DoH over host (default) or tunnel")
		dohListen      = flag.String("doh-listen", defaultDoHListen(), "serve plain DNS on this address, answered over DoH (\"off\" to disable)")
		dohListFlag    = flag.Bool("doh-servers", false, "print the built-in DoH server list and exit")
		psiphonFlag    = flag.String("psiphon", "", "path to a Psiphon console client (engine psiphon/psiphon-rev)")
		psiphonData    = flag.String("psiphon-data", "", "directory for the Psiphon client's persistent state (must be writable)")
		regionFlag     = flag.String("region", "", "Psiphon egress region, e.g. US")
		lanternFlag    = flag.String("lantern", "", "path to the lantern-headless binary (engine lantern); auto-detected next to this program")
		lanternData    = flag.String("lantern-data", "", "Lantern state directory (default <binary dir>/lantern-data); holds the login token")
		lanternAuthF   = flag.String("lantern-auth", "", "once: email:password to log in to Lantern, or signup:email:password")
		sstpHostFlag   = flag.String("sstp-host", "", "MS-SSTP server hostname (e.g. public-vpn-90.opengw.net), engine sstp")
		sstpUserFlag   = flag.String("sstp-user", "vpn", "MS-SSTP user name")
		sstpPassFlag   = flag.String("sstp-pass", "vpn", "MS-SSTP password (or WARPNEST_SSTP_PASS)")
		sstpListFlag   = flag.Bool("sstp-list", false, "print the VPN Gate SSTP server list and exit")
		fingerFlag     = flag.String("fingerprint", "off", "TLS fingerprint to imitate: off (Go default) | chrome | firefox | safari | edge | ios | android | random")
		warmFlag       = flag.Bool("warm", true, "send throwaway requests through a fresh tunnel to prime it (turn off if a cold start never settles)")
		cdnFlag        = flag.String("cdn", "", "CDN front door: vercel | netlify | fastly | cloudflare | https://host/path")
		cdnCfgFlag     = flag.String("cdn-config", "", "print the deployment config for a CDN (vercel|netlify|fastly) and exit")
		cdnDestFlag    = flag.String("cdn-dest", "", "relay URL that -cdn-config should point at")
		lanternGet     = flag.Bool("lantern-install", false, "download the official lantern-headless release for this OS (checksum verified) and unpack it into -lantern-data")
		profileFlag    = flag.String("profile", "", "start with a saved profile (see -profile-list)")
		profSaveFlag   = flag.String("profile-save", "", "save the flags given on this command line as a profile of this name, then exit")
		profListFlag   = flag.Bool("profile-list", false, "list saved profiles")
		profDelFlag    = flag.String("profile-delete", "", "delete a saved profile")
		flowSaveFlag   = flag.String("flow-save", "", "save a raw configuration file (Xray/sing-box/Aether JSON) under this name, then exit")
		flowFileFlag   = flag.String("flow-file", "", "with -flow-save: the file to read the configuration from (- for stdin)")
		flowListFlag   = flag.Bool("flow-list", false, "list saved raw configurations")
		flowGetFlag    = flag.String("flow-get", "", "print a saved raw configuration to stdout")
		flowImportFlag = flag.String("flow-import", "", "import every configuration found in -flow-file (\"-\" = stdin; \"auto\" = derive names)")
		lanternNoSum   = flag.Bool("lantern-insecure", false, "with -lantern-install: run the download even when no checksum can be verified (refused by default)")
		lanternSocks   = flag.String("lantern-socks", defaultLanternSocks, "port the Lantern client is told to listen on (SOCKS5)")
		lanternHTTP    = flag.String("lantern-http", defaultLanternHTTP, "port the Lantern client is told to listen on (HTTP)")
		innerFlag      = flag.String("inner", "", "second-hop endpoint for -engine mim")
		regWGFlag      = flag.Bool("register-wg", false, "mint a WireGuard WARP key alongside the MASQUE one")
		regSecFlag     = flag.Bool("register-secondary", false, "mint the inner identity used by -engine mim")
		wgPortFlag     = flag.Int("wgport", 2408, "WireGuard port for -engine wg (2408, or 500/1701/4500/443 where UDP 2408 is blocked)")
	)
	flag.Parse()

	// buildOptions turns the command line into the same options struct the GUI
	// posts, so a profile saved from flags and one saved from the GUI are the same
	// thing on disk.
	buildOptions := func() options {
		o := defaultOptions()
		o.Mode = "proxy"
		if *tunFlag {
			o.Mode = "tun"
		}
		o.Engine = *engineFlag
		o.Endpoint = *endpointFlag
		o.UseH2 = *h2Flag
		o.Frag = *fragFlag
		o.Upstream = *upstreamFlag
		o.Psiphon = *psiphonFlag
		o.PsiphonData = *psiphonData
		o.Lantern = *lanternFlag
		o.LanternData = *lanternData
		o.Region = *regionFlag
		o.Inner = *innerFlag
		o.WGPort = *wgPortFlag
		o.Socks = *socksFlag
		o.HTTP = *httpFlag
		o.Iface = *ifaceFlag
		o.MTU = *mtuFlag
		o.Full = *fullFlag
		o.DNS = defaultOptions().DNS // no flag: the in-tunnel resolver is fixed
		o.DoH = *dohFlag
		o.DoHListen = *dohListen
		o.DoHVia = *dohViaFlag
		o.SNI = *sniFlag
		o.Fingerprint = *fingerFlag
		o.CDN = *cdnFlag
		o.NoWarm = !*warmFlag
		// The SSTP import belongs in the profile. It was only ever assigned on
		// the run path below, so "-profile-save name -engine sstp -sstp-host X"
		// stored the engine and silently dropped the server: the saved profile
		// could never connect.
		o.SSTPHost = *sstpHostFlag
		o.SSTPUser = *sstpUserFlag
		o.SSTPPass = firstNonEmpty(os.Getenv("WARPNEST_SSTP_PASS"), *sstpPassFlag)
		o.LanternAuth = firstNonEmpty(os.Getenv("WARPNEST_LANTERN_AUTH"), *lanternAuthF)
		return o
	}
	log.SetFlags(log.Ltime)
	log.SetPrefix("warpnest: ")

	dir := dataDir(*dirFlag)

	// Profile and flow commands are one-shot and run before anything touches
	// the network, so they are safe to use while a tunnel is running.
	if *sstpListFlag {
		if err := printSSTPServers(context.Background()); err != nil {
			fmt.Fprintf(os.Stderr, "sstp: %v\n", err)
			os.Exit(1)
		}
		os.Exit(0)
	}

	if *profListFlag {
		ps := loadProfiles(dir)
		if len(ps.Profiles) == 0 {
			fmt.Printf("no profiles in %s\n", profilesPath(dir))
			os.Exit(0)
		}
		for _, p := range ps.Profiles {
			mark := " "
			if strings.EqualFold(p.Name, ps.Last) {
				mark = "*"
			}
			fmt.Printf("%s %-24s %-14s %s\n", mark, p.Name, p.Saved, profileNote(p.Options))
		}
		os.Exit(0)
	}
	if *profDelFlag != "" {
		ps := loadProfiles(dir)
		if !ps.drop(*profDelFlag) {
			log.Fatalf("no profile called %q", *profDelFlag)
		}
		if err := ps.save(); err != nil {
			log.Fatalf("save profiles: %v", err)
		}
		fmt.Printf("deleted profile %q\n", *profDelFlag)
		os.Exit(0)
	}
	if *flowListFlag {
		ps := loadProfiles(dir)
		if len(ps.RawFlows) == 0 {
			fmt.Printf("no saved flows in %s\n", flowsDir(dir))
			os.Exit(0)
		}
		for _, f := range ps.RawFlows {
			fmt.Printf("%-24s %-8s %6d bytes  %s\n", f.Name, f.Kind, f.Bytes, f.Saved)
			if f.Command != "" {
				fmt.Printf("   %s\n", clip(firstLine(f.Command), 110, "…"))
			}
		}
		os.Exit(0)
	}
	if *flowGetFlag != "" {
		_, body, err := readRawFlow(dir, *flowGetFlag)
		if err != nil {
			log.Fatalf("%v", err)
		}
		fmt.Print(body)
		os.Exit(0)
	}
	if *profSaveFlag != "" {
		// Everything else on this command line becomes the profile.
		o := buildOptions()
		ps := loadProfiles(dir)
		p := ps.put(*profSaveFlag, o)
		if err := ps.save(); err != nil {
			log.Fatalf("save profiles: %v", err)
		}
		fmt.Printf("saved profile %q (%s)\nfile: %s\n", p.Name, profileNote(o), profilesPath(dir))
		os.Exit(0)
	}
	if *flowImportFlag != "" {
		var body []byte
		var err error
		if *flowFileFlag == "-" || *flowFileFlag == "" {
			body, err = io.ReadAll(os.Stdin)
		} else {
			body, err = os.ReadFile(*flowFileFlag)
		}
		if err != nil {
			log.Fatalf("read: %v", err)
		}
		name := *flowImportFlag
		if name == "auto" {
			name = ""
		}
		flows, skipped, err := importFlows(dir, name, string(body))
		if err != nil {
			log.Fatalf("%v", err)
		}
		for _, f := range flows {
			fmt.Printf("imported %-26s %-8s %6d B  %s\n", f.Name, f.Kind, f.Bytes, f.Label)
		}
		if len(skipped) > 0 {
			fmt.Printf("%d chunk(s) skipped\n", len(skipped))
		}
		os.Exit(0)
	}
	if *flowSaveFlag != "" {
		if *flowFileFlag == "" {
			log.Fatalf("-flow-save needs -flow-file <path> (or - for stdin)")
		}
		var body []byte
		var err error
		if *flowFileFlag == "-" {
			body, err = io.ReadAll(os.Stdin)
		} else {
			body, err = os.ReadFile(*flowFileFlag)
		}
		if err != nil {
			log.Fatalf("read flow: %v", err)
		}
		f, err := saveRawFlow(dir, *flowSaveFlag, "", string(body))
		if err != nil {
			log.Fatalf("save flow: %v", err)
		}
		fmt.Printf("saved flow %q (%s, %d bytes)\nfile: %s\n", f.Name, f.Kind, f.Bytes,
			filepath.Join(flowsDir(dir), f.File))
		if f.Command != "" {
			fmt.Printf("command: %s\n", clip(firstLine(f.Command), 110, "…"))
		}
		os.Exit(0)
	}

	cfg, err := loadConfig(dir)
	if err == nil {
		log.Printf("device %s (%s)", cfg.ID, cfg.IPv4)
	} else if !*regFlag {
		// Distinguish "nothing here" from "something here is broken": the old
		// message told a user with a corrupt config.json to register, which
		// then overwrote the very file that could have been repaired.
		if _, statErr := os.Stat(filepath.Join(dir, "config.json")); statErr == nil {
			log.Printf("config.json in %s cannot be used: %v", dir, err)
			log.Printf("  (a backup of the previous device is kept as config.json.bak by -register)")
		} else {
			log.Printf("no device in %s: run with -register (or use the GUI)", dir)
		}
	}

	ctx, stop := signal.NotifyContext(context.Background(), os.Interrupt, syscall.SIGTERM)
	defer stop()

	switch {
	case *cdnCfgFlag != "":
		name, body, err := cdnConfigFor(*cdnCfgFlag, *cdnDestFlag)
		if err != nil {
			log.Fatalf("%v", err)
		}
		fmt.Printf("# %s\n\n%s", name, body)
		return
	case *lanternGet:
		dest := *lanternData
		if dest == "" {
			// Beside the program: the auto-detection above looks there, so an
			// install needs no further flags.
			if self, err := os.Executable(); err == nil {
				dest = filepath.Dir(self)
			} else {
				dest = dir
			}
		}
		p, err := lanternInstall(ctx, dest, *lanternNoSum, log.Printf)
		if err != nil {
			log.Fatalf("lantern install: %v", err)
		}
		fmt.Printf("installed : %s\nrun       : %s -proxy -engine lantern -lantern %s\n", p, os.Args[0], p)
		return
	case *dohListFlag:
		for i, u := range dohServers {
			fmt.Printf("%2d  %s\n", i+1, u)
		}
		return
	case *regSecFlag:
		if cfg == nil {
			log.Fatalf("no device yet: run -register first")
		}
		s2, err := register(ctx, "warpnest-inner", "PC", "en_US", "")
		if err != nil {
			log.Fatalf("register inner: %v", err)
		}
		cfg.Secondary = s2
		if err := saveConfig(dir, cfg); err != nil {
			log.Fatalf("save: %v", err)
		}
		fmt.Printf("inner device : %s\ntunnel ip    : %s\n", s2.ID, s2.IPv4)

	case *regWGFlag:
		cfg2, _, err := registerWG(ctx)
		if err != nil {
			log.Fatalf("register wg: %v", err)
		}
		// WireGuard identity lives beside the MASQUE device, never on top of
		// it: -registerWG used to write a WG-only config.json over a perfectly
		// good MASQUE device.
		if _, statErr := os.Stat(filepath.Join(dir, "config.json")); statErr == nil && cfg != nil && cfg.PrivateKey == "" {
			cfg = nil
		}
		if cfg == nil {
			// No MASQUE device on disk: keep this key in its own file so the
			// next -register does not have to fight it. The address the API
			// assigned to THIS identity is saved too — the tunnel used to be
			// built with the MASQUE device's addresses, which only worked when
			// the two happened to be the same.
			cfg = cfg2
			if werr := saveWGOnly(dir, cfg); werr != nil {
				log.Fatalf("save: %v", werr)
			}
			fmt.Printf("wireguard key : %s\npeer          : %s\n", short6(cfg2.WGPublic), short6(cfg2.WGPeerPublic))
			fmt.Printf("saved to      : %s\n\nNo MASQUE device on disk yet, so there is nothing for the\n"+
				"WireGuard identity to ride on. Run -register first, then -register-wg.\n",
				filepath.Join(dir, "wireguard.json"))
			return
		}
		cfg.WGPrivate = cfg2.WGPrivate
		cfg.WGPublic = cfg2.WGPublic
		cfg.WGPeerPublic = cfg2.WGPeerPublic
		// The addresses belong to *this* identity. Only the keys used to be
		// copied, so -engine wg kept building its stack on the MASQUE
		// device's tunnel IPs and the tunnel carried nothing.
		cfg.WGIPv4, cfg.WGIPv6 = cfg2.WGIPv4, cfg2.WGIPv6
		if err := saveConfig(dir, cfg); err != nil {
			log.Fatalf("save: %v", err)
		}
		fmt.Printf("wireguard key : %s\npeer          : %s\nconfig        : %s\n",
			short6(cfg.WGPublic), short6(cfg.WGPeerPublic), filepath.Join(dir, "config.json"))

	case *regFlag:
		c, err := register(ctx, "warpnest", "PC", "en_US", "")
		if err != nil {
			log.Fatalf("register: %v", err)
		}
		// The GUI path always kept a backup; this one overwrote config.json
		// with no way back, which is how a device spent for a transient
		// reason became unrecoverable.
		if old, lerr := loadConfig(dir); lerr == nil && old != nil && old.PrivateKey != "" {
			if b, berr := json.MarshalIndent(old, "", "  "); berr == nil {
				bak := filepath.Join(dir, "config.json.bak")
				if werr := os.WriteFile(bak, append(b, '\n'), 0o600); werr == nil {
					fmt.Printf("previous  : %s (saved to %s)\n", shortID(old.ID), bak)
				}
			}
		}
		if err := saveConfig(dir, c); err != nil {
			log.Fatalf("save: %v", err)
		}
		fmt.Printf("\ndevice   : %s\ntunnel ip: %s / %s\nendpoint : %s\npinned   : %.40s…\nconfig   : %s\n",
			c.ID, c.IPv4, c.IPv6, c.EndpointH2V4, c.EndpointPubKey, filepath.Join(dir, "config.json"))

	case *setupFlag:
		in := defaultOptions()
		in.Mode = "proxy"
		if *tunFlag {
			in.Mode = "tun"
		}
		in.Protocol = *protoFlag
		in.Carrier = "direct"
		if *psiphonOnFlag {
			in.Carrier = "psiphon"
		}
		in.Loc = *locFlag
		in.Psiphon = *psiphonFlag
		in.PsiphonData = *psiphonData
		in.Upstream = *upstreamFlag
		in.Socks, in.HTTP = *socksFlag, *httpFlag
		in.Fingerprint = *fingerFlag
		if *profileFlag != "" {
			// start from the saved choices, then override with the flags
			if p, perr := (&app{dir: dir}).lookupProfile(*profileFlag); perr == nil {
				in = applyProfile(in, p)
				in.Protocol = *protoFlag
			}
		}
		a := &app{dir: dir, cfg: cfg, options: in, logs: []string{}, baseCtx: ctx}
		fmt.Printf("setup: this runs ONCE and saves a profile\n\n")
		res, err := a.setupOnce(ctx, in, *profileFlag, true)
		if err != nil {
			fmt.Printf("\nsetup failed: %v\n", err)
			os.Exit(1)
		}
		fmt.Printf("\nprofile %q saved. Next time:\n  warpnest -gui -data %s        (pick the profile, press Start)\n  warpnest -proxy -data %s -profile %s\n",
			res.Profile, dir, dir, res.Profile)

	case *doctorFlag:
		lines := runDoctor(dir, apiProxyFromEnv(),
			sstpConfig{Host: *sstpHostFlag, User: *sstpUserFlag,
				Pass: firstNonEmpty(os.Getenv("WARPNEST_SSTP_PASS"), *sstpPassFlag)}, 90*time.Second)
		fmt.Printf("warpnest doctor — data dir %s\n\n", dir)
		bad := 0
		for _, l := range lines {
			mark := "ok  "
			if !l.OK {
				mark = "FAIL"
				bad++
			}
			fmt.Printf("  %s %-8s %s\n", mark, l.Step, l.Msg)
		}
		fmt.Printf("\n%d of %d checks failed\n", bad, len(lines))
		if bad > 0 {
			os.Exit(1)
		}

	case *scanFlag:
		// Works with or without a device: probe() generates its own identity, and
		// the pin comparison is simply skipped when there is nothing to pin.
		if cfg == nil {
			log.Printf("no device: scanning with throwaway identities (no pin check)")
			cfg = &Config{}
		}
		res := scan(ctx, cfg, *only443, func(r scanResult) {
			if r.OK {
				log.Printf("  ok   %-24s %4dms alpn=%s pin=%v", r.Addr, r.RTTms, r.ALPN, r.PinOK)
			}
		})
		alive := 0
		for _, r := range res {
			if r.OK {
				alive++
			}
		}
		fmt.Printf("\n%d of %d reachable\n", alive, len(res))
		if alive > 0 {
			fmt.Printf("best: %s\n", res[0].Addr)
		}

	case *countryFlag != "":
		if cfg == nil {
			log.Fatalf("no device: run with -register first")
		}
		a := &app{dir: dir, cfg: cfg, phase: "idle", options: defaultOptions(), baseCtx: ctx}
		a.options.UseH2 = *h2Flag
		a.options.Frag = *fragFlag
		a.options.SNI = *sniFlag
		a.options.Endpoint = *endpointFlag
		res, tried, err := a.pickByCountry(ctx, *countryFlag, *h2Flag, *sniFlag, *fragFlag, *upstreamFlag, *fingerFlag, *cdnFlag)
		fmt.Printf("\nwanted   : %s\n", strings.ToUpper(*countryFlag))
		for _, t := range tried {
			mark := "dead"
			if t.OK {
				mark = fmt.Sprintf("%-22s exit %s", t.Country, t.Loc)
			}
			fmt.Printf("  %-18s %s (%s)\n", t.Addr, mark, t.Colo)
		}
		if err != nil {
			fmt.Printf("\n%v\n", err)
			os.Exit(1)
		}
		fmt.Printf("\nreached  : %s (%s) via %s, exit %s, %dms\n",
			res.Country, res.Loc, res.Colo, res.EgressIP, res.TotalMs)

	case *validateFlag:
		if cfg == nil {
			log.Fatalf("no device: run with -register first")
		}
		ep := *endpointFlag
		if ep == "" {
			ep = cfg.EndpointH2V4
		}
		var r validateResult
		if *engineFlag == "wg" {
			// Probe through the engine actually asked for. This used to always
			// run MASQUE, which made every WireGuard measurement a lie.
			if warm, wh, err := bringUp(ctx, cfg, engineOpts{engine: "wg", endpoint: ep, wgPort: *wgPortFlag}); err != nil {
				r = validateResult{Addr: ep, Reason: err.Error()}
			} else {
				// The stack has to sit on the addresses *this* identity was
				// assigned, not the MASQUE device's: that mismatch is why
				// "-validate -engine wg" reported a working transport as dead.
				r = validateOverEngine(ctx, warm, cfg, wh, "wg", "1.1.1.1", *mtuFlag)
				_ = warm.Close()
			}
		} else {
			// -fingerprint and -cdn were silently ignored here: the flag was
			// parsed, documented, and then thrown away, so "-validate" measured
			// a plain Go ClientHello no matter what was asked for.
			front, useFront, ferr := cdnFrontFor(*cdnFlag)
			if ferr != nil {
				log.Fatalf("%v", ferr)
			}
			fp := *fingerFlag
			if useFront && front.Fingerprint != "" && fp == "off" {
				fp = front.Fingerprint
			}
			r = validate(ctx, cfg, dialOptions{endpoint: ep, useH2: *h2Flag, sni: *sniFlag,
				frag: *fragFlag, fingerprint: fp, cdn: front, useCDN: useFront}, "1.1.1.1", *mtuFlag)
		}
		fmt.Printf("\nendpoint : %s\nusable   : %v\nreason   : %s\negress   : %s (warp=%s)\ntime     : %dms\n",
			r.Addr, r.OK, r.Reason, r.EgressIP, r.Warp, r.TotalMs)

	case *proxyFlag, *tunFlag:
		// One code path only. The CLI used to rebuild the proxy, failover and
		// keepalive itself, which is how it silently drifted out of sync with
		// the GUI (no engine fallback, no reconnect watcher). It now drives
		// the same app object the GUI does.
		// engine lantern needs no WARP device at all: it runs the official
		// Lantern client, which brings its own servers and its own login.
		mode := "proxy"
		if *tunFlag {
			mode = "tun"
		}
		ep := *endpointFlag
		if ep == "" && cfg != nil {
			ep = cfg.EndpointH2V4
			if ep == "" {
				ep = defaultH2V4
			}
		}
		a := &app{dir: dir, cfg: cfg, phase: "idle", options: defaultOptions(), baseCtx: ctx}
		opts := defaultOptions()
		opts.Mode = mode
		opts.Engine = *engineFlag
		opts.Endpoint = ep
		opts.UseH2 = *h2Flag
		opts.Frag = *fragFlag
		opts.SNI = *sniFlag
		opts.Upstream = *upstreamFlag
		opts.Psiphon = *psiphonFlag
		opts.PsiphonData = *psiphonData
		opts.Region = *regionFlag
		opts.Fingerprint = *fingerFlag
		opts.NoWarm = !*warmFlag
		opts.CDN = *cdnFlag
		opts.Lantern = *lanternFlag
		opts.LanternData = *lanternData
		// Prefer the environment: a password on the command line is visible to
		// every process that can read /proc/<pid>/cmdline, and land in shell
		// history besides.
		opts.LanternAuth = *lanternAuthF
		if auth := os.Getenv("WARPNEST_LANTERN_AUTH"); auth != "" {
			opts.LanternAuth = auth
		}
		if *lanternSocks != "" {
			// -lantern-socks/-lantern-http are the *client's* ports; the local
			// front end (opts.Socks/opts.HTTP) stays where the user put it.
			lanternClientSocks = *lanternSocks
			lanternClientHTTP = *lanternHTTP
		}
		opts.SSTPHost = *sstpHostFlag
		opts.SSTPUser = *sstpUserFlag
		opts.SSTPPass = *sstpPassFlag
		// Same rule as the Lantern login: the environment wins over the command
		// line so the password does not sit in the process list.
		if pw := os.Getenv("WARPNEST_SSTP_PASS"); pw != "" {
			opts.SSTPPass = pw
		}
		opts.Inner = *innerFlag
		opts.Socks = *socksFlag
		opts.HTTP = *httpFlag
		opts.Iface = *ifaceFlag
		opts.MTU = *mtuFlag
		opts.Full = *fullFlag
		opts.WGPort = *wgPortFlag
		opts.DoH = *dohFlag
		opts.DoHListen = *dohListen
		opts.DoHVia = *dohViaFlag
		// -profile fills in everything that was not given explicitly on this
		// command line, so "warpnest -proxy -profile home" is the whole flow.
		if *profileFlag != "" {
			p, perr := a.lookupProfile(*profileFlag)
			if perr != nil {
				log.Fatalf("%v", perr)
			}
			opts = applyCLIProfile(opts, p, flag.CommandLine)
			a.mu.Lock()
			a.profile = p.Name
			a.mu.Unlock()
			a.logf("using profile %q (%s)", p.Name, profileNote(p.Options))
		}
		if err := a.start(ctx, opts); err != nil {
			log.Fatalf("%v", err)
		}
		a.waitReady(240 * time.Second)
		a.mu.Lock()
		phase, errMsg, socksAddr, httpAddr := a.phase, a.errMsg, a.proxyAdr, a.httpAdr
		a.mu.Unlock()
		if phase == "error" {
			log.Fatalf("%s", errMsg)
		}
		if opts.Mode == "proxy" && socksAddr == "" && httpAddr == "" {
			log.Fatalf("the proxy did not come up (see the log above)")
		}
		if opts.Mode == "proxy" {
			log.Printf("SOCKS5 on %s, HTTP on %s — Ctrl-C to stop", socksAddr, httpAddr)
		}
		<-ctx.Done()

	default:
		_ = *guiFlag // -gui is the default; the flag exists to be explicit
		runGUI(ctx, dir, cfg, *listenFlag, *openFlag, *profileFlag, buildOptions())
	}
}

// -------------------------------------------------------------------- GUI

func runGUI(ctx context.Context, dir string, cfg *Config, listen string, open bool, profileName string, initial options) {
	a := &app{dir: dir, cfg: cfg, phase: "idle", options: initial, logs: []string{}, baseCtx: ctx}
	if cfg != nil && a.options.Endpoint == "" {
		a.options.Endpoint = cfg.EndpointH2V4
	}
	// "-gui -profile X" used to ignore the profile completely: the GUI always
	// booted with the defaults and the user had to find and press Load. The
	// profile is applied here so the page opens on the saved configuration.
	if p, err := a.lookupProfile(profileName); err == nil && profileName != "" {
		a.options = applyCLIProfile(initial, p, flag.CommandLine)
		a.profile = p.Name
		a.logf("using profile %q (%s)", p.Name, profileNote(p.Options))
	}

	// A per-run token. Without it any web page the user visits could POST to
	// 127.0.0.1 and stop the tunnel, re-register the device, or point the
	// engine at an arbitrary local executable (-psiphon is a path).
	tok := randToken()
	guard := func(fn http.HandlerFunc) http.HandlerFunc {
		return func(w http.ResponseWriter, r *http.Request) {
			if !sameOrigin(r) {
				writeJSON(w, 403, map[string]any{"error": "cross-origin request refused"})
				return
			}
			if r.Header.Get("X-Warpnest-Token") != tok {
				writeJSON(w, 403, map[string]any{"error": "bad or missing token (reload the page)"})
				return
			}
			fn(w, r)
		}
	}
	// Mutating routes must be POST with a JSON content type: a GET that changes
	// state is reachable from an <img> tag.
	mut := func(fn http.HandlerFunc) http.HandlerFunc {
		return guard(func(w http.ResponseWriter, r *http.Request) {
			if r.Method != http.MethodPost {
				writeJSON(w, 405, map[string]any{"error": "POST only"})
				return
			}
			if ct := r.Header.Get("Content-Type"); !strings.HasPrefix(ct, "application/json") &&
				ct != "" {
				writeJSON(w, 415, map[string]any{"error": "content-type must be application/json"})
				return
			}
			fn(w, r)
		})
	}

	mux := http.NewServeMux()
	mux.HandleFunc("/", func(w http.ResponseWriter, r *http.Request) {
		// The page carries the API token, and this route skipped sameOrigin
		// while every /api route checked it: a DNS-rebinding page could read
		// the token straight out of the HTML.
		if !sameOrigin(r) {
			http.Error(w, "cross-origin request refused", http.StatusForbidden)
			return
		}
		w.Header().Set("Content-Type", "text/html; charset=utf-8")
		// The token is injected into the page the user just loaded from
		// localhost; it never travels anywhere else.
		page := strings.Replace(guiHTML, "{{TOKEN}}", tok, 1)
		// Not hard-coded 127.0.0.1:53: that needs root on Linux and macOS, and
		// the field then failed for everyone who left it alone.
		page = strings.Replace(page, "{{DOHLISTEN}}", defaultDoHListen(), 1)
		_, _ = io.WriteString(w, page)
	})
	mux.HandleFunc("/api/status", guard(func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, 200, a.status())
	}))
	mux.HandleFunc("/api/register", mut(func(w http.ResponseWriter, r *http.Request) {
		// Registration goes to api.cloudflareclient.com, which is blocked on some
		// networks even when the edge is reachable. Apply the Upstream field first.
		var body struct {
			Force       bool   `json:"force"`
			Confirm     bool   `json:"confirm"`
			UseH2       *bool  `json:"use_http2"`
			Frag        string `json:"frag"`
			Upstream    string `json:"upstream"`
			Fingerprint string `json:"fingerprint"`
			CDN         string `json:"cdn"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			writeJSON(w, 400, map[string]any{"error": "bad JSON: " + err.Error()})
			return
		}
		a.applyUISettings(body.UseH2, body.Frag, body.Upstream, body.Fingerprint)
		a.applyUICDN(body.CDN)
		ask := func() bool { return body.Confirm }
		if err := a.registerAsk(context.WithoutCancel(a.baseCtx), body.Force, ask); err != nil {
			writeJSON(w, 502, map[string]any{"error": err.Error()})
			return
		}
		st := a.status()
		if st["error"] != "" {
			st["warning"] = st["error"]
		}
		writeJSON(w, 200, st)
	}))
	// /api/setup is the whole first run: key, protocol, Psiphon, search, validate,
	// save. It streams progress into the log and returns the profile it wrote.
	// /api/sstp/import remembers the three values from the SSTP form and reports
	// what they are: nothing is connected yet, so a wrong host name is not an
	// error here — Start is where the server is actually reached.
	mux.HandleFunc("/api/sstp/import", mut(func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Host string `json:"host"`
			User string `json:"user"`
			Pass string `json:"pass"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			writeJSON(w, 400, map[string]any{"error": "bad JSON: " + err.Error()})
			return
		}
		host := strings.TrimSpace(body.Host)
		host = strings.TrimPrefix(strings.TrimPrefix(host, "https://"), "http://")
		host = strings.TrimSuffix(host, "/")
		if host == "" {
			writeJSON(w, 400, map[string]any{"error": "a server host name is required (for VPN Gate: public-vpn-NNN.opengw.net)"})
			return
		}
		// VPN Gate's servers pick their certificate and their realm by name, and
		// the how-to page says plainly that a bare IP address does not work, so
		// say it here rather than after a failed TLS handshake.
		if net.ParseIP(host) != nil {
			writeJSON(w, 400, map[string]any{"error": "SSTP needs the server's host name, " +
				"not its IP address (VPN Gate: public-vpn-NNN.opengw.net)"})
			return
		}
		if body.User == "" {
			body.User = "vpn"
		}
		if body.Pass == "" {
			body.Pass = "vpn"
		}
		a.mu.Lock()
		a.options.SSTPHost = host
		a.options.SSTPUser = body.User
		a.options.SSTPPass = body.Pass
		a.mu.Unlock()
		a.logf("sstp: imported %s as %s (password %d chars)", host, body.User, len(body.Pass))
		writeJSON(w, 200, map[string]any{
			"ok": true, "host": host, "user": body.User,
			"note": "press Start to connect (the password is remembered for this run only)",
		})
	}))

	// /api/sstp/servers is the "search" step for this engine: VPN Gate publishes
	// its relay list, so the GUI offers the hosts instead of demanding one.
	mux.HandleFunc("/api/sstp/servers", mut(func(w http.ResponseWriter, r *http.Request) {
		ctx, cancel := context.WithTimeout(r.Context(), 30*time.Second)
		defer cancel()
		srvs, err := fetchVPNGateServers(ctx)
		if err != nil {
			writeJSON(w, 502, map[string]any{"error": err.Error()})
			return
		}
		if len(srvs) > 40 {
			srvs = srvs[:40]
		}
		writeJSON(w, 200, map[string]any{"ok": true, "servers": srvs, "count": len(srvs),
			"defaults": map[string]string{"user": "vpn", "pass": "vpn"}})
	}))

	// /api/sstp/stats reports the live tunnel: addresses, bytes, uptime.
	// Read-only, so a plain GET is right: the poll below runs every two seconds.
	mux.HandleFunc("/api/sstp/stats", guard(func(w http.ResponseWriter, r *http.Request) {
		a.mu.Lock()
		eng := a.eng
		host := a.options.SSTPHost
		phase, errMsg := a.phase, a.errMsg
		a.mu.Unlock()
		if eng == nil || eng.sstp == nil || eng.sstp.healthy() != nil {
			writeJSON(w, 200, map[string]any{"ok": false, "connected": false, "host": host,
				"phase": phase, "error": errMsg})
			return
		}
		out := eng.sstp.stat()
		writeJSON(w, 200, map[string]any{"ok": true, "connected": true, "stats": out})
	}))

	mux.HandleFunc("/api/setup", mut(func(w http.ResponseWriter, r *http.Request) {
		in := defaultOptions()
		var body struct {
			Profile string `json:"profile"`
			Save    *bool  `json:"save"`
			options
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			writeJSON(w, 400, map[string]any{"error": err.Error()})
			return
		}
		// The embedded struct keeps every field the form sent; defaults stay for
		// the rest.
		in = body.options
		if in.Socks == "" {
			in.Socks = defaultOptions().Socks
		}
		if in.HTTP == "" {
			in.HTTP = defaultOptions().HTTP
		}
		if in.MTU == 0 {
			in.MTU = defaultOptions().MTU
		}
		if in.Mode == "" {
			in.Mode = "proxy"
		}
		doSave := body.Save == nil || *body.Save
		a.setPhase("setting up", "")
		a.logf("setup: key, protocol %q, carrier %q, search, validate, save", in.Protocol, in.Carrier)
		// A setup run owns the tunnel for its duration.
		ctx, cancel := context.WithCancel(context.WithoutCancel(a.baseCtx))
		defer cancel()
		res, err := a.setupOnce(ctx, in, body.Profile, doSave)
		if err == nil {
			a.setPhase("idle", "")
			a.logf("setup complete: profile %q saved; press Start to connect", res.Profile)
		} else {
			a.setPhase("error", err.Error())
		}
		out := map[string]any{"result": res}
		if err != nil {
			out["error"] = err.Error()
		}
		writeJSON(w, 200, out)
	}))
	mux.HandleFunc("/api/startup", mut(func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Action     string `json:"action"` // "add" | "remove"
			WithTunnel bool   `json:"with_tunnel"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		a.mu.Lock()
		opts := a.options
		a.mu.Unlock()
		switch body.Action {
		case "remove":
			path := launcherPath(a.dir)
			_ = os.Remove(path)
			home, _ := os.UserHomeDir()
			_ = os.Remove(filepath.Join(home, ".config", "autostart", "warpnest.desktop"))
			_ = os.Remove(filepath.Join(home, "Library", "LaunchAgents", "com.warpnest.gui.plist"))
			if runtime.GOOS == "windows" {
				_ = exec.Command("reg", "delete",
					`HKCU\Software\Microsoft\Windows\CurrentVersion\Run`, "/v", "warpnest", "/f").Run()
			}
			a.logf("startup entry removed")
			writeJSON(w, 200, map[string]any{"ok": true})
			return
		}
		path, err := writeLauncher(a.dir, listen, body.WithTunnel, opts)
		if err != nil {
			writeJSON(w, 500, map[string]any{"error": err.Error()})
			return
		}
		what := registerAutostart(a.dir)
		a.logf("added to startup: %s (%s)", path, what)
		if body.WithTunnel {
			a.logf("  the launcher will also start a tunnel on %s with engine %q", opts.Socks, opts.Engine)
			a.logf("  if the endpoint is unreachable at login it retries in the background — remove it if that is unwanted")
		} else {
			a.logf("  the launcher opens the GUI only; press Start when you want the tunnel")
		}
		writeJSON(w, 200, map[string]any{"ok": true, "launcher": path, "registered": what})
	}))
	mux.HandleFunc("/api/doctor", mut(func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Upstream string `json:"upstream"`
			SSTPHost string `json:"sstp_host"`
			SSTPUser string `json:"sstp_user"`
			SSTPPass string `json:"sstp_pass"`
		}
		if r.Body != nil {
			_ = json.NewDecoder(r.Body).Decode(&body)
		}
		a.applyUISettings(nil, "", body.Upstream, "")
		// Fall back to whatever the SSTP form last imported.
		a.mu.Lock()
		sc := sstpConfig{Host: firstNonEmpty(body.SSTPHost, a.options.SSTPHost),
			User: firstNonEmpty(body.SSTPUser, a.options.SSTPUser),
			Pass: firstNonEmpty(body.SSTPPass, a.options.SSTPPass)}
		a.mu.Unlock()
		lines := runDoctor(a.dir, firstNonEmpty(apiProxyFromEnv(), body.Upstream), sc, 90*time.Second)
		for _, l := range lines {
			mark := "ok  "
			if !l.OK {
				mark = "FAIL"
			}
			a.logf("  %s %-8s %s", mark, l.Step, l.Msg)
		}
		writeJSON(w, 200, map[string]any{"checks": lines})
	}))
	mux.HandleFunc("/api/scan", mut(func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			UseH2       *bool  `json:"use_http2"`
			Frag        string `json:"frag"`
			Upstream    string `json:"upstream"`
			Fingerprint string `json:"fingerprint"`
			CDN         string `json:"cdn"`
		}
		if r.Body != nil {
			_ = json.NewDecoder(r.Body).Decode(&body)
		}
		a.applyUISettings(body.UseH2, body.Frag, body.Upstream, body.Fingerprint)
		a.applyUICDN(body.CDN)
		res, err := a.scanNow(context.WithoutCancel(a.baseCtx), true)
		out := map[string]any{"results": res}
		if err != nil {
			out["error"] = err.Error()
		}
		writeJSON(w, 200, out)
	}))
	mux.HandleFunc("/api/validate", mut(func(w http.ResponseWriter, r *http.Request) {
		// The body used to be ignored, so Validate probed whatever a.options
		// held from the last Start. Apply what the UI is actually showing.
		var body struct {
			UseH2       *bool  `json:"use_http2"`
			Frag        string `json:"frag"`
			Upstream    string `json:"upstream"`
			Fingerprint string `json:"fingerprint"`
			CDN         string `json:"cdn"`
		}
		if r.Body != nil {
			_ = json.NewDecoder(r.Body).Decode(&body)
		}
		a.applyUISettings(body.UseH2, body.Frag, body.Upstream, body.Fingerprint)
		a.applyUICDN(body.CDN)
		res, err := a.validateNow(context.WithoutCancel(a.baseCtx))
		out := map[string]any{"result": res}
		if err != nil {
			out["error"] = err.Error()
		}
		writeJSON(w, 200, out)
	}))
	mux.HandleFunc("/api/country", mut(func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Country     string `json:"country"`
			UseH2       *bool  `json:"use_http2"`
			Frag        string `json:"frag"`
			Upstream    string `json:"upstream"`
			Fingerprint string `json:"fingerprint"`
			CDN         string `json:"cdn"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		a.mu.Lock()
		haveCfg := a.cfg != nil
		a.mu.Unlock()
		if !haveCfg {
			writeJSON(w, 409, map[string]any{"error": "no device yet: press Generate WARP key"})
			return
		}
		h2 := true
		if body.UseH2 != nil {
			h2 = *body.UseH2
		}
		a.mu.Lock()
		sni := a.options.SNI
		fingerprint := a.options.Fingerprint
		cdn := a.options.CDN
		if body.Frag == "" {
			body.Frag = a.options.Frag
		}
		a.mu.Unlock()
		if body.Fingerprint != "" {
			fingerprint = body.Fingerprint
		}
		if body.CDN != "" {
			cdn = body.CDN
		}
		res, tried, err := a.pickByCountry(context.WithoutCancel(a.baseCtx), body.Country, h2, sni, body.Frag, body.Upstream, fingerprint, cdn)
		out := map[string]any{"result": res, "tried": tried}
		if err != nil {
			out["error"] = err.Error()
		}
		writeJSON(w, 200, out)
	}))
	mux.HandleFunc("/api/geo", guard(func(w http.ResponseWriter, r *http.Request) {
		a.mu.Lock()
		g := make([]validateResult, len(a.geo))
		copy(g, a.geo)
		a.mu.Unlock()
		writeJSON(w, 200, map[string]any{"results": g})
	}))
	// ---- profiles -------------------------------------------------------
	mux.HandleFunc("/api/profiles", guard(func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, 200, a.profileNames())
	}))
	mux.HandleFunc("/api/profile/save", mut(func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Name    string   `json:"name"`
			Options *options `json:"options"` // nil = use what is running / selected
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			writeJSON(w, 400, map[string]any{"error": err.Error()})
			return
		}
		if strings.TrimSpace(body.Name) == "" {
			writeJSON(w, 400, map[string]any{"error": "a profile needs a name"})
			return
		}
		opts := a.currentOptions()
		if body.Options != nil {
			opts = mergeOptions(opts, *body.Options)
		}
		ps := a.profiles()
		p := ps.put(body.Name, opts)
		if err := ps.save(); err != nil {
			writeJSON(w, 500, map[string]any{"error": err.Error()})
			return
		}
		a.mu.Lock()
		a.profile = p.Name
		a.mu.Unlock()
		a.logf("profile %q saved (%s)", p.Name, profileNote(opts))
		out := a.profileNames()
		out["saved"] = p.Name
		writeJSON(w, 200, out)
	}))
	mux.HandleFunc("/api/profile/load", mut(func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Name string `json:"name"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		p, err := a.lookupProfile(body.Name)
		if err != nil {
			writeJSON(w, 404, map[string]any{"error": err.Error()})
			return
		}
		a.mu.Lock()
		a.profile = p.Name
		a.options = p.Options
		a.mu.Unlock()
		ps := a.profiles()
		ps.Last = p.Name
		_ = ps.save()
		a.logf("profile %q loaded (%s)%s", p.Name, profileNote(p.Options), a.profileRunningNote())
		out := a.profileNames()
		out["options"] = p.Options
		writeJSON(w, 200, out)
	}))
	mux.HandleFunc("/api/profile/delete", mut(func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Name string `json:"name"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		ps := a.profiles()
		if !ps.drop(body.Name) {
			writeJSON(w, 404, map[string]any{"error": "no such profile"})
			return
		}
		_ = ps.save()
		a.mu.Lock()
		if strings.EqualFold(a.profile, body.Name) {
			a.profile = ""
		}
		a.mu.Unlock()
		a.logf("profile %q deleted", body.Name)
		writeJSON(w, 200, a.profileNames())
	}))
	// ---- raw flows (Xray/sing-box/Aether configurations) -----------------
	mux.HandleFunc("/api/flows", guard(func(w http.ResponseWriter, r *http.Request) {
		writeJSON(w, 200, a.flowStore())
	}))
	mux.HandleFunc("/api/flow/save", mut(func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Name string `json:"name"`
			Kind string `json:"kind"`
			Body string `json:"body"`
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			writeJSON(w, 400, map[string]any{"error": err.Error()})
			return
		}
		f, err := saveRawFlow(a.dir, body.Name, body.Kind, body.Body)
		if err != nil {
			writeJSON(w, 400, map[string]any{"error": err.Error()})
			return
		}
		a.logf("flow %q saved (%s, %d bytes)", f.Name, f.Kind, f.Bytes)
		out := a.flowStore()
		out["saved"] = f.Name
		writeJSON(w, 200, out)
	}))
	mux.HandleFunc("/api/flow/get", mut(func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Name string `json:"name"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		f, body2, err := readRawFlow(a.dir, body.Name)
		if err != nil {
			writeJSON(w, 404, map[string]any{"error": err.Error()})
			return
		}
		writeJSON(w, 200, map[string]any{"flow": f, "body": body2})
	}))
	// /api/flow/import is what the "+" button calls. It accepts pasted text or an
	// uploaded file (sent base64 by the GUI) and stores every configuration it
	// can find, uncut.
	mux.HandleFunc("/api/flow/import", mut(func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Name   string `json:"name"`
			Text   string `json:"text"`
			File   string `json:"file"`   // base64, from <input type=file>
			Fname  string `json:"fname"`  // original filename, used as the name
			Format string `json:"format"` // optional: aether | v2rayng | ...
		}
		if err := json.NewDecoder(r.Body).Decode(&body); err != nil {
			writeJSON(w, 400, map[string]any{"error": err.Error()})
			return
		}
		text := body.Text
		name := strings.TrimSpace(body.Name)
		if body.File != "" {
			raw, err := base64.StdEncoding.DecodeString(body.File)
			if err != nil {
				writeJSON(w, 400, map[string]any{"error": "upload was not valid base64: " + err.Error()})
				return
			}
			if len(raw) > 8<<20 {
				writeJSON(w, 413, map[string]any{"error": "file is larger than 8 MB"})
				return
			}
			text = string(raw)
			if name == "" && body.Fname != "" {
				name = strings.TrimSuffix(filepath.Base(body.Fname), filepath.Ext(body.Fname))
			}
		}
		flows, skipped, err := importFlows(a.dir, name, text)
		if err != nil {
			writeJSON(w, 400, map[string]any{"error": err.Error()})
			return
		}
		for _, f := range flows {
			a.logf("configuration %q imported (%s, %d bytes) — %s", f.Name, f.Kind, f.Bytes, f.Label)
		}
		if len(skipped) > 0 {
			a.logf("%d pasted configuration(s) could not be read", len(skipped))
		}
		out := a.flowStore()
		out["imported"] = len(flows)
		out["skipped"] = skipped
		writeJSON(w, 200, out)
	}))
	mux.HandleFunc("/api/flow/delete", mut(func(w http.ResponseWriter, r *http.Request) {
		var body struct {
			Name string `json:"name"`
		}
		_ = json.NewDecoder(r.Body).Decode(&body)
		if !dropRawFlow(a.dir, body.Name) {
			writeJSON(w, 404, map[string]any{"error": "no such flow"})
			return
		}
		a.logf("flow %q deleted", body.Name)
		writeJSON(w, 200, a.flowStore())
	}))

	mux.HandleFunc("/api/start", mut(func(w http.ResponseWriter, r *http.Request) {
		opts := defaultOptions()
		// The body is read ONCE and decoded twice. Doing it the other way round
		// (Decode(&opts) then ReadAll) read an already-consumed body, so the
		// secrets below were always empty — which is why typing a wrong SSTP
		// password in the GUI still connected: the typed password was dropped
		// on the floor and the stored one was used.
		raw, rerr := io.ReadAll(io.LimitReader(r.Body, 1<<16))
		if rerr != nil {
			writeJSON(w, 400, map[string]any{"error": rerr.Error()})
			return
		}
		// Decode into the defaults: any field the browser does not send keeps
		// its default instead of being blanked out.
		if len(raw) > 0 {
			if err := json.Unmarshal(raw, &opts); err != nil {
				writeJSON(w, 400, map[string]any{"error": err.Error()})
				return
			}
		}
		// Secrets arrive under keys of their own because options does not
		// marshal them: SSTPPass is json:"-" (so /api/status can never echo it)
		// and LanternAuth was always read this way.
		var secrets struct {
			SSTPPass    string `json:"sstp_pass"`
			LanternAuth string `json:"lantern_auth"`
		}
		if len(raw) > 0 {
			_ = json.Unmarshal(raw, &secrets)
		}
		if secrets.LanternAuth != "" {
			opts.LanternAuth = secrets.LanternAuth
		}
		// The SSTP login is not in the form after a page reload (the password is
		// never sent to the page), so fall back to what was imported or loaded
		// from a profile. Without this, Start after Load failed with "no server
		// hostname was given" even though the profile had one.
		a.mu.Lock()
		if opts.LanternAuth == "" {
			opts.LanternAuth = a.options.LanternAuth
		}
		if opts.SSTPHost == "" {
			opts.SSTPHost = a.options.SSTPHost
		}
		if opts.SSTPUser == "" {
			opts.SSTPUser = a.options.SSTPUser
		}
		if secrets.SSTPPass != "" {
			opts.SSTPPass = secrets.SSTPPass
		}
		if opts.SSTPPass == "" {
			opts.SSTPPass = a.options.SSTPPass
		}
		// VPN Gate's published login. Last resort only, so a profile that
		// relies on it still connects after the page has been reloaded.
		if opts.SSTPPass == "" {
			opts.SSTPPass = "vpn"
		}
		if opts.SSTPUser == "" {
			opts.SSTPUser = "vpn"
		}
		a.mu.Unlock()
		// The engine owns its establishment timeout. A separate GUI timer
		// could mark a later Start as failed after the original run stopped.
		if err := a.start(context.WithoutCancel(a.baseCtx), opts); err != nil {
			writeJSON(w, 409, map[string]any{"error": err.Error()})
			return
		}
		writeJSON(w, 200, map[string]any{"ok": true})
	}))
	mux.HandleFunc("/api/stop", mut(func(w http.ResponseWriter, r *http.Request) {
		// Consume the small JSON body before replying. Closing a Windows TCP
		// socket with unread request bytes can reset the response to Stop.
		_, _ = io.Copy(io.Discard, io.LimitReader(r.Body, 1<<16))
		a.stop()
		writeJSON(w, 200, map[string]any{"ok": true})
	}))

	ln, err := net.Listen("tcp", listen)
	if err != nil {
		log.Fatalf("listen %s: %v", listen, err)
	}
	u := "http://" + ln.Addr().String() + "/"
	log.Printf("GUI: %s", u)
	if open {
		openBrowser(u)
	}
	srv := &http.Server{Handler: mux, ReadHeaderTimeout: 10 * time.Second}
	go func() { _ = srv.Serve(ln) }()
	<-ctx.Done()
	a.stop()
	shut, cancel := context.WithTimeout(context.Background(), 3*time.Second)
	defer cancel()
	_ = srv.Shutdown(shut)
}

// randToken is 128 bits of hex, new for every GUI run.
func randToken() string {
	b := make([]byte, 16)
	if _, err := rand.Read(b); err != nil {
		return fmt.Sprintf("%x", time.Now().UnixNano())
	}
	return hex.EncodeToString(b)
}

// sameOrigin refuses a request whose Host is not the loopback address we are
// serving on, or whose Origin/Referer names another site. That blocks both
// cross-origin POSTs (which the browser does send, no-cors or not) and DNS
// rebinding (attacker.com resolving to 127.0.0.1 arrives with Host:
// attacker.com).
func sameOrigin(r *http.Request) bool {
	h := r.Host
	if h != "" {
		host, _, err := net.SplitHostPort(h)
		if err != nil {
			host = h
		}
		ip := net.ParseIP(host)
		if host != "localhost" && (ip == nil || !ip.IsLoopback()) {
			return false
		}
	}
	for _, o := range []string{r.Header.Get("Origin"), r.Header.Get("Referer")} {
		if o == "" {
			continue
		}
		u, err := url.Parse(o)
		if err != nil {
			return false
		}
		ip := net.ParseIP(u.Hostname())
		if u.Hostname() != "localhost" && (ip == nil || !ip.IsLoopback()) {
			return false
		}
	}
	return true
}

// currentOptions is the options the GUI is showing: what is running if it is,
// otherwise the last selection.
// engineFor maps the user's protocol choice onto the engine and the optional
// second hop. "masque-in-masque" is the nested form: a MASQUE tunnel whose inner
// hop is another CONNECT-IP session, which is what engine "mim" does.
func engineFor(proto string) (engine, inner string, err error) {
	switch strings.ToLower(strings.TrimSpace(proto)) {
	case "", "masque":
		return "masque", "", nil
	case "masque-in-masque", "mim", "masque+mim":
		return "mim", "", nil
	case "warp", "wg", "wireguard":
		return "wg", "", nil
	default:
		return "", "", fmt.Errorf("unknown protocol %q (masque | masque-in-masque | warp)", proto)
	}
}

// normalise applies the user's protocol/carrier vocabulary to the engine that
// actually runs. Called once, by the GUI and by -setup.
func (o *options) normalise() error {
	if o.Protocol != "" {
		e, inner, err := engineFor(o.Protocol)
		if err != nil {
			return err
		}
		o.Engine = e
		if inner != "" {
			o.Inner = inner
		}
	}
	switch strings.ToLower(strings.TrimSpace(o.Carrier)) {
	case "", "direct":
		o.Carrier = "direct"
	case "psiphon":
		o.Carrier = "psiphon"
		o.PsiphonOn = true
	default:
		return fmt.Errorf("unknown carrier %q (direct | psiphon)", o.Carrier)
	}
	if o.Loc != "" {
		o.Region = strings.ToUpper(o.Loc)
	}
	// One name for one thing: Carrier==psiphon must mean PsiphonOn.
	if o.PsiphonOn {
		o.Carrier = "psiphon"
	}
	return nil
}

func (a *app) currentOptions() options {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.options
}

// mergeOptions applies only the fields the caller actually filled in, so the
// GUI can send a partial object without blanking the rest.
func mergeOptions(base, over options) options {
	def := defaultOptions()
	if over.Mode != "" {
		base.Mode = over.Mode
	}
	if over.Engine != "" {
		base.Engine = over.Engine
	}
	if over.Endpoint != "" {
		base.Endpoint = over.Endpoint
	}
	if over.Frag != "" {
		base.Frag = over.Frag
	}
	if over.Upstream != "" {
		base.Upstream = over.Upstream
	}
	if over.Psiphon != "" {
		base.Psiphon = over.Psiphon
	}
	if over.PsiphonData != "" {
		base.PsiphonData = over.PsiphonData
	}
	if over.Lantern != "" {
		base.Lantern = over.Lantern
	}
	if over.LanternData != "" {
		base.LanternData = over.LanternData
	}
	if over.Region != "" {
		base.Region = over.Region
	}
	if over.Inner != "" {
		base.Inner = over.Inner
	}
	if over.WGPort != 0 {
		base.WGPort = over.WGPort
	}
	if over.Socks != "" {
		base.Socks = over.Socks
	}
	if over.HTTP != "" {
		base.HTTP = over.HTTP
	}
	if over.Iface != "" {
		base.Iface = over.Iface
	}
	if over.MTU != 0 {
		base.MTU = over.MTU
	}
	if over.DNS != "" {
		base.DNS = over.DNS
	}
	if over.DoH != "" {
		base.DoH = over.DoH
	}
	if over.DoHListen != "" {
		base.DoHListen = over.DoHListen
	}
	if over.DoHVia != "" {
		base.DoHVia = over.DoHVia
	}
	if over.SNI != "" {
		base.SNI = over.SNI
	}
	if over.Fingerprint != "" {
		base.Fingerprint = over.Fingerprint
	}
	if over.CDN != "" {
		base.CDN = over.CDN
	}
	// Bools have no "unset" state in JSON, so a partial object is taken at its
	// word only when it differs from the default; anything else would silently
	// turn HTTP/2 off every time a profile was saved from a partial form.
	if over.UseH2 != def.UseH2 {
		base.UseH2 = over.UseH2
	}
	if over.Full != def.Full {
		base.Full = over.Full
	}
	if over.NoWarm != def.NoWarm {
		base.NoWarm = over.NoWarm
	}
	return base
}

// profileRunningNote warns, in the log, when a profile is loaded while a tunnel
// with different settings is up: the profile takes effect on the next Start.
func (a *app) profileRunningNote() string {
	a.mu.Lock()
	running := a.running
	a.mu.Unlock()
	if running {
		return " — the running tunnel keeps its old settings; press Stop then Start to use this profile"
	}
	return ""
}

// ---------------------------------------------------------------- profiles
//
// A profile is every choice a user made, saved under a name so the next run is
// "pick the profile, press Start" instead of re-picking six dropdowns. The
// device key is NOT part of a profile: there is one device per data directory
// and it is reused (Generate only mints one when none is saved), which is
// exactly the flow this is meant to protect.
//
// Profiles live in <data-dir>/profiles.json. Secrets are not stored: the
// Lantern password is excluded by its json:"-" tag on options, so a profile can
// be copied to another machine without carrying a credential.

type profile struct {
	Name    string  `json:"name"`
	Options options `json:"options"`
	Saved   string  `json:"saved"` // human-readable timestamp, informational
}

type profileStore struct {
	Last     string    `json:"last,omitempty"` // name of the profile used last
	Profiles []profile `json:"profiles"`
	RawFlows []rawFlow `json:"flows,omitempty"`
	path     string    `json:"-"`
}

func profilesPath(dir string) string { return filepath.Join(dir, "profiles.json") }

// profileStores keeps one store per data directory for the life of the process.
// Re-reading the file on every call lost writes: the GUI holds a cached store,
// while a helper loaded its own copy, saved it, and the next save from the
// cached store wrote the older list back — a deleted configuration reappeared.
var profileStores sync.Map // dir -> *profileStore

func loadProfiles(dir string) *profileStore {
	if v, ok := profileStores.Load(dir); ok {
		return v.(*profileStore)
	}
	ps := loadProfilesFromDisk(dir)
	actual, _ := profileStores.LoadOrStore(dir, ps)
	return actual.(*profileStore)
}

func loadProfilesFromDisk(dir string) *profileStore {
	ps := &profileStore{path: profilesPath(dir)}
	b, err := os.ReadFile(ps.path)
	if err != nil {
		return ps
	}
	if json.Unmarshal(b, ps) != nil {
		// A corrupt file must not take the app down: keep a copy and start clean.
		_ = os.WriteFile(ps.path+".corrupt", b, 0o600)
		ps.Profiles = nil
	}
	ps.path = profilesPath(dir)
	return ps
}

// mod guards a read-modify-write of the store, so two concurrent requests cannot
// interleave and drop one another's changes.
var mod sync.Mutex

func (ps *profileStore) save() error {
	if ps.path == "" {
		return errors.New("no profile path")
	}
	body, err := json.MarshalIndent(ps, "", "  ")
	if err != nil {
		return err
	}
	if err := os.MkdirAll(filepath.Dir(ps.path), 0o700); err != nil {
		return err
	}
	tmp := ps.path + ".tmp"
	if err := os.WriteFile(tmp, append(body, '\n'), 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, ps.path)
}

// put adds or replaces a profile by name (case-insensitive) and makes it last.
func (ps *profileStore) put(name string, o options) profile {
	name = strings.TrimSpace(name)
	p := profile{Name: name, Options: o, Saved: time.Now().Format("2006-01-02 15:04")}
	for i := range ps.Profiles {
		if strings.EqualFold(ps.Profiles[i].Name, name) {
			ps.Profiles[i] = p
			ps.Last = name
			return p
		}
	}
	ps.Profiles = append(ps.Profiles, p)
	ps.Last = name
	return p
}

func (ps *profileStore) get(name string) (profile, bool) {
	for _, p := range ps.Profiles {
		if strings.EqualFold(p.Name, name) {
			return p, true
		}
	}
	return profile{}, false
}

func (ps *profileStore) drop(name string) bool {
	for i := range ps.Profiles {
		if strings.EqualFold(ps.Profiles[i].Name, name) {
			ps.Profiles = append(ps.Profiles[:i], ps.Profiles[i+1:]...)
			if strings.EqualFold(ps.Last, name) {
				ps.Last = ""
			}
			return true
		}
	}
	return false
}

// activeProfileName is what the GUI shows as "this is the profile you are on":
// the last one a user picked or saved.
func (a *app) activeProfileName() string {
	a.mu.Lock()
	defer a.mu.Unlock()
	return a.profile
}

func (a *app) profiles() *profileStore {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.profs == nil {
		a.profs = loadProfiles(a.dir)
	}
	return a.profs
}

// profileNames is the small list the GUI needs.
func (a *app) profileNames() map[string]any {
	ps := a.profiles()
	type item struct {
		Name  string `json:"name"`
		Saved string `json:"saved"`
		Note  string `json:"note"`
	}
	out := make([]item, 0, len(ps.Profiles))
	for _, p := range ps.Profiles {
		out = append(out, item{p.Name, p.Saved, profileNote(p.Options)})
	}
	a.mu.Lock()
	last := a.profile
	a.mu.Unlock()
	if last == "" {
		last = ps.Last
	}
	return map[string]any{"profiles": out, "last": last}
}

// profileNote is the one-line summary shown next to a profile name, so the list
// is readable without opening each one.
func profileNote(o options) string {
	where := o.Engine
	switch {
	case o.Engine == "psiphon" || o.Engine == "psiphon-rev":
		if o.Region != "" {
			where += " · " + strings.ToUpper(o.Region)
		}
	case o.Engine == "lantern":
		where = "lantern"
	default:
		if o.Endpoint != "" {
			where += " · " + o.Endpoint
		}
	}
	bits := []string{where, o.Mode}
	if o.UseH2 {
		bits = append(bits, "h2")
	}
	if o.Fingerprint != "" && o.Fingerprint != "off" {
		bits = append(bits, "fp:"+o.Fingerprint)
	}
	if o.CDN != "" {
		bits = append(bits, "cdn:"+o.CDN)
	}
	return strings.Join(bits, " · ")
}

// lookupProfile resolves a name (or "" for "the last one").
func (a *app) lookupProfile(name string) (profile, error) {
	ps := a.profiles()
	if strings.TrimSpace(name) == "" {
		a.mu.Lock()
		name = a.profile
		a.mu.Unlock()
		if name == "" {
			name = ps.Last
		}
	}
	if strings.TrimSpace(name) == "" {
		return profile{}, errors.New("no profile: save one first")
	}
	p, ok := ps.get(name)
	if !ok {
		return profile{}, fmt.Errorf("no profile called %q (use -profile-list to see them)", name)
	}
	return p, nil
}

// applyProfile fills in the gaps of a set of options that came from the command
// line: an explicit flag still wins, everything else comes from the profile.
// Flag presence matters: an explicit default value or false must still win.
func applyCLIProfile(base options, p profile, fs *flag.FlagSet) options {
	o := p.Options
	o.SSTPPass, o.LanternAuth = base.SSTPPass, base.LanternAuth
	fs.Visit(func(f *flag.Flag) {
		switch f.Name {
		case "proxy", "tun":
			o.Mode = base.Mode
		case "engine":
			o.Engine, o.Protocol = base.Engine, ""
		case "endpoint":
			o.Endpoint = base.Endpoint
		case "h2":
			o.UseH2 = base.UseH2
		case "frag":
			o.Frag = base.Frag
		case "upstream":
			o.Upstream = base.Upstream
		case "psiphon":
			o.Psiphon = base.Psiphon
		case "psiphon-data":
			o.PsiphonData = base.PsiphonData
		case "lantern":
			o.Lantern = base.Lantern
		case "lantern-data":
			o.LanternData = base.LanternData
		case "region":
			o.Region = base.Region
		case "inner":
			o.Inner = base.Inner
		case "wgport":
			o.WGPort = base.WGPort
		case "socks":
			o.Socks = base.Socks
		case "http":
			o.HTTP = base.HTTP
		case "iface":
			o.Iface = base.Iface
		case "mtu":
			o.MTU = base.MTU
		case "full":
			o.Full = base.Full
		case "doh":
			o.DoH = base.DoH
		case "doh-via":
			o.DoHVia = base.DoHVia
		case "doh-listen":
			o.DoHListen = base.DoHListen
		case "sni":
			o.SNI = base.SNI
		case "fingerprint":
			o.Fingerprint = base.Fingerprint
		case "cdn":
			o.CDN = base.CDN
		case "warm":
			o.NoWarm = base.NoWarm
		case "sstp-host":
			o.SSTPHost = base.SSTPHost
		case "sstp-user":
			o.SSTPUser = base.SSTPUser
		}
	})
	return o
}

func applyProfile(base options, p profile) options {
	o := p.Options
	if base.Mode != "" && base.Mode != defaultOptions().Mode {
		o.Mode = base.Mode
	}
	if base.Engine != "" && base.Engine != defaultOptions().Engine {
		o.Engine = base.Engine
	}
	if base.Endpoint != "" {
		o.Endpoint = base.Endpoint
	}
	if base.Socks != "" && base.Socks != defaultOptions().Socks {
		o.Socks = base.Socks
	}
	if base.HTTP != "" && base.HTTP != defaultOptions().HTTP {
		o.HTTP = base.HTTP
	}
	if base.Fingerprint != "" && base.Fingerprint != "off" {
		o.Fingerprint = base.Fingerprint
	}
	if base.Psiphon != "" {
		o.Psiphon = base.Psiphon
	}
	if base.Region != "" {
		o.Region = base.Region
	}
	if base.Lantern != "" {
		o.Lantern = base.Lantern
	}
	// An explicit -sstp-host on the command line beats the profile's, the same
	// way -endpoint does; the profile supplies it otherwise.
	if base.SSTPHost != "" {
		o.SSTPHost = base.SSTPHost
	}
	if base.SSTPUser != "" {
		o.SSTPUser = base.SSTPUser
	}
	if base.SSTPPass != "" {
		o.SSTPPass = base.SSTPPass
	}
	if base.Upstream != "" {
		o.Upstream = base.Upstream
	}
	if base.CDN != "" {
		o.CDN = base.CDN
	}
	if base.Frag != "" && base.Frag != "off" {
		o.Frag = base.Frag
	}
	if base.MTU != 0 && base.MTU != defaultOptions().MTU {
		o.MTU = base.MTU
	}
	if base.Iface != "" && base.Iface != defaultOptions().Iface {
		o.Iface = base.Iface
	}
	if base.DoH != "" && base.DoH != defaultOptions().DoH {
		o.DoH = base.DoH
	}
	return o
}

// ------------------------------------------------------------------ raw flows
//
// The other kind of thing a user re-picks every run is a *complete*
// proxy-client configuration (Xray/sing-box style, or an Aether command line).
// warpnest does not speak those protocols and should not try: those files are
// saved verbatim, exported and re-imported untouched, so nothing is lost by
// passing them through this app.

type rawFlow struct {
	Name    string `json:"name"`
	Kind    string `json:"kind"` // aether | xray | singbox | command | other
	Saved   string `json:"saved"`
	Command string `json:"command,omitempty"` // the aether/whatever command line, if the file has one
	File    string `json:"file,omitempty"`    // filename inside <data>/flows
	Bytes   int    `json:"bytes"`
	// Label is one readable line derived from the payload ("masque · Psiphon US"),
	// so a list of six near-identical configs is actually distinguishable.
	Label string `json:"label,omitempty"`
	// Primary marks the flow the GUI shows first (a mixed config's "proxy" hop).
	Primary bool `json:"primary,omitempty"`
}

func flowsDir(dir string) string { return filepath.Join(dir, "flows") }

// saveRawFlow stores a configuration verbatim. A JSON document is validated
// (so a truncated paste is caught now, not at run time) but written back
// exactly as given — reformatting someone's config is not this app's business.
func saveRawFlow(dir, name, kind, body string) (rawFlow, error) {
	name = strings.TrimSpace(name)
	if name == "" {
		return rawFlow{}, errors.New("a flow needs a name")
	}
	if strings.TrimSpace(body) == "" {
		return rawFlow{}, errors.New("the flow is empty")
	}
	kind = classifyFlow(body)
	ext := ".json"
	switch {
	case kind == "v2rayng" && !json.Valid([]byte(body)):
		// A block of share links: stored as .txt, the link untouched.
		ext = ".txt"
	case json.Valid([]byte(body)):
		// fine as-is
	default:
		return rawFlow{}, errors.New("that is not valid JSON: check for a truncated paste")
	}
	if err := os.MkdirAll(flowsDir(dir), 0o700); err != nil {
		return rawFlow{}, err
	}
	file := slug(name) + ext
	if err := os.WriteFile(filepath.Join(flowsDir(dir), file), []byte(body), 0o600); err != nil {
		return rawFlow{}, err
	}
	f := rawFlow{Name: name, Kind: kind, Saved: time.Now().Format("2006-01-02 15:04"),
		File: file, Bytes: len(body), Command: flowCommand(body), Label: flowLabel(body)}

	mod.Lock()
	defer mod.Unlock()
	ps := loadProfiles(dir)
	replaced := false
	for i := range ps.RawFlows {
		if strings.EqualFold(ps.RawFlows[i].Name, name) {
			old := ps.RawFlows[i].File
			ps.RawFlows[i] = f
			replaced = true
			// The new record may use a different file (.txt vs .json): remove the
			// old one, but only if no other record still points at it.
			if old != "" && old != file && !flowFileUsed(ps, old) {
				_ = os.Remove(filepath.Join(flowsDir(dir), old))
			}
		}
	}
	if !replaced {
		ps.RawFlows = append(ps.RawFlows, f)
	}
	return f, ps.save()
}

func flowFileUsed(ps *profileStore, file string) bool {
	for _, f := range ps.RawFlows {
		if f.File == file {
			return true
		}
	}
	return false
}

func readRawFlow(dir, name string) (rawFlow, string, error) {
	mod.Lock()
	defer mod.Unlock()
	ps := loadProfiles(dir)
	for _, f := range ps.RawFlows {
		if strings.EqualFold(f.Name, name) {
			b, err := os.ReadFile(filepath.Join(flowsDir(dir), f.File))
			return f, string(b), err
		}
	}
	return rawFlow{}, "", fmt.Errorf("no flow called %q", name)
}

func dropRawFlow(dir, name string) bool {
	mod.Lock()
	defer mod.Unlock()
	ps := loadProfiles(dir)
	for i := range ps.RawFlows {
		if strings.EqualFold(ps.RawFlows[i].Name, name) {
			file := ps.RawFlows[i].File
			ps.RawFlows = append(ps.RawFlows[:i], ps.RawFlows[i+1:]...)
			_ = ps.save()
			if file != "" && !flowFileUsed(ps, file) {
				_ = os.Remove(filepath.Join(flowsDir(dir), file))
			}
			return true
		}
	}
	return false
}

// flowSlug turns a label ("vless · My Node · host:443") into a filename-safe name.
func flowCommand(body string) string {
	var v struct {
		AetherCommand string `json:"aetherCommand"`
		Command       string `json:"command"`
	}
	if json.Unmarshal([]byte(body), &v) == nil {
		if v.AetherCommand != "" {
			return v.AetherCommand
		}
		return v.Command
	}
	return ""
}

func classifyFlow(body string) string {
	b := strings.ToLower(body)
	switch {
	case strings.Contains(b, `"aethercommand"`):
		return "aether"
	case strings.Contains(b, "vmess://"), strings.Contains(b, "vless://"),
		strings.Contains(b, "trojan://"), strings.Contains(b, "ss://"):
		return "v2rayng" // v2rayN / v2rayNG share-link export
	case strings.Contains(b, `"outbounds"`) && (strings.Contains(b, `"routing"`) || strings.Contains(b, `"remarks"`)):
		return "v2rayng" // v2rayN / v2rayNG GUI profile (Xray JSON document)
	case strings.Contains(b, `"outbounds"`) && strings.Contains(b, `"log"`):
		return "v2rayng" // Xray document without a routing section
	case strings.Contains(b, `"outbounds"`):
		return "v2rayng"
	case strings.Contains(b, `"outbound"`) || strings.Contains(b, `"route"`):
		return "singbox"
	default:
		return "other"
	}
}

// flowLabel is the one-line summary shown in the list and in the GUI.
func flowLabel(body string) string {
	if cmd := flowCommand(body); cmd != "" {
		proto, region := "?", ""
		psiphon, noize := false, false
		f := strings.Fields(cmd)
		bind := ""
		for i := 0; i < len(f); i++ {
			next := ""
			if i+1 < len(f) {
				next = f[i+1]
			}
			switch f[i] {
			case "--protocol":
				proto = next
			case "--psiphon-region":
				region = strings.ToUpper(next)
			case "--psiphon":
				psiphon = true
			case "--noize":
				noize = true
			case "--bind":
				bind = next
			case "--peer", "--mim-outer":
				if !psiphon {
					proto += " → " + next
				}
			}
		}
		if noize {
			proto += "+noize"
		}
		if strings.Contains(cmd, "--h2") && !strings.Contains(proto, "h2") {
			proto += " · h2"
		}
		bits := []string{proto}
		if psiphon {
			if region == "" {
				region = "auto"
			}
			bits = append(bits, "Psiphon "+region)
		} else {
			bits = append(bits, "no Psiphon")
		}
		if bind != "" {
			bits = append(bits, bind)
		}
		return strings.Join(bits, " · ")
	}
	if strings.Contains(body, "://") && !json.Valid([]byte(body)) {
		return linkLabel(body)
	}
	if json.Valid([]byte(body)) {
		return jsonFlowLabel(body)
	}
	return ""
}

// jsonFlowLabel summarises an Xray / sing-box / v2rayN document: its name, how
// many outbounds it has and which protocols they are.
func jsonFlowLabel(body string) string {
	var v struct {
		Remarks   string `json:"remarks"`
		Outbounds []struct {
			Tag      string `json:"tag"`
			Protocol string `json:"protocol"`
			Type     string `json:"type"`
		} `json:"outbounds"`
	}
	if json.Unmarshal([]byte(body), &v) != nil || len(v.Outbounds) == 0 {
		return ""
	}
	var protos []string
	seen := map[string]bool{}
	for _, o := range v.Outbounds {
		p := o.Protocol
		if p == "" {
			p = o.Type
		}
		if p != "" && !seen[p] {
			seen[p] = true
			protos = append(protos, p)
		}
	}
	if len(protos) > 5 {
		protos = append(protos[:5], "…")
	}
	head := fmt.Sprintf("%d outbound(s)", len(v.Outbounds))
	if r := strings.TrimSpace(v.Remarks); r != "" {
		head = clip(r, 30, "…") + " · " + head
	}
	if len(protos) > 0 {
		head += ": " + strings.Join(protos, ", ")
	}
	return head
}

// linkLabel describes one share link: "name · host:port" when it can be read out
// of the link, otherwise just the protocol.
func linkLabel(body string) string {
	l := strings.TrimSpace(body)
	low := strings.ToLower(l)
	switch {
	case strings.HasPrefix(low, "vmess://"):
		raw := l[len("vmess://"):]
		if i := strings.IndexAny(raw, "#?"); i > 0 {
			raw = raw[:i]
		}
		if b, err := base64.StdEncoding.DecodeString(base64Pad(raw)); err == nil {
			var v struct {
				PS   string `json:"ps"`
				Add  string `json:"add"`
				Port any    `json:"port"`
			}
			if json.Unmarshal(b, &v) == nil {
				return joinNode("vmess", v.PS, v.Add, fmt.Sprintf("%v", v.Port))
			}
		}
		return "vmess"
	case strings.HasPrefix(low, "vless://"):
		return nodeFromURL("vless", l)
	case strings.HasPrefix(low, "trojan://"):
		return nodeFromURL("trojan", l)
	case strings.HasPrefix(low, "ss://"):
		return nodeFromURL("ss", l)
	case strings.HasPrefix(low, "hysteria2://"):
		return nodeFromURL("hysteria2", l)
	case strings.HasPrefix(low, "ssr://"):
		return "ssr"
	default:
		if i := strings.Index(low, "://"); i > 0 {
			return low[:i]
		}
		return ""
	}
}

// base64Pad accepts the unpadded base64 that share links use.
func base64Pad(s string) string {
	if m := len(s) % 4; m != 0 {
		s += strings.Repeat("=", 4-m)
	}
	return s
}

// nodeFromURL pulls the fragment (name) and the user@host:port out of a link.
func nodeFromURL(proto, l string) string {
	rest := l[strings.Index(l, "://")+3:]
	name := ""
	if i := strings.Index(rest, "#"); i >= 0 {
		name = rest[i+1:]
		if u, err := url.QueryUnescape(name); err == nil {
			name = u
		}
		rest = rest[:i]
	}
	if i := strings.Index(rest, "?"); i >= 0 {
		rest = rest[:i]
	}
	if i := strings.LastIndex(rest, "@"); i >= 0 {
		rest = rest[i+1:]
	}
	host, port := "", ""
	if h, p, err := net.SplitHostPort(rest); err == nil {
		host, port = h, p
	} else {
		host = rest
	}
	return joinNode(proto, name, host, port)
}

func joinNode(proto, name, host, port string) string {
	out := proto
	if name = strings.TrimSpace(name); name != "" && name != "<nil>" {
		out += " · " + clip(name, 34, "…")
	}
	addr := strings.TrimSpace(host)
	if port != "" && port != "<nil>" && port != "0" {
		addr += ":" + port
	}
	if addr != "" && addr != ":" {
		out += " · " + addr
	}
	return out
}

// flowNameHint derives a name from what the command actually does, so an import
// of six configs produces six readable names instead of "config-2".
func flowNameHint(body string) string {
	cmd := flowCommand(body)
	if cmd == "" {
		return ""
	}
	proto, region := "", ""
	psiphon, noize := false, false
	f := strings.Fields(cmd)
	for i := 0; i < len(f); i++ {
		next := ""
		if i+1 < len(f) {
			next = f[i+1]
		}
		switch f[i] {
		case "--protocol":
			proto = next
		case "--psiphon-region":
			region = next
		case "--psiphon":
			psiphon = true
		case "--noize":
			noize = true
		}
	}
	if proto == "" {
		return ""
	}
	parts := []string{"aether", proto}
	if psiphon {
		parts = append(parts, "psiphon")
		if region != "" {
			parts = append(parts, region)
		}
	} else {
		parts = append(parts, "direct")
	}
	if noize {
		parts = append(parts, "noize")
	}
	return strings.Join(parts, "-")
}

// uniqueFlowName appends -2, -3 ... when the name is already taken, so an
// import never silently replaces an existing configuration.
func uniqueFlowName(dir, want string) string {
	if want == "" {
		return ""
	}
	ps := loadProfiles(dir)
	used := func(n string) bool {
		for _, f := range ps.RawFlows {
			if strings.EqualFold(f.Name, n) {
				return true
			}
		}
		return false
	}
	if !used(want) {
		return want
	}
	for i := 2; i < 1000; i++ {
		n := fmt.Sprintf("%s-%d", want, i)
		if !used(n) {
			return n
		}
	}
	return want
}

// splitConfigs breaks pasted text into individual configurations, keeping each
// one exactly as it was written. It handles, in order: one JSON document, an
// array of documents, several documents pasted one after another (a numbered
// list like "1. {...} 2. {...}"), and proxy share links (one per line).
func splitConfigs(body string) []string {
	body = strings.TrimSpace(body)
	if body == "" {
		return nil
	}
	if json.Valid([]byte(body)) {
		var v any
		if json.Unmarshal([]byte(body), &v) == nil {
			if arr, ok := v.([]any); ok {
				var out []string
				for _, item := range arr {
					if b, err := json.MarshalIndent(item, "", "  "); err == nil {
						out = append(out, string(b))
					}
				}
				return out
			}
		}
		return []string{body}
	}
	if objs := splitJSONObjects(body); len(objs) > 0 {
		return objs
	}
	return splitLinks(body)
}

// importFlows takes whatever a user pastes or uploads and stores every
// configuration in it.
//
// A paste is often a numbered list of complete configs, an array of them, a
// v2rayN/v2rayNG profile, or a block of share links. The point of the "+" button
// is that the user does not have to split any of that by hand: everything valid
// is stored under a name derived from the config itself, and anything invalid is
// reported instead of silently dropped. An existing configuration is never
// overwritten — a clashing name gets -2, -3 ….
func importFlows(dir, name, body string) ([]rawFlow, []string, error) {
	chunks := splitConfigs(body)
	if len(chunks) == 0 {
		return nil, nil, errors.New("no configuration could be read from that text " +
			"(expected JSON, an array of JSON configs, or proxy share links)")
	}
	base := strings.TrimSpace(name)
	var out []rawFlow
	var skipped []string
	// No outer lock here on purpose: saveRawFlow takes `mod` itself, and holding
	// it across the call would deadlock.
	for n, chunk := range chunks {
		want := flowNameHint(chunk) // aether: protocol + Psiphon + region
		if want == "" {
			if l := linkLabel(chunk); l != "" { // share link: protocol + node name
				want = flowSlug(l)
			}
		}
		// A single config takes the name the user typed (or the file's name). When
		// one paste holds several configs, a name derived from each config is far
		// more useful than "6 configs-2", so that wins.
		if len(chunks) == 1 && base != "" {
			want = base
		}
		if want == "" {
			if base != "" {
				want = fmt.Sprintf("%s-%d", base, n+1)
			} else {
				want = fmt.Sprintf("config-%d", n+1)
			}
		}
		want = uniqueFlowName(dir, want)
		f, err := saveRawFlow(dir, want, "", chunk)
		if err != nil {
			skipped = append(skipped, err.Error())
			continue
		}
		out = append(out, f)
	}
	if len(out) == 0 {
		return nil, skipped, fmt.Errorf("nothing could be saved: %s", strings.Join(skipped, "; "))
	}
	return out, skipped, nil
}

// splitLinks pulls the proxy share links out of a pasted block, dropping any
// stray text and list markers ("1. ", "- ").
func splitLinks(b string) []string {
	schemes := []string{"vmess://", "vless://", "trojan://", "ss://", "ssr://",
		"hysteria2://", "hysteria://", "tuic://", "socks://", "http://", "https://"}
	var out []string
	for _, line := range strings.Split(b, "\n") {
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		for _, pref := range []string{"- ", "* "} {
			if strings.HasPrefix(line, pref) {
				line = strings.TrimSpace(line[len(pref):])
			}
		}
		if len(line) > 3 && line[0] >= '0' && line[0] <= '9' {
			if k := strings.IndexAny(line, ".)"); k > 0 && k < 4 {
				line = strings.TrimSpace(line[k+1:])
			}
		}
		low := strings.ToLower(line)
		for _, sc := range schemes {
			if strings.HasPrefix(low, sc) {
				out = append(out, line)
				break
			}
		}
	}
	return out
}

// splitJSONObjects extracts top-level {...} objects from text that has other
// things around them (numbers, blank lines).
func splitJSONObjects(b string) []string {
	var out []string
	depth, start, inStr, esc := 0, -1, false, false
	for i := 0; i < len(b); i++ {
		c := b[i]
		if inStr {
			switch {
			case esc:
				esc = false
			case c == '\\':
				esc = true
			case c == '"':
				inStr = false
			}
			continue
		}
		switch c {
		case '"':
			inStr = true
		case '{':
			if depth == 0 {
				start = i
			}
			depth++
		case '}':
			if depth > 0 {
				depth--
				if depth == 0 && start >= 0 {
					chunk := b[start : i+1]
					if json.Valid([]byte(chunk)) {
						out = append(out, chunk)
					}
				}
			}
		}
	}
	return out
}

func flowSlug(label string) string {
	rep := strings.NewReplacer(" · ", "-", " ", "-", ":", "-", "/", "-", "\\", "-",
		"\"", "", "'", "", "?", "", "&", "", "=", "-", "<", "", ">", "", "|", "", "*", "")
	out := strings.Trim(rep.Replace(label), "-.")
	if len(out) > 60 {
		out = strings.TrimRight(out[:60], "-")
	}
	return out
}

func slug(s string) string {
	var b strings.Builder
	for _, r := range strings.ToLower(s) {
		switch {
		case r >= 'a' && r <= 'z', r >= '0' && r <= '9':
			b.WriteRune(r)
		default:
			b.WriteByte('-')
		}
	}
	out := strings.Trim(b.String(), "-")
	if out == "" {
		out = "flow"
	}
	if len(out) > 60 {
		out = out[:60]
	}
	return out
}

func (a *app) flowStore() map[string]any {
	ps := a.profiles()
	if ps.RawFlows == nil {
		ps.RawFlows = []rawFlow{}
	}
	return map[string]any{"flows": ps.RawFlows, "dir": flowsDir(a.dir)}
}

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

const guiHTML = `<!doctype html>
<html><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1">
<title>warpnest</title>
<style>
/* Plain CSS on purpose: no custom properties, no grid, no flexbox gaps, no
   :not(). Every rule here is something an old or stripped-down Windows browser
   renders. The glow is a box-shadow, which those engines have supported for
   years; the layout is floats, blocks and inline-blocks. */
html,body{margin:0;padding:0;background:#05070f;color:#e8eefb}
body{font-family:"Segoe UI",Tahoma,Verdana,sans-serif;font-size:15px;line-height:1.5;
background-image:radial-gradient(circle at 12% -10%,#153a4d 0%,#0a1020 42%,#05070f 100%);
min-height:100%;padding:22px 22px 60px 22px}
.wrap{max-width:1080px;margin:0 auto}
.head{border-bottom:1px solid #1d3a52;padding-bottom:14px;margin-bottom:20px}
.logo{font-size:34px;font-weight:bold;letter-spacing:6px;color:#ffffff;
text-shadow:0 0 14px #29e0ff,0 0 34px rgba(41,224,255,0.45)}
.logo span{color:#29e0ff}
.tagline{color:#7fa8c4;font-size:12.5px;letter-spacing:2.5px;text-transform:uppercase;margin-top:4px}
.led{display:inline-block;width:9px;height:9px;border-radius:50%;background:#29e0ff;
box-shadow:0 0 10px #29e0ff;margin-right:8px;vertical-align:middle}
.box{background:#0b1324;border:1px solid #1d3a52;border-radius:12px;padding:16px 18px;margin-bottom:14px;
box-shadow:0 0 0 1px rgba(41,224,255,0.04),0 10px 30px rgba(0,0,0,0.45)}
.box h2{font-size:11.5px;letter-spacing:2.6px;text-transform:uppercase;color:#5fd3ff;margin:0 0 14px 0}
.box h2 em{color:#24455e;font-style:normal;margin-right:8px}
button{font-family:inherit;font-size:14px;font-weight:bold;letter-spacing:0.6px;background:#102437;
color:#cfe9f7;border:1px solid #23536f;border-radius:8px;padding:10px 18px;margin:0 8px 8px 0;
cursor:pointer;min-width:96px}
button:hover{background:#16374f;border-color:#2f7fa3;color:#ffffff}
button:disabled{opacity:0.38;cursor:default}
button.p{background:#0e6f86;color:#eafcff;border-color:#29e0ff;
box-shadow:0 0 14px rgba(41,224,255,0.35)}
button.p:hover{background:#1389a5;box-shadow:0 0 20px rgba(41,224,255,0.6)}
button.d{background:#2c1120;color:#ffc4d6;border-color:#6d2440}
button.d:hover{background:#3d1729;-webkit-box-shadow:none;box-shadow:none}
select,input{font-family:inherit;font-size:14.5px;background:#060c17;color:#e8eefb;
border:1px solid #23536f;border-radius:8px;padding:9px;margin:0 8px 8px 0;min-width:210px}
select:focus,input:focus{border-color:#29e0ff;outline:none}
label{color:#8fb4cc;font-size:12.5px;display:inline-block;margin:0 16px 8px 0;letter-spacing:0.4px}
label input{min-width:0;width:auto;margin:0 6px 0 0}
.tag{display:inline-block;background:#081422;border:1px solid #23536f;border-radius:30px;
padding:5px 15px;font-size:12.5px;color:#9fc3d9;margin:0 6px 6px 0;letter-spacing:0.4px}
.tag b{color:#ffffff}
.ok{color:#37f5a8;font-weight:bold;text-shadow:0 0 10px rgba(55,245,168,0.35)}
.bad{color:#ff6b8b;font-weight:bold}
.warn{color:#ffc857;font-weight:bold}
.note{color:#7fa8c4;font-size:12.5px;margin-top:10px}
code{background:#060c17;padding:1px 6px;border-radius:5px;color:#ffcf9b;font-family:Consolas,monospace}
hr{border:0;border-top:1px solid #17334a;margin:14px 0}
pre.log{background:#03060d;border:1px solid #17334a;border-radius:10px;padding:12px;
height:230px;overflow:auto;color:#a9c7dd;font-family:Consolas,"Courier New",monospace;
font-size:12.5px;white-space:pre-wrap;margin:0}
pre.log div{white-space:pre-wrap}
table.stat{border-collapse:collapse;margin-top:8px;width:100%}
table.stat td{padding:6px 20px 6px 0;font-size:14px;color:#dae9f5;vertical-align:top}
table.stat td.k{color:#5f8aa5;font-size:11px;letter-spacing:1.6px;text-transform:uppercase}
.grid2{width:100%}
.col{display:inline-block;vertical-align:top;width:49%;min-width:300px}
#flowCmd{word-break:break-all;font-family:ui-monospace,Consolas,monospace;font-size:11px;color:#5f93b0}
.step{display:flex;gap:10px;margin:10px 0;align-items:flex-start}
.step .num{flex:0 0 34px;height:22px;line-height:22px;text-align:center;font-size:11px;
  letter-spacing:1px;color:#0a141c;background:#39d0ff;border-radius:11px;font-weight:700}
.step .body{flex:1}
.pick{margin-right:14px;white-space:nowrap;font-size:12.5px}
.foot{color:#3c6480;font-size:11.5px;letter-spacing:1.4px;margin-top:22px;text-align:center}
</style></head><body>
<div class="wrap">

<div class="head">
  <div class="logo">WARP<span>NEST</span></div>
  <div class="tagline"><span class="led"></span>WARP over MASQUE &middot; local proxy &middot; TUN &middot; five engines</div>
</div>

<div class="box" id="setupBox">
  <h2><em>00</em>Set up &mdash; once</h2>
  <div class="note">Six steps, run <b>one time</b>, then saved as a profile: (1) load the key
  &mdash; or generate one if none exists &middot; (2) pick the protocol &middot;
  (3) decide whether MASQUE/WARP is carried through Psiphon &middot; (4) search the
  endpoints &middot; (5) validate that the tunnel really carries traffic &middot;
  (6) save. Afterwards you only <b>Load</b> the profile and press <b>Start</b>.</div>

  <div class="step">
    <div class="num">1</div><div class="body">
      <b>Key</b>
      <div class="tag" id="wizKey">checking&hellip;</div>
    </div>
  </div>

  <div class="step">
    <div class="num">2</div><div class="body">
      <b>Protocol</b><br>
      <label class="pick"><input type="radio" name="proto" id="pMasque" value="masque" checked> masque</label>
      <label class="pick"><input type="radio" name="proto" id="pMim" value="masque-in-masque"> masque in masque</label>
      <label class="pick"><input type="radio" name="proto" id="pWarp" value="warp"> warp</label>
    </div>
  </div>

  <div class="step">
    <div class="num">3</div><div class="body">
      <b>Endpoints from Psiphon?</b><br>
      <label class="pick"><input type="radio" name="carrier" id="cDirect" value="direct" checked> no &mdash; straight to Cloudflare</label>
      <label class="pick"><input type="radio" name="carrier" id="cPsiphon" value="psiphon"> yes &mdash; Psiphon first, then <span id="carrierName">masque</span> inside it</label>
      <div class="note" id="carrierNote">Psiphon is always the <b>outer</b> hop. The protocol you
      picked rides inside it; traffic leaves through Psiphon's exit.</div>
      <input id="wizPsiphon" placeholder="path to the Psiphon client (needed if you choose yes)" style="min-width:340px">
      <input id="wizLoc" placeholder="region, e.g. DE" style="min-width:120px">
    </div>
  </div>

  <div class="step">
    <div class="num">4&ndash;6</div><div class="body">
      <b>Search, validate, save</b>
      <br>
      <input id="wizName" placeholder="profile name (optional &mdash; taken from your choices)" style="min-width:300px">
      <label class="pick"><input type="checkbox" id="wizTun"> use a TUN device instead of a local proxy</label>
      <br>
      <button id="bSetup" class="p">Set up and save profile</button>
      <div class="tag" id="wizPhase">ready</div>
      <div class="note" id="wizSteps"></div>
    </div>
  </div>
</div>

<div class="box">
  <h2><em>01</em>Device</h2>
  <button id="bReg" class="p">Generate WARP key</button>
  <button id="bNew">New device</button>
  <div class="tag" id="dev">no device</div>
  <div class="note">The key is created <b>once</b> and stored in
  <code>%APPDATA%\warpnest\config.json</code>. Pressing Generate again reuses that
  device instead of spending another one. Only <b>New device</b> registers a fresh key.</div>
</div>

<div class="box">
  <h2><em>02</em>Profiles</h2>
  <div class="note">A profile is every choice on this page: engine, protocol, endpoint,
  fingerprint, CDN, ports, mode. Save it once and the next run is
  <b>pick it &rarr; Start</b>. The WARP key is not stored in a profile &mdash; there is one
  device per data directory and it is reused.</div>
  <select id="prof" style="min-width:280px"><option value="">(no profiles yet)</option></select>
  <button id="bProfLoad" class="p">Load</button>
  <button id="bProfSave">Save as&hellip;</button>
  <button id="bProfDel" class="d">Delete</button>
  <div class="tag" id="profNow">no profile selected</div>
  <div class="note" id="profHint"></div>
</div>

<div class="box">
  <h2><em>07</em>Saved configurations</h2>
  <div class="note">Complete proxy-client configurations (Aether, Xray, sing-box) are
  stored <b>verbatim</b> &mdash; warpnest does not speak their protocols, so it never
  rewrites them. Paste one and it is kept exactly as given, with its command line
  extracted for reference. Export it with <code>-flow-get &lt;name&gt;</code>.</div>
  <div class="note">Press <b>+ Add</b> and paste a configuration, or choose a file
  (<code>.json</code>, <code>.txt</code>). Numbered lists of several configs, arrays,
  v2rayN/v2rayNG profiles and <code>vmess://</code>/<code>vless://</code>/<code>trojan://</code>/<code>ss://</code>
  share links are all split up automatically &mdash; nothing is overwritten, and every
  file is kept byte-for-byte.</div>
  <button id="bFlowAdd" class="p" title="Add a configuration">&plus; Add</button>
  <button id="bFlowFile" title="Add from a file">&plus; File&hellip;</button>
  <select id="flowSel" style="min-width:320px"><option value="">(none saved)</option></select>
  <button id="bFlowGet">Show</button>
  <button id="bFlowDel" class="d">Delete</button>
  <input type="file" id="flowFileIn" accept=".json,.txt,.conf,.yaml,.yml,application/json,text/plain" style="display:none">
  <div class="note" id="flowCmd"></div>
  <div id="addBox" style="display:none;margin-top:10px">
    <input id="flowName" placeholder="name (optional &mdash; taken from the config otherwise)" style="min-width:330px">
    <textarea id="flowText" placeholder="Paste one or more configurations here: full Aether/Xray/sing-box JSON, a numbered list of them, or vmess:// / vless:// / trojan:// / ss:// links." style="width:100%;height:150px;margin-top:8px;font-family:ui-monospace,Consolas,monospace;font-size:12px;background:#071019;color:#a9e4ff;border:1px solid #14384f;border-radius:6px;padding:8px"></textarea>
    <button id="bFlowSave" class="p">Save</button>
    <button id="bFlowCancel">Cancel</button>
  </div>
</div>

<div class="box">
  <h2><em>03</em>Endpoint</h2>
  <select id="ep"><option value="">(default 162.159.198.2)</option></select>
  <br>
  <label>ClientHello split:
    <select id="frag" style="min-width:130px"><option>off</option><option>split</option><option>random</option><option>chunks</option></select>
  </label>
  <label><input type="checkbox" id="h2" checked> HTTP/2 (TCP)</label>
  <br>
  <button id="bDiag" title="Check device, WARP API, edge reachability and DNS">Diagnose</button>
  <button id="bScan">Find endpoint</button>
  <button id="bVal">Validate</button>
  <div class="tag" id="sc">no scan</div>
  <div class="note">A handshake only proves the gateway answers. <b>Validate</b> builds a
  real stack on it, fetches a page through the tunnel and reports the actual exit.</div>
  <hr>
  <label>Wanted exit country:
    <select id="ctry" style="min-width:210px">
      <option value="DE">Germany</option>
      <option value="FR">France</option>
      <option value="NL">Netherlands</option>
      <option value="GB">United Kingdom</option>
      <option value="SE">Sweden</option>
      <option value="PL">Poland</option>
      <option value="CH">Switzerland</option>
      <option value="AT">Austria</option>
      <option value="BE">Belgium</option>
      <option value="DK">Denmark</option>
      <option value="NO">Norway</option>
      <option value="FI">Finland</option>
      <option value="IE">Ireland</option>
      <option value="ES">Spain</option>
      <option value="IT">Italy</option>
      <option value="CZ">Czechia</option>
      <option value="US">United States</option>
    </select>
  </label>
  <button id="bCtry">Reach country</button>
  <div class="note" id="ctryNote">Tries each endpoint and reports the exit country each one
  actually gives. WARP assigns the exit by the datacentre your tunnel lands in, so an edge
  address alone may not move you to another country.</div>
  <div id="geoBox" style="display:none">
    <table class="stat" id="geoTab"></table>
  </div>
</div>

<div class="box">
  <h2><em>04</em>Engine</h2>
  <select id="eng">
    <option value="masque">MASQUE (default)</option>
    <option value="mim">MASQUE in MASQUE &mdash; second exit</option>
    <option value="wg">WireGuard (experimental)</option>
    <option value="psiphon">Psiphon, then MASQUE</option>
    <option value="psiphon-rev">MASQUE, then Psiphon</option>
    <option value="lantern">Lantern (separate client, own servers)</option>
    <option value="sstp">MS-SSTP (VPN Gate)</option>
  </select>
  <br>
  <span id="engPs" style="display:none">
    <input id="psbin" placeholder="path to psiphon.exe" style="min-width:260px">
    <input id="psdata" placeholder="state directory (optional)" style="min-width:220px">
    <input id="region" placeholder="region e.g. US" style="min-width:130px">
    <br>
  </span>
  <span id="engLantern" style="display:none">
    <input id="lbin" placeholder="path to lantern-headless (blank = auto)" style="min-width:300px">
    <input id="ldata" placeholder="data dir (blank = ./lantern-data)" style="min-width:200px">
    <br>
    <input id="lauth" placeholder="optional: email:password (login once)" style="min-width:300px">
    <br>
  </span>
  <span id="engInner" style="display:none"><input id="inner" placeholder="inner endpoint (blank = auto)"><br></span>
  <span id="engSSTP" style="display:none">
    <div class="note">MS-SSTP is PPP inside HTTPS &mdash; the protocol Windows uses for
    VPN Gate. Import the three values from the VPN Gate page: the
    <b>host name</b> it lists for the relay, and the login <code>vpn</code> /
    <code>vpn</code>. Nothing is generated here, so no WARP key is needed.</div>
    <input id="sstpHost" placeholder="public-vpn-90.opengw.net" style="min-width:300px" autocomplete="off" spellcheck="false">
    <input id="sstpUser" placeholder="user name (vpn)" style="min-width:120px" autocomplete="off">
    <input id="sstpPass" type="password" placeholder="password (vpn)" style="min-width:120px" autocomplete="off">
    <br>
    <button id="bSstpImport" class="p">Import</button>
    <button id="bSstpServers">Search VPN Gate servers</button>
    <span class="tag" id="sstpState">idle</span>
    <br>
    <div id="sstpList" class="note"></div>
    <div id="sstpStats" class="note"></div>
  </span>
  <div class="note" style="margin-bottom:6px">Reach Cloudflare through a proxy.
  Set this if the scan finds nothing, the key will not generate, or you are behind
  filtering. It is used for the <b>API call, the endpoint scan and the tunnel</b>:
  <code>socks5://127.0.0.1:10808</code>, <code>http://127.0.0.1:8081</code></div>
  <input id="upstream" placeholder="upstream proxy, e.g. socks5://127.0.0.1:10808" style="min-width:340px">
  <br>
  <label>TLS fingerprint
    <select id="fp">
      <option value="off">off (Go default)</option>
      <option value="chrome">chrome</option>
      <option value="firefox">firefox</option>
      <option value="safari">safari</option>
      <option value="edge">edge</option>
      <option value="ios">ios</option>
      <option value="android">android</option>
      <option value="random">random (rotate)</option>
    </select>
  </label>
  <label>CDN front
    <select id="cdn">
      <option value="">none</option>
      <option value="vercel">vercel</option>
      <option value="netlify">netlify</option>
      <option value="fastly">fastly</option>
      <option value="cloudflare">cloudflare</option>
    </select>
  </label>
  <div class="note" id="engNote">MASQUE CONNECT-IP to Cloudflare&rsquo;s edge.</div>
</div>

<div class="box">
  <h2><em>05</em>DNS &middot; DNS over HTTPS</h2>
  <label>Resolver:
    <select id="doh" style="min-width:300px">
      <option value="auto">auto &mdash; fastest of the built-in list</option>
      <option value="https://94.140.15.16/dns-query">AdGuard 94.140.15.16</option>
      <option value="https://94.140.14.14/dns-query">AdGuard 94.140.14.14</option>
      <option value="https://185.222.222.222/dns-query">DNS.SB 185.222.222.222</option>
      <option value="https://dns.quad9.net/dns-query">Quad9</option>
      <option value="https://cloudflare-dns.com/dns-query">Cloudflare</option>
      <option value="https://dns.google/dns-query">Google</option>
      <option value="https://dns.mullvad.net/dns-query">Mullvad</option>
      <option value="https://dns.kernel-error.de/dns-query">kernel-error.de</option>
      <option value="https://dns.ffmuc.net/dns-query">FFMUC (Munich)</option>
      <option value="https://dus01.dnscry.pt/dns-query">dnscry DUS</option>
      <option value="https://fra02.dnscry.pt/dns-query">dnscry FRA</option>
      <option value="off">off &mdash; plain DNS in the tunnel</option>
    </select>
  </label>
  <br>
  <label>Transport:
    <select id="dohvia" style="min-width:200px">
      <option value="host">host (recommended)</option>
      <option value="tunnel">through the tunnel</option>
    </select>
  </label>
  <label>Local DNS <input id="dohlisten" value="{{DOHLISTEN}}" style="min-width:150px"></label>
  <div class="tag" id="dohState">DoH: idle</div>
  <div class="note">Query answers travel as HTTPS (RFC 8484), so names are not visible on the
  network. <b>host</b> keeps DoH off the tunnel: encrypted, and it cannot stall the data path.
  <b>tunnel</b> hides the resolver from the local network too, but shares the one CONNECT-IP
  flow with your traffic. Any application pointed at the local DNS address gets DoH.</div>
</div>

<div class="box">
  <h2><em>06</em>Mode</h2>
  <button id="mP" class="p">Local proxy</button>
  <button id="mT">TUN (admin)</button>
  <div id="pOpt">
    <br>
    <label>SOCKS5 <input id="socks" value="127.0.0.1:1080" style="min-width:160px"></label>
    <label>HTTP <input id="http" value="127.0.0.1:8080" style="min-width:160px"></label>
  </div>
  <div id="tOpt" style="display:none">
    <br>
    <label>Interface <input id="ifc" value="warpnest" style="min-width:130px"></label>
    <label>MTU <input id="mtu" type="number" value="1280" style="min-width:90px"></label>
    <label><input type="checkbox" id="full" checked> full tunnel</label>
  </div>
  <hr>
  <button id="bStart" class="p">Start</button>
  <button id="bStop" class="d" disabled>Stop</button>
  <button id="bStartup" title="Run the GUI at login">Add to startup&hellip;</button>
  <div class="tag" id="run">stopped</div>
  <table class="stat">
    <tr><td class="k">Phase</td><td class="k">Uptime</td><td class="k">Tunnel IP</td><td class="k">Egress</td></tr>
    <tr><td id="ph">idle</td><td id="up">&mdash;</td><td id="tip">&mdash;</td><td id="eg">&mdash;</td></tr>
  </table>
</div>

<div class="box">
  <h2><em>08</em>Log</h2>
  <pre class="log" id="log"></pre>
</div>

<div class="foot">WARPNEST &middot; SINGLE FILE &middot; GO &middot; WINDOWS &middot; MACOS &middot; LINUX</div>
</div>

<script>
/* ES5 only: no arrow functions, no fetch, no const/let, no template strings.
   A stripped-down browser silently ignores a script that fails to parse, and
   then the page has no working buttons at all. */
var mode = 'proxy';
var seen = 0;

function el(id) { return document.getElementById(id); }
/* Text only, never innerHTML: everything shown here can contain a server
   message or a log line, and innerHTML turned a rejected hostname into markup. */
function txt(id, v) { var e = el(id); if (e) { e.textContent = (v === null || v === undefined) ? '' : String(v); } }
/* The one place that means markup: "<b>N</b>/M reachable". Everything else goes
   through txt(), which is textContent, so a server message can never become
   markup. */
function txtHTML(id, v) { var e = el(id); if (e) { e.innerHTML = (v === null || v === undefined) ? '' : String(v); } }
/* Escape anything that came from a server before it goes near innerHTML. */
function esc(v) {
  return String(v === null || v === undefined ? '' : v)
    .replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;')
    .replace(/"/g, '&quot;').replace(/'/g, '&#39;');
}
function show(id, on) { var e = el(id); if (e) { e.style.display = on ? 'block' : 'none'; } }
function trim(s) { return (s || '').replace(/^\s+|\s+$/g, ''); }

var TOKEN = '{{TOKEN}}';

function post(path, body, cb) {
  var x = new XMLHttpRequest();
  x.open('POST', path, true);
  x.setRequestHeader('Content-Type', 'application/json');
  x.setRequestHeader('X-Warpnest-Token', TOKEN);
  x.onreadystatechange = function () {
    if (x.readyState !== 4) { return; }
    var j = {};
    try { j = JSON.parse(x.responseText); } catch (e) { j = { error: 'bad response' }; }
    cb(j);
  };
  x.send(JSON.stringify(body || {}));
}

function get(path, cb) {
  var x = new XMLHttpRequest();
  x.open('GET', path, true);
  x.setRequestHeader('X-Warpnest-Token', TOKEN);
  x.onreadystatechange = function () {
    if (x.readyState !== 4) { return; }
    try { cb(JSON.parse(x.responseText)); } catch (e) { }
  };
  x.send();
}

/* poll() used to compare against logs.length, but the server keeps only the
   last 300 lines, so once the ring was full the number stopped changing and the
   page froze on the oldest 300 entries. The server now sends a sequence number;
   fall back to counting new tails by their last line. */
var lastLogLine = '';

function newLogLines(all) {
  var out = [];
  for (var i = 0; i < all.length; i++) {
    if (all[i] === lastLogLine && i + 1 < all.length) { out = all.slice(i + 1); break; }
  }
  if (out.length === 0 && all.length && all[all.length - 1] !== lastLogLine) {
    /* Nothing matched (the ring rolled over past our marker): show the tail. */
    out = all.slice(Math.max(0, all.length - 40));
  }
  if (all.length) { lastLogLine = all[all.length - 1]; }
  return out;
}

function lg(t) {
  var L = el('log');
  var line = document.createElement('div');
  var d = new Date();
  line.textContent = d.toTimeString().substring(0, 8) + '  ' + t;
  L.appendChild(line);
  L.scrollTop = L.scrollHeight;
  while (L.childNodes.length > 400) { L.removeChild(L.firstChild); }
}

function setMode(m) {
  mode = m;
  el('mP').className = (m === 'proxy') ? 'p' : '';
  el('mT').className = (m === 'tun') ? 'p' : '';
  show('pOpt', m === 'proxy');
  show('tOpt', m === 'tun');
}

function setEng(e) {
  var ps = (e === 'psiphon' || e === 'psiphon-rev');
  show('engPs', ps);
  show('engLantern', e === 'lantern');
  show('engInner', e === 'mim');
  show('engSSTP', e === 'sstp');
  var notes = {
    masque: 'MASQUE CONNECT-IP to Cloudflare&rsquo;s edge. Nothing else in the path.',
    mim: 'Two MASQUE hops. The inner tunnel is dialled from inside the outer one, so Cloudflare hands it a different exit. Needs a second identity, which is registered automatically the first time.',
    wg: 'WireGuard, UDP. Verified. Set the port in the endpoint field (e.g. 162.159.192.1:988); default 2408.',
    psiphon: 'A Psiphon client runs first and MASQUE is dialled through its SOCKS port. Needs the psiphon binary below.',
    'psiphon-rev': 'MASQUE first, then the Psiphon client runs inside it. Needs the psiphon binary below.',
    sstp: 'MS-SSTP: PPP inside HTTPS, the protocol Windows uses for VPN Gate. Import the host name and the login below, then press Start. No WARP key is needed.',
    lantern: 'The official Lantern client runs as its own process and your traffic exits through its servers. It needs NO WARP key and no endpoint: Lantern fetches its own signed server list. Its local port is TCP only, so UDP through the proxy is refused. Free tier works without a login (data capped).'
  };
  txt('engNote', notes[e] || '');
}

function dur(s) {
  if (!s) { return '&mdash;'; }
  var m = Math.floor(s / 60), x = s % 60;
  return m + ':' + (x < 10 ? '0' + x : x);
}

function fillEndpoints(list) {
  var sel = el('ep');
  var keep = sel.value;
  sel.options.length = 0;
  sel.options[0] = new Option('(default 162.159.198.2)', '');
  for (var i = 0; i < list.length; i++) {
    sel.options[sel.options.length] = new Option(list[i].ip + '   ' + list[i].rtt_ms + 'ms', list[i].ip);
  }
  if (keep) { sel.value = keep; }
}

el('bReg').onclick = function () {
  el('bReg').disabled = true;
  lg('checking for a saved device...');
  // confirm:true is the browser's answer to "this device was rejected --
  // spend a replacement?". Without it the server keeps the saved key.
  post('/api/register', { force: false, confirm: true,
                          use_http2: el('h2').checked, frag: el('frag').value,
                          fingerprint: el('fp').value, upstream: el('upstream').value }, function (j) {
    el('bReg').disabled = false;
    if (j.error) { lg('register failed: ' + j.error); return; }
    if (j.validated && j.validated.ok) {
      lg('the saved key works — reused, nothing new was created');
      alert('Your WARP key already works.\n\nDevice: ' + (j.deviceId || '').substring(0, 8) +
            '\nExit: ' + j.validated.egress_ip + ' (' + (j.validated.country || j.validated.loc) + ')' +
            '\n\nNo new device was registered. Reusing one key is deliberate: Cloudflare ' +
            'rate-limits this API and starts answering 400 when asked for too many.\n\n' +
            'Use "New device" only if this key stops working.');
    } else {
      lg('device ' + (j.deviceId || '').substring(0, 8) + ' ready');
    }
    poll();
  });
};

el('bNew').onclick = function () {
  if (!confirm('Register a NEW device? The current one keeps working, but Cloudflare will hand out another anonymous key.')) { return; }
  el('bNew').disabled = true;
  lg('registering a new device...');
  post('/api/register', { force: true,
                          use_http2: el('h2').checked, frag: el('frag').value,
                          fingerprint: el('fp').value, cdn: el('cdn').value,
                          upstream: el('upstream').value }, function (j) {
    el('bNew').disabled = false;
    if (j.error) { lg('register failed: ' + j.error); return; }
    lg('new device ' + (j.deviceId || '').substring(0, 8));
    poll();
  });
};

el('bScan').onclick = function () {
  el('bScan').disabled = true;
  lg('scanning the endpoint pool...');
  post('/api/scan', { use_http2: el('h2').checked, frag: el('frag').value,
                      fingerprint: el('fp').value, cdn: el('cdn').value,
                      upstream: el('upstream').value }, function (j) {
    el('bScan').disabled = false;
    if (j.error) { lg('scan: ' + j.error); }
    var all = j.results || [], alive = [];
    for (var i = 0; i < all.length; i++) { if (all[i].ok) { alive.push(all[i]); } }
    fillEndpoints(alive);
    txtHTML('sc', '<b>' + alive.length + '</b>/' + all.length + ' reachable');
    lg('scan: ' + alive.length + '/' + all.length + ' reachable');
    if (alive.length) { lg('best: ' + alive[0].addr + ' ' + alive[0].rtt_ms + 'ms'); }
  });
};

el('bVal').onclick = function () {
  el('bVal').disabled = true;
  lg('validating the data plane, up to 20s...');
  post('/api/validate', { use_http2: el('h2').checked, frag: el('frag').value,
                          fingerprint: el('fp').value, cdn: el('cdn').value,
                          upstream: el('upstream').value }, function (j) {
    el('bVal').disabled = false;
    if (j.error) { lg('validate: ' + j.error); }
    var r = j.result || {};
    lg((r.ok ? 'USABLE ' : 'dead ') + (r.addr || '') + ' - ' + (r.reason || '') +
       (r.egress_ip ? ' exit=' + r.egress_ip : '') + ' ' + (r.total_ms || 0) + 'ms');
  });
};

/* ---- profiles: read the form into an options object, and fill it back ---- */
function formOptions() {
  return {
    mode: mode,
    engine: el('eng').value,
    endpoint: el('ep').value,
    use_http2: el('h2').checked,
    frag: el('frag').value,
    upstream: trim(el('upstream').value),
    psiphon: trim(el('psbin').value),
    psiphon_data: trim(el('psdata') ? el('psdata').value : ''),
    region: trim(el('region').value),
    fingerprint: el('fp').value,
    cdn: el('cdn').value,
    lantern: trim(el('lbin').value),
    lantern_data: trim(el('ldata').value),
    inner: trim(el('inner').value),
    socks: el('socks').value,
    http: el('http').value,
    iface: el('ifc').value,
    mtu: parseInt(el('mtu').value, 10) || 1280,
    full: el('full').checked,
    doh: el('doh').value,
    doh_via: el('dohvia').value,
    doh_listen: trim(el('dohlisten').value),
    // MS-SSTP: the three imported values. The password travels in this request
    // only; /api/status never echoes it.
    sstp_host: trim(el('sstpHost') ? el('sstpHost').value : ''),
    sstp_user: trim(el('sstpUser') ? el('sstpUser').value : ''),
    sstp_pass: el('sstpPass') ? el('sstpPass').value : ''
  };
}

function fillForm(o) {
  if (!o) { return; }
  setMode(o.mode === 'tun' ? 'tun' : 'proxy');
  if (o.engine) { el('eng').value = o.engine; setEng(o.engine); }
  el('ep').value = o.endpoint || '';
  el('h2').checked = !!o.use_http2;
  if (o.frag) { el('frag').value = o.frag; }
  el('upstream').value = o.upstream || '';
  el('psbin').value = o.psiphon || '';
  if (el('region')) { el('region').value = o.region || ''; }
  if (o.fingerprint) { el('fp').value = o.fingerprint; }
  if (o.cdn !== undefined) { el('cdn').value = o.cdn || ''; }
  el('lbin').value = o.lantern || '';
  el('ldata').value = o.lantern_data || '';
  if (el('sstpHost')) {
    el('sstpHost').value = o.sstp_host || '';
    el('sstpUser').value = o.sstp_user || 'vpn';
  }
  el('inner').value = o.inner || '';
  if (o.socks) { el('socks').value = o.socks; }
  if (o.http) { el('http').value = o.http; }
  if (o.iface) { el('ifc').value = o.iface; }
  if (o.mtu) { el('mtu').value = o.mtu; }
  el('full').checked = !!o.full;
  if (o.doh) { el('doh').value = o.doh; }
  if (o.doh_via) { el('dohvia').value = o.doh_via; }
  if (o.doh_listen !== undefined) { el('dohlisten').value = o.doh_listen || ''; }
}

function fillProfiles(j) {
  var sel = el('prof');
  var keep = (j && j.last) || sel.value;
  sel.options.length = 0;
  var list = (j && j.profiles) || [];
  if (!list.length) {
    sel.options[0] = new Option('(no profiles yet)', '');
    txt('profNow', 'no profile selected');
    return;
  }
  sel.options[0] = new Option('&mdash; pick a profile &mdash;'.replace('&mdash;', '\u2014'), '');
  for (var i = 0; i < list.length; i++) {
    sel.options[sel.options.length] = new Option(list[i].name + '   ' + list[i].note, list[i].name);
  }
  if (keep) { sel.value = keep; }
}

el('bStartup').onclick = function () {
  var both = confirm('Add warpnest to startup?\n\nOK  = start the GUI AND the tunnel (' +
                      el('eng').value + ' on ' + el('socks').value + ') at login\n' +
                      'Cancel = choose "GUI only" instead');
  var withTunnel = both;
  if (!both) {
    if (!confirm('Add the GUI only (no tunnel until you press Start)?')) { return; }
  }
  post('/api/startup', { action: 'add', with_tunnel: withTunnel }, function (j) {
    if (j.error) { lg('startup: ' + j.error); return; }
    lg('added to startup: ' + j.launcher);
    txt('run', 'startup entry added');
  });
};

/* ---- the setup wizard: six steps, once ---- */
function pickedProtocol() {
  if (el('pMim').checked) { return 'masque-in-masque'; }
  if (el('pWarp').checked) { return 'warp'; }
  return 'masque';
}
function wizSync() {
  var p = pickedProtocol();
  var label = p === 'masque-in-masque' ? 'masque-in-masque' : (p === 'warp' ? 'warp' : 'masque');
  txt('carrierName', label);
  el('carrierNote').style.display = el('cPsiphon').checked ? 'block' : 'none';
  el('wizPsiphon').style.display = el('cPsiphon').checked ? 'inline-block' : 'none';
  el('wizLoc').style.display = el('cPsiphon').checked ? 'inline-block' : 'none';
  // the wizard drives the same selections the rest of the page uses
  setEng(p === 'warp' ? 'wg' : (p === 'masque-in-masque' ? 'mim' : 'masque'));
  setMode(el('wizTun').checked ? 'tun' : 'proxy');
}
el('pMasque').onclick = wizSync; el('pMim').onclick = wizSync;
el('pWarp').onclick = wizSync; el('cDirect').onclick = wizSync;
el('cPsiphon').onclick = wizSync; el('wizTun').onclick = wizSync;

function wizStep(s) {
  var mark = s.OK ? '\u2713' : '\u2717';
  txtHTML('wizSteps', (el('wizSteps').innerHTML || '') + '<div style="color:' +
      (s.OK ? '#4fe3a1' : '#ff6b7a') + '">' + mark + ' <b>' + esc(s.Step) + '</b> \u2014 ' +
      esc(s.Msg) + '</div>');
}

el('bSetup').onclick = function () {
  var body = formOptions();
  body.protocol = pickedProtocol();
  body.carrier = el('cPsiphon').checked ? 'psiphon' : 'direct';
  body.psiphon_on = el('cPsiphon').checked;
  body.loc = trim(el('wizLoc').value);
  body.psiphon = trim(el('wizPsiphon').value) || body.psiphon;
  body.mode = el('wizTun').checked ? 'tun' : 'proxy';
  body.upstream = trim(el('upstream').value);
  body.socks = el('socks').value;
  body.http = el('http').value;
  body.winbox = '';
  body.profile = trim(el('wizName').value);
  body.save = true;
  txtHTML('wizSteps', '');
  txt('wizPhase', 'setting up\u2026');
  lg('setup started: ' + body.protocol + ' over ' + body.carrier);
  var x = new XMLHttpRequest();
  x.open('POST', '/api/setup', true);
  x.setRequestHeader('X-Warpnest-Token', TOKEN);
  x.setRequestHeader('Content-Type', 'application/json');
  x.onreadystatechange = function () {
    if (x.readyState !== 4) { return; }
    var j;
    try { j = JSON.parse(x.responseText); } catch (e) { lg('setup: bad response'); return; }
    var r = j.result || {};
    var steps = r.steps || [];
    for (var i = 0; i < steps.length; i++) { wizStep(steps[i]); }
    if (j.error) {
      txt('wizPhase', 'setup failed \u2014 fix the failing step above');
      lg('setup failed: ' + j.error);
      return;
    }
    txt('wizPhase', 'saved as "' + r.profile + '" \u2014 press Start');
    lg('setup complete: profile "' + r.profile + '" saved after validating ' + r.endpoint);
    get('/api/profiles', fillProfiles);
    el('prof').value = r.profile;
    fillForm(r.options);
    txt('profNow', 'profile: ' + r.profile);
  };
  x.send(JSON.stringify(body));
};

/* step 1 of the wizard shows whether a key already exists */
function wizKeyLine(s) {
  if (s.hasDevice) {
    txt('wizKey', 'key found \u2014 will be loaded, not regenerated');
  } else {
    txt('wizKey', 'no key yet \u2014 one will be generated now (only once)');
  }
}

el('bDiag').onclick = function () {
  lg('running diagnostics: device, WARP API, endpoints, DNS');
  post('/api/doctor', { upstream: trim(el('upstream').value) }, function (j) {
    if (j.error) { lg('doctor: ' + j.error); return; }
    var bad = 0, i;
    for (i = 0; i < j.checks.length; i++) { if (!j.checks[i].OK) { bad++; } }
    txt('diagOut', bad ? (bad + ' check(s) failed — see the log') : 'all checks passed');
  });
};

el('bProfSave').onclick = function () {
  var name = prompt('Save the settings on this page as a profile.\n\nName:', el('prof').value || '');
  if (!name) { return; }
  post('/api/profile/save', { name: trim(name), options: formOptions() }, function (j) {
    if (j.error) { lg('profile: ' + j.error); return; }
    fillProfiles(j);
    txt('profNow', 'profile: ' + j.saved);
    lg('profile "' + j.saved + '" saved');
  });
};

el('bProfLoad').onclick = function () {
  var name = el('prof').value;
  if (!name) { lg('pick a profile first'); return; }
  post('/api/profile/load', { name: name }, function (j) {
    if (j.error) { lg('profile: ' + j.error); return; }
    fillProfiles(j);
    el('prof').value = name;
    fillForm(j.options);
    txt('profNow', 'profile: ' + name);
    lg('profile "' + name + '" loaded');
  });
};

el('bProfDel').onclick = function () {
  var name = el('prof').value;
  if (!name) { return; }
  if (!confirm('Delete the profile "' + name + '"?\n\nThe settings on this page are not changed.')) { return; }
  post('/api/profile/delete', { name: name }, function (j) {
    if (j.error) { lg('profile: ' + j.error); return; }
    fillProfiles(j);
    txt('profNow', 'no profile selected');
    lg('profile "' + name + '" deleted');
  });
};

/* ---- saved raw configurations ---- */
function fillFlows(j) {
  var sel = el('flowSel');
  var keep = sel.value;
  sel.options.length = 0;
  var list = (j && j.flows) || [];
  if (!list.length) {
    sel.options[0] = new Option('(none saved)', '');
    return;
  }
  for (var i = 0; i < list.length; i++) {
    var lbl = list[i].label ? '   ' + list[i].label : ('   [' + list[i].kind + ', ' + list[i].bytes + 'B]');
    sel.options[sel.options.length] = new Option(list[i].name + lbl, list[i].name);
  }
  if (keep) { sel.value = keep; }
}

el('bFlowAdd').onclick = function () {
  var box = el('addBox');
  box.style.display = (box.style.display === 'none' ? 'block' : 'none');
  if (box.style.display === 'block') { el('flowText').focus(); }
};
el('bFlowCancel').onclick = function () {
  el('addBox').style.display = 'none';
  el('flowText').value = '';
  el('flowName').value = '';
};

function afterImport(j) {
  if (j.error) { lg('import: ' + j.error); return; }
  fillFlows(j);
  txt('flowCmd', j.imported + ' configuration(s) saved' +
      (j.skipped && j.skipped.length ? ', ' + j.skipped.length + ' skipped' : ''));
  el('addBox').style.display = 'none';
  el('flowText').value = '';
  el('flowName').value = '';
  lg('imported ' + j.imported + ' configuration(s)');
}

el('bFlowSave').onclick = function () {
  var txt = el('flowText').value;
  if (!txt || !trim(txt)) { lg('paste a configuration first'); return; }
  post('/api/flow/import', { name: trim(el('flowName').value), text: txt }, afterImport);
};

/* A file is read in the page and posted as base64: the GUI binds to loopback and
   may be reached through a forwarded port, so the browser cannot hand the server
   a local path. */
el('bFlowFile').onclick = function () { el('flowFileIn').click(); };
el('flowFileIn').onchange = function () {
  var f = el('flowFileIn').files[0];
  if (!f) { return; }
  var r = new FileReader();
  r.onload = function () {
    var b64 = String(r.result).split(',')[1] || ''; // drop "data:...;base64,"
    post('/api/flow/import', {
      name: trim(el('flowName').value),
      fname: f.name,
      file: b64
    }, afterImport);
    el('flowFileIn').value = '';
  };
  r.readAsDataURL(f); // strips the data: prefix below
};

el('bFlowGet').onclick = function () {
  var name = el('flowSel').value;
  if (!name) { return; }
  post('/api/flow/get', { name: name }, function (j) {
    if (j.error) { lg('flow: ' + j.error); return; }
    var f = j.flow || {};
    txt('flowCmd', (f.label ? f.label + '  \u2014  ' : '') +
        (f.command || (f.bytes + ' bytes stored at ' + (f.file || ''))));
  });
};

el('bFlowDel').onclick = function () {
  var name = el('flowSel').value;
  if (!name) { return; }
  if (!confirm('Delete the stored configuration "' + name + '"?\n\nThe original file you imported is not touched.')) { return; }
  post('/api/flow/delete', { name: name }, function (j) {
    if (j.error) { lg('flow: ' + j.error); return; }
    fillFlows(j);
    txt('flowCmd', '');
    lg('configuration "' + name + '" deleted');
  });
};

el('prof').onchange = function () {
  if (el('prof').value) { el('bProfLoad').click(); }
};

el('bStart').onclick = function () {
  el('bStart').disabled = true;
  lg('starting ' + el('eng').value + ' in ' + mode + ' mode...');
  var body = formOptions();
  // Sent separately: it is never stored in a profile or echoed by /api/status.
  body.lantern_auth = trim(el('lauth').value);
  post('/api/start', body, function (j) {
    if (j.error) { lg('start failed: ' + j.error); el('bStart').disabled = false; }
    poll();
  });
};

el('bStop').onclick = function () {
  el('bStop').disabled = true;
  lg('stopping...');
  post('/api/stop', {}, function () { poll(); });
};

el('bCtry').onclick = function () {
  var want = el('ctry').value;
  el('bCtry').disabled = true;
  lg('looking for an exit in ' + want + ' ...');
  post('/api/country', {
    country: want,
    use_http2: el('h2').checked,
    frag: el('frag').value,
    fingerprint: el('fp').value,
    cdn: el('cdn').value,
    upstream: trim(el('upstream').value)
  }, function (j) {
    el('bCtry').disabled = false;
    var tried = j.tried || [];
    if (tried.length) {
      var html = '<tr><td class="k">Edge</td><td class="k">Exit</td><td class="k">Colo</td></tr>';
      for (var i = 0; i < tried.length; i++) {
        var t = tried[i];
        var cell = t.ok
          ? ('<span class="ok">' + esc(t.country || t.loc) + '</span> (' + esc(t.loc) + ')')
          : '<span class="bad">dead</span>';
        html += '<tr><td>' + esc(t.addr) + '</td><td>' + cell + '</td><td>' + esc(t.colo || '-') + '</td></tr>';
      }
      el('geoTab').innerHTML = html; /* table built from validated fields only */
      show('geoBox', true);
    }
    if (j.result && j.result.ok) {
      lg('FOUND: ' + j.result.country + ' (' + j.result.loc + ') via ' + j.result.addr +
         ', exit ' + j.result.egress_ip);
      el('ep').value = j.result.addr;
      txt('eg', j.result.egress_ip + ' · ' + j.result.loc);
    }
    if (j.error) { lg(j.error); }
  });
};

el('mP').onclick = function () { setMode('proxy'); };
el('mT').onclick = function () { setMode('tun'); };
el('eng').onchange = function () { setEng(el('eng').value); };

/* ---- MS-SSTP panel ------------------------------------------------------ */
function sstpSet(tag, cls) {
  var t = el('sstpState');
  t.textContent = tag;
  t.className = 'tag' + (cls ? ' ' + cls : '');
}

el('bSstpImport').onclick = function () {
  var host = el('sstpHost').value.trim();
  if (!host) { sstpSet('enter a host name first', 'bad'); return; }
  sstpSet('importing…');
  post('/api/sstp/import', {
    host: host,
    user: el('sstpUser').value.trim() || 'vpn',
    pass: el('sstpPass').value || 'vpn'
  }, function (r) {
    if (r.error) { sstpSet(r.error, 'bad'); return; }
    sstpSet('imported ' + r.host + ' as ' + r.user, 'ok');
    el('sstpHost').value = r.host;
  });
};

el('bSstpServers').onclick = function () {
  sstpSet('searching VPN Gate…');
  el('sstpList').innerHTML = '';
  post('/api/sstp/servers', {}, function (r) {
    if (r.error) { sstpSet(r.error, 'bad'); return; }
    sstpSet(r.count + ' relays found', 'ok');
    var out = '<b>Press a relay to fill the form.</b> Score and ping are VPN Gate&rsquo;s own numbers.<br>';
    for (var i = 0; i < r.servers.length; i++) {
      var s = r.servers[i];
      out += '<a href="#" data-host="' + esc(s.sstp_host) + '" class="pick" style="margin-right:10px">' +
        esc(s.sstp_host) + '</a> <span style="opacity:.65">' + esc(s.country) + ' &middot; score ' +
        s.score + ' &middot; ' + s.ping + 'ms</span><br>';
    }
    el('sstpList').innerHTML = out;
    var links = el('sstpList').getElementsByTagName('a');
    for (var j = 0; j < links.length; j++) {
      links[j].onclick = function (ev) {
        ev.preventDefault();
        el('sstpHost').value = this.getAttribute('data-host');
        if (!el('sstpUser').value) { el('sstpUser').value = 'vpn'; }
        if (!el('sstpPass').value) { el('sstpPass').value = 'vpn'; }
        sstpSet('picked ' + this.getAttribute('data-host') + ' — press Import, then Start');
        return false;
      };
    }
  });
};

function sstpBytes(n) {
  if (!n) { return '0 B'; }
  if (n < 1024) { return n + ' B'; }
  if (n < 1048576) { return (n / 1024).toFixed(1) + ' KiB'; }
  return (n / 1048576).toFixed(2) + ' MiB';
}

/* The stats line is fetched on the status poll, so it stops on its own when the
   tunnel goes away. */
function sstpPoll() {
  if (el('eng').value !== 'sstp') { return; }
  get('/api/sstp/stats', function (r) {
    if (!r.connected) {
      sstpSet(r.error ? 'connection failed' : (r.phase === 'connecting' ? 'connecting…' : 'disconnected'),
              r.error ? 'bad' : '');
      el('sstpStats').innerHTML = '';
      return;
    }
    var s = r.stats;
    sstpSet('connected', 'ok');
    el('sstpStats').innerHTML = 'server <b>' + esc(s.host) + '</b> &middot; our address <b>' +
      esc(s.our_ip || '—') + '</b> &middot; DNS ' + esc(s.dns || '—') +
      ' &middot; up ' + dur(s.up_sec) +
      ' &middot; <b>' + sstpBytes(s.rx) + '</b> in, <b>' + sstpBytes(s.tx) + '</b> out';
  });
}
setInterval(sstpPoll, 2000);

function poll() {
  get('/api/status', function (s) {
    var phase = s.phase || 'idle';
    txt('ph', s.error ? 'error' : phase);
    if (s.profile) { txt('profNow', 'profile: ' + s.profile); }
    if (el('wizKey')) { wizKeyLine(s); }
    txt('dev', s.hasDevice
      ? ('device ' + (s.deviceId || '').substring(0, 8) + ' · ' + (s.ipv4 || ''))
      : 'no device');
    txt('up', dur(s.uptime));
    txt('tip', s.ipv4 || '—');
    if (s.validated && s.validated.egress_ip) {
      txt('eg', s.validated.egress_ip + (s.validated.loc ? '  [' + s.validated.country + ']' : ''));
    } else {
      txt('eg', '—');
    }
    if (s.error) {
      txt('run', 'error: ' + s.error);
    } else if (phase === 'running') {
      txt('run', (mode === 'proxy' ? ('socks ' + s.socks + '  http ' + s.http) : 'tun active'));
    } else {
      txt('run', phase);
    }
    el('bStart').disabled = (phase === 'running' || phase === 'connecting' ||
                             phase === 'registering' || phase === 'scanning');
    el('bStop').disabled = (phase !== 'running' && phase !== 'connecting');
    var fresh = newLogLines(s.logs || []);
    for (var i = 0; i < fresh.length; i++) { lg(fresh[i]); }
  });
}

setMode('proxy');
setEng(el('eng').value);
get('/api/profiles', fillProfiles);
get('/api/flows', fillFlows);
poll();
setInterval(poll, 1500);
</script>
</body></html>`

// ------------------------------------------------------------- exit country
//
// Two different things are easy to confuse here, and the difference decides
// whether a country is reachable at all:
//
//   the colo  - the Cloudflare datacentre that terminates the tunnel. Anycast
//               sends you to the nearest one, which is why a client in Europe
//               lands in FRA/AMS/LHR rather than anywhere far away.
//   loc       - the country cdn-cgi/trace assigns to your WARP egress address.
//
// Consumer WARP assigns that egress by where the tunnel lands. There is no
// command in the consumer API that says "exit in Germany", and a Cloudflare
// edge will not carry you to a distant colo: 162.159.x is announced by every
// datacentre, so the route always collapses to the closest one.
//
// So: Endpoint is tried first, honestly, and the answer is reported. If it
// does not reach the country asked for, the only remaining lever is where the
// traffic enters WARP. That means chaining through an exit that is already in
// the right country (-upstream). warpnest reports which case applied instead
// of silently pretending the country changed.

// pickByCountry walks candidates until it finds one whose exit is the wanted
// country. It returns every result it saw so the UI can show the map instead
// of just saying "no".
func (a *app) pickByCountry(ctx context.Context, want string, h2 bool, sni, frag, upstream, fingerprint, cdnSpec string) (validateResult, []validateResult, error) {
	var seen = map[string]bool{}
	var cands []string

	// What we already know about, best first.
	for _, r := range a.scanSnapshot() {
		if r.OK && !seen[r.IP] {
			seen[r.IP] = true
			cands = append(cands, r.IP)
		}
	}
	for _, r := range pool() {
		if !seen[r.IP] {
			seen[r.IP] = true
			cands = append(cands, r.IP)
		}
	}
	a.mu.Lock()
	start := a.options.Endpoint
	a.mu.Unlock()
	if start != "" && !seen[start] {
		cands = append([]string{start}, cands...)
	}

	// Sequential. This used to run four `validate` calls in parallel against
	// ONE device, and the edge refuses a second CONNECT-IP session per device
	// (400), so three of the four "dead" verdicts were lies about the edge,
	// not about the endpoint. It also kept all four running after the first
	// match, spending sessions for nothing.
	if strings.TrimSpace(want) == "" {
		return validateResult{}, nil, errors.New("pickByCountry needs a country code")
	}
	// Scanning for an exit opens a CONNECT-IP session per endpoint. The edge
	// allows one session per device, so doing this while a tunnel is up kicks
	// the live one off the edge and the running proxy dies with it.
	a.mu.Lock()
	busy := a.running
	a.mu.Unlock()
	if busy {
		return validateResult{}, nil, errors.New("the tunnel is running: Stop it before searching for an exit country (each probe opens its own CONNECT-IP session, and the edge allows one per device)")
	}
	// One overall budget as well as the per-probe one: with ~20 candidates at
	// 25s each this call could hold an HTTP request open for many minutes.
	ctx, dcancel := context.WithTimeout(ctx, 4*time.Minute)
	defer dcancel()
	// A context we can cancel on the first match, so the queue stops instead
	// of continuing to hammer the device.
	jctx, jcancel := context.WithCancel(ctx)
	defer jcancel()
	const workers = 1
	type reply struct {
		i int
		r validateResult
	}
	jobs := make(chan int)
	out := make(chan reply, len(cands))
	a.setPhase("validating", "")
	var wg sync.WaitGroup
	for w := 0; w < workers; w++ {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range jobs {
				if jctx.Err() != nil {
					return
				}
				ep := cands[i]
				// Read a.cfg once, under the lock: a concurrent Generate swaps
				// the pointer, and a racing read can see a half-published one.
				a.mu.Lock()
				vcfg := a.cfg
				a.mu.Unlock()
				if vcfg == nil {
					out <- reply{i: i, r: validateResult{Addr: ep, Reason: "no device"}}
					continue
				}
				cctx, cancel := context.WithTimeout(jctx, 25*time.Second)
				front, useFront, ferr := cdnFrontFor(cdnSpec)
				if ferr != nil {
					out <- reply{i: i, r: validateResult{Addr: ep, Reason: ferr.Error()}}
					cancel()
					continue
				}
				fp := fingerprint
				if useFront && front.Fingerprint != "" && fp == "off" {
					fp = front.Fingerprint
				}
				r := validate(cctx, vcfg, dialOptions{endpoint: ep, useH2: h2, sni: sni, frag: frag, upstream: upstream, fingerprint: fp, cdn: front, useCDN: useFront}, "1.1.1.1", 1280)
				cancel()
				r.Addr = ep
				out <- reply{i, r}
			}
		}()
	}
	go func() {
		for i := range cands {
			select {
			case jobs <- i:
			case <-jctx.Done():
				// jctx, not ctx: an early match cancels jctx only, and the
				// feeder used to sit blocked on jobs <- i for ever after it,
				// pinning the goroutine and the whole candidate list.
				close(jobs)
				return
			}
		}
		close(jobs)
	}()
	go func() { wg.Wait(); close(out) }()

	// Collect in the order we asked, so the table stays stable even though the
	// probes ran concurrently.
	pending := map[int]validateResult{}
	next := 0
	var tried []validateResult
	record := func(i int, r validateResult) {
		tried = append(tried, r)
		a.mu.Lock()
		a.geo = append(a.geo, r)
		if len(a.geo) > 40 {
			a.geo = a.geo[len(a.geo)-40:]
		}
		a.mu.Unlock()
		if r.OK {
			a.logf("  %s: ok, exit %s (%s) via %s", r.Addr, r.Loc, r.Country, r.Colo)
		} else if identityDead(r.Reason) {
			a.logf("  %s: the edge rejected the identity (400)", r.Addr)
		} else {
			a.logf("  %s: dead (%s)", r.Addr, short2(r.Reason))
		}
	}
	for rp := range out {
		pending[rp.i] = rp.r
		for {
			r, ok := pending[next]
			if !ok {
				break
			}
			delete(pending, next)
			record(next, r)
			if r.OK && strings.EqualFold(r.Loc, want) {
				for i := len(tried) - 1; i >= 0; i-- {
					if tried[i].OK && strings.EqualFold(tried[i].Loc, want) {
						a.resumePhase()
						// Stop the queue: it used to keep validating more
						// edges after the answer was already found.
						jcancel()
						return tried[i], tried, nil
					}
				}
			}
			next++
		}
	}
	a.resumePhase()
	return validateResult{}, tried, fmt.Errorf(
		"no endpoint exits in %s from here. WARP picks the exit by the datacentre your "+
			"tunnel lands in, and every Cloudflare edge routes to the nearest one, so an "+
			"edge address cannot move you to another country. What works: chain through "+
			"something already in that country (-upstream socks5://host:port) or use the "+
			"mim engine, which adds a second hop. The map below is what each edge really "+
			"gave you.", strings.ToUpper(want))
}

func short2(s string) string {
	return clip(s, 90, "...")
}

// clip truncates on a rune boundary. A byte slice of a multi-byte character
// produced a broken glyph in the log and, worse, in JSON.
func clip(s string, n int, tail string) string {
	if len(s) <= n {
		return s
	}
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n] + tail
}

// ------------------------------------------------------------- engine layer
//
// An "engine" is whatever carries your packets. MASQUE (CONNECT-IP to the
// Cloudflare edge) is the native one. The others are ways to reach it or to
// put something inside it, mirroring the modes Aether exposes:
//
//	masque        MASQUE over HTTP/3 (QUIC) or HTTP/2 (TCP)   — native
//	mim           MASQUE inside MASQUE                        — second WARP exit
//	upstream      MASQUE over SOCKS5 / HTTP CONNECT           — Censorship hop
//	psiphon       MASQUE over Psiphon                         — -mp
//	psiphon-rev   Psiphon inside MASQUE (SOCKS over the tunnel) — -pm
//
// Aether itself is Rust and cannot be linked into a Go binary, so the Aether
// half of this is the ideas, in Go: modes, carriers, data-plane validation,
// ClientHello fragmentation, and leaving an endpoint that keeps dying.

// wgKeyPair is a Curve25519 WARP identity, independent of the MASQUE one.
type wgKeyPair struct {
	Private string `json:"private_key"`
	Public  string `json:"public_key"`
}

func generateWGKey() (wgKeyPair, error) {
	var priv [32]byte
	if _, err := rand.Read(priv[:]); err != nil {
		return wgKeyPair{}, err
	}
	priv[0] &= 248
	priv[31] &= 127
	priv[31] |= 64
	pub, err := curve25519.X25519(priv[:], curve25519.Basepoint)
	if err != nil {
		return wgKeyPair{}, err
	}
	return wgKeyPair{Private: base64.StdEncoding.EncodeToString(priv[:]), Public: base64.StdEncoding.EncodeToString(pub)}, nil
}

// registerWG mints a WireGuard WARP device. Same API as the MASQUE one, but
// the key is Curve25519 and no tunnel_type is enrolled.
func registerWG(ctx context.Context) (*Config, wgKeyPair, error) {
	kp, err := generateWGKey()
	if err != nil {
		return nil, kp, err
	}
	serial := make([]byte, 8)
	_, _ = rand.Read(serial)
	body := map[string]any{
		"key":           kp.Public,
		"install_id":    "",
		"fcm_token":     "",
		"tos":           time.Now().Format("2006-01-02T15:04:05.000-07:00"),
		"model":         "PC",
		"serial_number": hex.EncodeToString(serial),
		"os_version":    "",
		"key_type":      "curve25519",
		"tunnel_type":   "wireguard",
		"locale":        "en_US",
	}
	ans, err := apiCall(ctx, http.MethodPost, apiHost+"/"+apiVersion+"/reg", "", "", body)
	if err != nil {
		return nil, kp, fmt.Errorf("POST /reg: %w", err)
	}
	if ans.ID == "" || ans.Token == "" {
		return nil, kp, errors.New("POST /reg returned no id/token")
	}
	cfg := &Config{
		ID:           ans.ID,
		Token:        ans.Token,
		IPv4:         ans.Config.Interface.Addresses.V4,
		IPv6:         ans.Config.Interface.Addresses.V6,
		EndpointV4:   defaultH2V4,
		EndpointH2V4: defaultH2V4,
		WGPrivate:    kp.Private,
		WGPublic:     kp.Public,
		WGIPv4:       ans.Config.Interface.Addresses.V4,
		WGIPv6:       ans.Config.Interface.Addresses.V6,
	}
	if len(ans.Config.Peers) > 0 {
		if pk := ans.Config.Peers[0].PublicKey; pk != "" {
			cfg.WGPeerPublic = pk
		}
		if v4 := hostOnly(ans.Config.Peers[0].Endpoint.V4); v4 != "" {
			cfg.EndpointV4 = v4
		}
	}
	if cfg.WGPeerPublic == "" {
		cfg.WGPeerPublic = warpWGPeer
	}
	// Without tunnel addresses a WireGuard stack has nothing to answer on, so
	// fail here instead of opening a tunnel that can never carry a packet.
	if cfg.IPv4 == "" && cfg.IPv6 == "" {
		return cfg, kp, errors.New("the API returned no tunnel addresses for this device " +
			"(the /reg answer had no config.interface.addresses); register a MASQUE device instead")
	}
	return cfg, kp, nil
}

// ------------------------------------------------------------ upstream dials

// dialCarrier returns a TCP connection to addr through, in order: an existing
// tunnel (chaining), an upstream proxy, or the local network.
func dialCarrier(ctx context.Context, network, addr string, o dialOptions) (net.Conn, error) {
	if o.upper != nil {
		return o.upper.dial(ctx, "tcp", addr)
	}
	if o.upstream != "" {
		return dialUpstream(ctx, o.upstream, addr)
	}
	d := &net.Dialer{Timeout: 12 * time.Second}
	return d.DialContext(ctx, network, addr)
}

// dialUpstream speaks just enough SOCKS5 (CONNECT) and HTTP (CONNECT) to hand
// back a tunnel to addr. No auth: Psiphon's console client and most local
// proxies are open on loopback, and a password in a flag is a bad idea.
func dialUpstream(ctx context.Context, upstream, addr string) (net.Conn, error) {
	host, port, err := net.SplitHostPort(addr)
	if err != nil {
		return nil, err
	}
	d := &net.Dialer{Timeout: 12 * time.Second}
	raw, err := d.DialContext(ctx, "tcp", upstreamAddr(upstream))
	if err != nil {
		return nil, fmt.Errorf("upstream %s: %w", upstream, err)
	}
	// ctx only covered the TCP dial. A proxy that accepts and then says
	// nothing hung the flow forever, because the handshake below had no
	// deadline of its own.
	hsDeadline := time.Now().Add(15 * time.Second)
	if dl, ok := ctx.Deadline(); ok && dl.Before(hsDeadline) {
		hsDeadline = dl
	}
	_ = raw.SetDeadline(hsDeadline)
	if strings.HasPrefix(upstream, "socks5") || strings.HasPrefix(upstream, "socks") {
		if err := socksHandshake(raw, host, port); err != nil {
			_ = raw.Close()
			return nil, err
		}
		_ = raw.SetDeadline(time.Time{})
		return raw, nil
	}
	req := "CONNECT " + addr + " HTTP/1.1\r\nHost: " + addr + "\r\n\r\n"
	if _, err := raw.Write([]byte(req)); err != nil {
		_ = raw.Close()
		return nil, err
	}
	br := bufio.NewReader(raw)
	resp, err := http.ReadResponse(br, &http.Request{Method: "CONNECT"})
	if err != nil {
		_ = raw.Close()
		return nil, fmt.Errorf("upstream CONNECT %s: %w", addr, err)
	}
	if resp.StatusCode != 200 {
		_ = raw.Close()
		return nil, fmt.Errorf("upstream CONNECT %s: %s", addr, resp.Status)
	}
	_ = raw.SetDeadline(time.Time{})
	return &bufConn{Conn: raw, r: br}, nil
}

func upstreamAddr(u string) string {
	for _, p := range []string{"socks5://", "socks://", "http://", "https://"} {
		u = strings.TrimPrefix(u, p)
	}
	return strings.TrimSuffix(u, "/")
}

// bufConn keeps bytes already pulled off the socket by http.ReadResponse.
type bufConn struct {
	net.Conn
	r *bufio.Reader
}

func (b *bufConn) Read(p []byte) (int, error) { return b.r.Read(p) }

func socksHandshake(c net.Conn, host, port string) error {
	if _, err := c.Write([]byte{5, 1, 0}); err != nil {
		return err
	}
	reply := make([]byte, 2)
	if _, err := io.ReadFull(c, reply); err != nil {
		return err
	}
	if reply[0] != 5 || reply[1] != 0 {
		return fmt.Errorf("SOCKS5 upstream refused method %d", reply[1])
	}
	var req []byte
	p, err := strconv.Atoi(port)
	if err != nil {
		return err
	}
	if ip := net.ParseIP(host); ip != nil {
		if v4 := ip.To4(); v4 != nil {
			req = append([]byte{5, 1, 0, 1}, v4...)
		} else {
			req = append([]byte{5, 1, 0, 4}, ip.To16()...)
		}
	} else {
		if len(host) > 255 {
			return fmt.Errorf("host name too long")
		}
		req = append([]byte{5, 1, 0, 3, byte(len(host))}, []byte(host)...)
	}
	req = append(req, byte(p>>8), byte(p))
	if _, err := c.Write(req); err != nil {
		return err
	}
	head := make([]byte, 4)
	if _, err := io.ReadFull(c, head); err != nil {
		return err
	}
	if head[1] != 0 {
		return fmt.Errorf("SOCKS5 upstream connect failed: reply %d (%s)", head[1], socksReplyName(head[1]))
	}
	var skip int
	switch head[3] {
	case 1:
		skip = 4 + 2
	case 4:
		skip = 16 + 2
	case 3:
		l := make([]byte, 1)
		if _, err := io.ReadFull(c, l); err != nil {
			return err
		}
		skip = int(l[0]) + 2
	default:
		return fmt.Errorf("SOCKS5 upstream: bad address type %d", head[3])
	}
	_, err = io.ReadFull(c, make([]byte, skip))
	return err
}

// ------------------------------------------------------ UDP through a tunnel

// wgPacketConn turns a UDP flow inside a WARP tunnel into a net.PacketConn,
// which is what QUIC needs. gVisor's gonet.UDPConn has no WriteTo, so it is
// presented as a datagram net.Conn instead and adapted here.
type wgPacketConn struct {
	conn net.Conn
	ra   net.Addr
}

func (w *wgPacketConn) ReadFrom(b []byte) (int, net.Addr, error) {
	n, err := w.conn.Read(b)
	return n, w.ra, err
}

func (w *wgPacketConn) WriteTo(b []byte, _ net.Addr) (int, error) { return w.conn.Write(b) }
func (w *wgPacketConn) Close() error                              { return w.conn.Close() }
func (w *wgPacketConn) LocalAddr() net.Addr                       { return w.conn.LocalAddr() }
func (w *wgPacketConn) SetDeadline(t time.Time) error             { return w.conn.SetDeadline(t) }
func (w *wgPacketConn) SetReadDeadline(t time.Time) error         { return w.conn.SetReadDeadline(t) }
func (w *wgPacketConn) SetWriteDeadline(t time.Time) error        { return w.conn.SetWriteDeadline(t) }

// udpTo dials a UDP sink inside this tunnel.
func (s *Stack) udpTo(ctx context.Context, raddr *net.UDPAddr) (net.PacketConn, error) {
	conn, err := s.net.DialContext(ctx, "udp", raddr.String())
	if err != nil {
		return nil, fmt.Errorf("udp inside tunnel to %s: %w", raddr, err)
	}
	return &wgPacketConn{conn: conn, ra: raddr}, nil
}

// openPacketCarrier is UDP over an upstream SOCKS5 proxy (UDP ASSOCIATE).
// HTTP proxies cannot carry UDP, so that combination is refused rather than
// silently falling back to a direct QUIC handshake that leaks your address.
func openPacketCarrier(ctx context.Context, raddr *net.UDPAddr, upstream string) (net.PacketConn, error) {
	if !strings.HasPrefix(upstream, "socks") {
		return nil, fmt.Errorf("an HTTP upstream can only carry -h2 (TCP); use socks5:// or drop -h2=false")
	}
	pc, err := socksUDPAssociate(ctx, upstreamAddr(upstream), raddr)
	if err != nil {
		return nil, fmt.Errorf("the upstream proxy cannot carry UDP (%w). "+
			"HTTP/3 needs UDP: either let the proxy do UDP ASSOCIATE, or run -h2 so the "+
			"TLS carrier rides on TCP through it", err)
	}
	return pc, nil
}

// parseWGKey decodes a base64 Curve25519 key and clamps nothing: WireGuard
// keys are already clamped by whoever generated them.
func parseWGKey(b64 string) ([32]byte, error) {
	var out [32]byte
	raw, err := base64.StdEncoding.DecodeString(strings.TrimSpace(b64))
	if err != nil {
		return out, err
	}
	if len(raw) != 32 {
		return out, fmt.Errorf("expected a 32-byte key, got %d", len(raw))
	}
	copy(out[:], raw)
	return out, nil
}

// socksUDPRelay is a net.PacketConn over a SOCKS5 UDP ASSOCIATE session.
// Datagrams are wrapped in the SOCKS5 UDP request header before they go out
// and unwrapped on the way in. Used only when a SOCKS5 upstream is given.
type socksUDPRelay struct {
	tcp   net.Conn       // the control connection; closing it ends the relay
	udp   *net.UDPConn   // our side of the relay
	relay *net.UDPAddr   // where the proxy wants the wrapped datagrams
	dest  netip.AddrPort // one fixed destination per relay
	mu    sync.Mutex
}

func socksUDPAssociate(ctx context.Context, proxyAddr string, dest *net.UDPAddr) (net.PacketConn, error) {
	d := &net.Dialer{Timeout: 10 * time.Second}
	tcp, err := d.DialContext(ctx, "tcp", proxyAddr)
	if err != nil {
		return nil, fmt.Errorf("socks5 udp: %w", err)
	}
	// The proxy may accept the control socket and then stop responding. Every
	// handshake read/write must remain bounded by the caller's context rather
	// than parking QUIC's carrier forever.
	deadline := time.Now().Add(15 * time.Second)
	if dl, ok := ctx.Deadline(); ok && dl.Before(deadline) {
		deadline = dl
	}
	_ = tcp.SetDeadline(deadline)
	if _, err := tcp.Write([]byte{5, 1, 0}); err != nil {
		_ = tcp.Close()
		return nil, err
	}
	greet := make([]byte, 2)
	if _, err := io.ReadFull(tcp, greet); err != nil {
		_ = tcp.Close()
		return nil, err
	}
	if greet[0] != 5 || greet[1] != 0 {
		_ = tcp.Close()
		return nil, fmt.Errorf("socks5 udp: proxy refused no-auth")
	}
	// ASSOCIATE with 0.0.0.0:0 — the proxy reports the relay address back.
	if _, err := tcp.Write([]byte{5, 3, 0, 1, 0, 0, 0, 0, 0, 0}); err != nil {
		_ = tcp.Close()
		return nil, err
	}
	head := make([]byte, 4)
	if _, err := io.ReadFull(tcp, head); err != nil {
		_ = tcp.Close()
		return nil, err
	}
	if head[1] != 0 {
		_ = tcp.Close()
		return nil, fmt.Errorf("socks5 udp: ASSOCIATE refused (reply %d)", head[1])
	}
	var relayIP net.IP
	var relayPort int
	switch head[3] {
	case 1:
		b := make([]byte, 4)
		if _, err := io.ReadFull(tcp, b); err != nil {
			_ = tcp.Close()
			return nil, err
		}
		relayIP = net.IP(b)
	case 4:
		b := make([]byte, 16)
		if _, err := io.ReadFull(tcp, b); err != nil {
			_ = tcp.Close()
			return nil, err
		}
		relayIP = net.IP(b)
	case 3:
		l := make([]byte, 1)
		if _, err := io.ReadFull(tcp, l); err != nil {
			_ = tcp.Close()
			return nil, err
		}
		b := make([]byte, int(l[0]))
		if _, err := io.ReadFull(tcp, b); err != nil {
			_ = tcp.Close()
			return nil, err
		}
		ips, err := net.LookupIP(string(b))
		if err != nil || len(ips) == 0 {
			_ = tcp.Close()
			return nil, fmt.Errorf("socks5 udp: cannot resolve relay name %q", string(b))
		}
		relayIP = ips[0]
	default:
		_ = tcp.Close()
		return nil, fmt.Errorf("socks5 udp: bad relay address type")
	}
	pb := make([]byte, 2)
	if _, err := io.ReadFull(tcp, pb); err != nil {
		_ = tcp.Close()
		return nil, err
	}
	relayPort = int(pb[0])<<8 | int(pb[1])
	if relayIP.IsUnspecified() {
		host, _, _ := net.SplitHostPort(proxyAddr)
		relayIP = net.ParseIP(host)
	}
	sock, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4zero})
	if err != nil {
		_ = tcp.Close()
		return nil, err
	}
	_ = tcp.SetDeadline(time.Time{})
	var ap netip.AddrPort
	if ip := dest.IP.To4(); ip != nil {
		ap = netip.AddrPortFrom(netip.AddrFrom4([4]byte(ip)), uint16(dest.Port))
	} else {
		ap = netip.AddrPortFrom(netip.AddrFrom16([16]byte(dest.IP.To16())), uint16(dest.Port))
	}
	return &socksUDPRelay{tcp: tcp, udp: sock, relay: &net.UDPAddr{IP: relayIP, Port: relayPort}, dest: ap}, nil
}

func (s *socksUDPRelay) wrap(p []byte) []byte {
	out := []byte{0, 0, 0}
	if a := s.dest.Addr(); a.Is4() {
		v4 := a.As4()
		out = append(out, 1)
		out = append(out, v4[:]...)
	} else {
		v16 := a.As16()
		out = append(out, 4)
		out = append(out, v16[:]...)
	}
	p16 := s.dest.Port()
	out = append(out, byte(p16>>8), byte(p16))
	return append(out, p...)
}

func (s *socksUDPRelay) WriteTo(b []byte, _ net.Addr) (int, error) {
	if _, err := s.udp.WriteTo(s.wrap(b), s.relay); err != nil {
		return 0, err
	}
	return len(b), nil
}

func (s *socksUDPRelay) ReadFrom(b []byte) (int, net.Addr, error) {
	buf := make([]byte, 65535)
	n, from, err := s.udp.ReadFrom(buf)
	if err != nil {
		return 0, nil, err
	}
	if from.(*net.UDPAddr).Port != s.relay.Port {
		return 0, nil, fmt.Errorf("socks5 udp: datagram from unexpected source")
	}
	if n < 4 {
		return 0, nil, fmt.Errorf("socks5 udp: short datagram")
	}
	off := 4
	switch buf[3] {
	case 1:
		off += 4
	case 4:
		off += 16
	case 3:
		if n < 5 {
			return 0, nil, fmt.Errorf("socks5 udp: short datagram")
		}
		off += 1 + int(buf[4])
	}
	off += 2
	if n < off {
		return 0, nil, fmt.Errorf("socks5 udp: truncated header")
	}
	// Return the *real* destination, not the relay's own address. A QUIC client
	// matches replies against the address it sent to, and answering "from the
	// proxy" made it drop every packet it got back.
	var src net.Addr = s.relay
	port := int(binary.BigEndian.Uint16(buf[off-2 : off]))
	switch buf[3] {
	case 1:
		src = &net.UDPAddr{IP: net.IP(append([]byte{}, buf[4:8]...)), Port: port}
	case 4:
		src = &net.UDPAddr{IP: net.IP(append([]byte{}, buf[4:20]...)), Port: port}
	}
	return copy(b, buf[off:n]), src, nil
}

func (s *socksUDPRelay) Close() error {
	_ = s.udp.Close()
	return s.tcp.Close()
}
func (s *socksUDPRelay) LocalAddr() net.Addr                { return s.udp.LocalAddr() }
func (s *socksUDPRelay) SetDeadline(t time.Time) error      { return s.udp.SetDeadline(t) }
func (s *socksUDPRelay) SetReadDeadline(t time.Time) error  { return s.udp.SetReadDeadline(t) }
func (s *socksUDPRelay) SetWriteDeadline(t time.Time) error { return s.udp.SetWriteDeadline(t) }

// ---------------------------------------------------------------- psiphon
//
// Psiphon-Labs' engine has no MASQUE in it: upstream psiphon-tunnel-core is an
// SSH tunnel with obfuscated transports. Binaries that accept -mo / -mp / -pm
// are a third-party fork (lord-aali's). Rather than link a GPLv3 library with
// an embedded server list into this file, warpnest starts the binary you point
// it at and uses the SOCKS port it opens. That is the only honest way to have
// "Psiphon MASQUE" without shipping a second engine.

type psiphonProc struct {
	onStop func()
	cmd    *exec.Cmd
	socks  string
	http   string
	done   chan error
	logBuf *ringLog
	// exited records that the child died on its own (not by our stop()), and
	// why, so a running proxy can tell "Psiphon is gone" rather than answering
	// every request with reply 1 forever.
	exitMu  sync.Mutex
	exited  bool
	exitErr error
	// probe caching for tunnelUp: see there.
	probeMu sync.Mutex
	probeOK bool
	probeAt time.Time
}

// ringLog keeps the last N lines of a child process so a failure can be
// explained instead of just reported as "exited".
type ringLog struct {
	mu    sync.Mutex
	lines []string
}

func (r *ringLog) Write(p []byte) (int, error) {
	r.mu.Lock()
	defer r.mu.Unlock()
	text := strings.ReplaceAll(string(p), "\r\n", "\n")
	for _, ln := range strings.FieldsFunc(strings.TrimRight(text, "\n"), func(c rune) bool {
		return c == '\n' || c == '\r'
	}) {
		if strings.TrimSpace(ln) != "" {
			r.lines = append(r.lines, ln)
		}
	}
	if len(r.lines) > 40 {
		r.lines = r.lines[len(r.lines)-40:]
	}
	return len(p), nil
}

func (r *ringLog) tail(n int) string {
	r.mu.Lock()
	defer r.mu.Unlock()
	if len(r.lines) < n {
		n = len(r.lines)
	}
	return strings.Join(r.lines[len(r.lines)-n:], " | ")
}

// startPsiphon launches the Psiphon console client and waits for its SOCKS
// port to answer. mode is "mp" (Psiphon, then MASQUE over it) or "pm"
// (MASQUE first, then Psiphon inside).
// psiphonConfig is the psiphon-tunnel-core JSON the console client expects.
// The binary takes -config <file> and *nothing else* for these settings: the
// -b/-c/-mp flags this code used to pass do not exist in upstream
// psiphon-tunnel-core, so every Psiphon run failed with "flag provided but not
// defined". Fields are exactly the json names from psiphon/config.go.
type psiphonConfig struct {
	DataRootDirectory         string   `json:"DataRootDirectory"`
	PropagationChannelId      string   `json:"PropagationChannelId"`
	SponsorId                 string   `json:"SponsorId"`
	ClientVersion             string   `json:"ClientVersion"`
	ClientPlatform            string   `json:"ClientPlatform"`
	EgressRegion              string   `json:"EgressRegion,omitempty"`
	LocalSocksProxyPort       int      `json:"LocalSocksProxyPort"`
	LocalHttpProxyPort        int      `json:"LocalHttpProxyPort"`
	DisableLocalHTTPProxy     bool     `json:"DisableLocalHTTPProxy"`
	UpstreamProxyURL          string   `json:"UpstreamProxyURL,omitempty"`
	TunnelProtocol            string   `json:"TunnelProtocol,omitempty"`
	EstablishTunnelTimeoutSec int      `json:"EstablishTunnelTimeoutSeconds,omitempty"`
	DisableRemoteServerList   bool     `json:"DisableRemoteServerListFetcher,omitempty"`
	RemoteServerListURLs      []string `json:"RemoteServerListURLs,omitempty"`
}

// psiphon dataRoot: the client refuses to start if this does not exist, and it
// wants a writable home for its persistent state.
const psiphonDefaultDataRoot = "psiphon-data"

// launchPsiphon writes a config file and runs the console client against it.
// upstreamSocks, when set, becomes Psiphon's UpstreamProxyURL: that is the one
// supported way to make the client's own egress ride another proxy, and it is
// what engine psiphon-rev needs.
func launchPsiphon(ctx context.Context, binary, region, upstreamSocks, dataRoot string, logf func(string, ...any)) (*psiphonProc, error) {
	if binary == "" {
		return nil, errors.New("no Psiphon binary: pass -psiphon <path to the console client>")
	}
	if _, err := os.Stat(binary); err != nil {
		return nil, fmt.Errorf("psiphon binary %s: %w", binary, err)
	}
	if dataRoot == "" {
		dataRoot = psiphonDefaultDataRoot
	}
	if err := os.MkdirAll(dataRoot, 0o700); err != nil {
		return nil, fmt.Errorf("psiphon data dir %s: %w", dataRoot, err)
	}
	// A free local port pair. Ask the kernel for one and release it: the gap
	// between closing and the child binding is small, and a collision only
	// means "retry", which the readiness check already reports clearly.
	socksLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	socksPort := socksLn.Addr().(*net.TCPAddr).Port
	_ = socksLn.Close()
	httpLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return nil, err
	}
	httpPort := httpLn.Addr().(*net.TCPAddr).Port
	_ = httpLn.Close()

	pc := psiphonConfig{
		DataRootDirectory: dataRoot,
		// Values from psiphon-tunnel-core's own README example config. The
		// FFFFFFFF placeholders are accepted by the config loader but the
		// network refuses every server entry, so no tunnel ever forms.
		PropagationChannelId: "24BCA4EE20BEB92C",
		SponsorId:            "721AE60D76700F5A",
		ClientVersion:        "1",
		ClientPlatform:       "Windows",
		EgressRegion:         strings.ToUpper(region),
		LocalSocksProxyPort:  socksPort,
		LocalHttpProxyPort:   httpPort,
		UpstreamProxyURL:     upstreamSocks,
	}
	// Without server entries the client starts, listens, and then does nothing
	// at all: AvailableEgressRegions is [] and Tunnels stays 0 forever.
	listPath, listErr := ensurePsiphonServerList(ctx, dataRoot, logf)
	if listErr != nil {
		logf("psiphon: no server list (%v) — the client may never form a tunnel", listErr)
	}

	cfgBytes, err := json.MarshalIndent(pc, "", "  ")
	if err != nil {
		return nil, err
	}
	cfgPath := filepath.Join(dataRoot, "psiphon.config.json")
	if err := os.WriteFile(cfgPath, cfgBytes, 0o600); err != nil {
		return nil, err
	}
	socks := net.JoinHostPort("127.0.0.1", strconv.Itoa(socksPort))

	// Keep the client's own notices on disk as well: when it cannot form a
	// tunnel the reason is only ever in these lines, and a ring buffer that is
	// never read is useless for that.
	notePath := filepath.Join(dataRoot, "psiphon-notices.log")
	noteFile, noteErr := os.OpenFile(notePath, os.O_CREATE|os.O_WRONLY|os.O_TRUNC, 0o600)
	var sink io.Writer = &ringLog{}
	rl := sink.(*ringLog)
	if noteErr == nil {
		sink = io.MultiWriter(rl, noteFile)
	}
	// Deliberately NOT CommandContext(ctx): ctx here is the *dial attempt*
	// context, which the caller cancels as soon as the engine is up. That
	// killed the client the instant it became ready. The child ends when
	// p.stop() runs, or when the process exits.
	childCtx, childCancel := context.WithCancel(context.Background())
	args := []string{"-config", cfgPath, "-formatNotices"}
	if listPath != "" {
		args = append(args, "-serverList", listPath)
	}
	cmd := exec.CommandContext(childCtx, binary, args...)
	cmd.Stdout = sink
	cmd.Stderr = sink
	if err := cmd.Start(); err != nil {
		childCancel()
		return nil, err
	}
	p := &psiphonProc{cmd: cmd, socks: socks, done: make(chan error, 1), logBuf: rl, onStop: childCancel}
	go func() {
		err := cmd.Wait()
		p.exitMu.Lock()
		p.exited, p.exitErr = true, err
		p.exitMu.Unlock()
		if noteFile != nil {
			// Held open for the life of the child: every relaunch leaked one
			// descriptor and the notices file was never flushed.
			_ = noteFile.Close()
		}
		p.done <- err
	}()
	// No context watchdog here on purpose: every context available at this
	// point is the *dial attempt* context, which the caller cancels the moment
	// the engine comes up. Watching it kills the child right after it is ready
	// (that mistake was made twice). The child ends with p.stop().
	// A healthy client opens its local SOCKS port within a few seconds of
	// start and has a tunnel shortly after. If it has not done that quickly
	// on this path, it is not going to: wait a short while, then say so
	// instead of hanging for minutes.
	// 120s, matching the message below. It used to give up after 30s and then
	// claim it had waited 120: a Psiphon bootstrap through a filtered network
	// routinely takes longer than 30.
	deadline := time.Now().Add(120 * time.Second)
	for time.Now().Before(deadline) {
		select {
		case err := <-p.done:
			// Give the real reason, not just "exited 1".
			return nil, fmt.Errorf("psiphon exited: %v — %s", err, psiphonDiagnosis(rl.tail(8)))
		default:
		}
		c, derr := net.DialTimeout("tcp", socks, 800*time.Millisecond)
		if derr == nil {
			_ = c.Close()
			// Listening is not connected: wait for a real tunnel, proved by a
			// SOCKS handshake that the client accepts rather than refuses.
			// The old extra condition — psiphonNotConnected(rl.tail(40)) —
			// matched notices from *startup* ("Tunnels {\"count\":0}" appears
			// on every launch), so readiness was delayed until that line
			// scrolled out of the last 40. psiphonHasTunnel is the real proof:
			// it completes a SOCKS CONNECT through the client's own egress.
			if psiphonHasTunnel(socks) {
				logf("psiphon ready on %s (region %q%s)", socks, strings.ToUpper(region), upstreamNote(upstreamSocks))
				return p, nil
			}
		}
		select {
		case <-ctx.Done():
			p.stop()
			return nil, ctx.Err()
		case <-time.After(time.Second):
		}
	}
	p.stop()
	return nil, fmt.Errorf("psiphon did not open %s in 120s — %s", socks, psiphonDiagnosis(rl.tail(8)))
}

// psiphonTunnelUp reports whether the client can currently carry a request.
// Readiness at launch is not a promise about a minute later, so the proxy path
// asks this before it hands a user flow to the client.
func (p *psiphonProc) tunnelUp() bool {
	if p == nil {
		return false
	}
	p.exitMu.Lock()
	gone := p.exited
	p.exitMu.Unlock()
	if gone {
		return false
	}
	// Cached: this used to run two full tunnelled HTTP probes (plus a 700ms
	// sleep) for *every new flow*, because the logic was inverted — a success
	// probed again and a failure gave up instantly. Now: one probe, cached for
	// a few seconds, and only a failure is retried once.
	p.probeMu.Lock()
	if time.Since(p.probeAt) < 5*time.Second && p.probeOK {
		p.probeMu.Unlock()
		return true
	}
	p.probeMu.Unlock()
	if _, ok := psiphonSelfTest(p.socks); ok {
		p.probeMu.Lock()
		p.probeOK, p.probeAt = true, time.Now()
		p.probeMu.Unlock()
		return true
	}
	// A single failed probe can be the first step of Psiphon's own reconnect:
	// give it one more chance before declaring the path dead.
	time.Sleep(700 * time.Millisecond)
	_, ok := psiphonSelfTest(p.socks)
	p.probeMu.Lock()
	p.probeOK, p.probeAt = ok, time.Now()
	p.probeMu.Unlock()
	return ok
}

// waitForTunnel blocks until the client carries a real request or the deadline
// passes, and reports why it gave up. Used before a Psiphon-backed proxy is
// announced as ready.
func (p *psiphonProc) waitForTunnel(d time.Duration) (string, bool) {
	deadline := time.Now().Add(d)
	var last string
	for {
		if line, ok := psiphonSelfTest(p.socks); ok {
			return line, true
		}
		if !time.Now().Before(deadline) {
			return last, false
		}
		p.exitMu.Lock()
		gone, err := p.exited, p.exitErr
		p.exitMu.Unlock()
		if gone {
			return fmt.Sprintf("the Psiphon client exited (%v)", err), false
		}
		time.Sleep(2 * time.Second)
	}
}

// The official Psiphon server list. It is a zlib-compressed JSON document whose
// "data" field is the hex of a concatenated server-entry blob. Each entry then
// has to be hex-encoded again, one per line: the client's importer is a
// bufio.Scanner over hex lines, and a single malformed line aborts the import.
const psiphonServerListURL = "https://s3.amazonaws.com/psiphon/web/mjr4-p23r-puwl/server_list_compressed"

// ensurePsiphonServerList returns a path to a usable -serverList file, fetching
// and converting it on first use. The result is cached in the client's data
// directory so later starts do not depend on the network.
func ensurePsiphonServerList(ctx context.Context, dataRoot string, logf func(string, ...any)) (string, error) {
	path := filepath.Join(dataRoot, "server_entries.txt")
	if st, err := os.Stat(path); err == nil && st.Size() > 1024 {
		return path, nil
	}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, psiphonServerListURL, nil)
	if err != nil {
		return "", err
	}
	req.Header.Set("User-Agent", "warpnest")
	cl := &http.Client{Timeout: 60 * time.Second}
	resp, err := cl.Do(req)
	if err != nil {
		return "", err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return "", fmt.Errorf("server list: HTTP %d", resp.StatusCode)
	}
	zr, err := zlib.NewReader(resp.Body)
	if err != nil {
		return "", fmt.Errorf("server list: not zlib: %w", err)
	}
	defer zr.Close()
	raw, err := io.ReadAll(io.LimitReader(zr, 8<<20))
	if err != nil {
		return "", err
	}
	var doc struct {
		Data string `json:"data"`
	}
	if err := json.Unmarshal(raw, &doc); err != nil {
		return "", fmt.Errorf("server list: %w", err)
	}
	// The data field is a single wall of hex, but it arrives with line breaks
	// in it; encoding/hex rejects those (invalid byte U+000A).
	clean := strings.Map(func(r rune) rune {
		if r == '\n' || r == '\r' || r == ' ' || r == '\t' {
			return -1
		}
		return r
	}, doc.Data)
	blob, err := hex.DecodeString(clean)
	if err != nil {
		return "", fmt.Errorf("server list data: %w", err)
	}
	// Go's regexp has no lookahead, so split by hand on the entry prefix.
	const marker = "0 0 0 0 {"
	text := string(blob)
	var parts []string
	for {
		i := strings.Index(text, marker)
		if i < 0 {
			break
		}
		rest := text[i+len(marker):]
		j := strings.Index(rest, marker)
		if j < 0 {
			parts = append(parts, text[i:])
			break
		}
		parts = append(parts, text[i:i+len(marker)+j])
		text = text[i+len(marker)+j:]
	}
	n := 0
	var out strings.Builder
	for _, part := range parts {
		part = strings.TrimSpace(part)
		if !strings.HasPrefix(part, marker) {
			continue
		}
		out.WriteString(hex.EncodeToString([]byte(part)))
		out.WriteByte('\n')
		n++
	}
	if n == 0 {
		return "", errors.New("server list contained no usable entries")
	}
	// the embedded list is printed by -psiphon-servers; a second file of plain text
	// commands is the format people actually paste into other tools.
	if err := os.WriteFile(path, []byte(out.String()), 0o600); err != nil {
		return "", err
	}
	logf("psiphon: fetched %d server entries from the Psiphon network", n)
	return path, nil
}

// psiphonHasTunnel reports whether the client can actually carry a connection
// yet. A successful SOCKS CONNECT is not enough: while bootstrapping the client
// will accept the CONNECT and then fail the fetch, and an "Operation was
// accepted locally" acceptance showed up as ready with no tunnel. So the probe
// completes a real HTTP request through the proxy.
// psiphonNotConnected matches the client's own notices for "no tunnel yet".
func psiphonNotConnected(log string) bool {
	for _, m := range []string{"Tunnels {\"count\":0}", "Exiting {}", "AvailableEgressRegions {\"regions\":[]}",
		"FailedToConnect", "InactiveTunnel", "NoTunnels", "server unreachable"} {
		if strings.Contains(log, m) {
			return true
		}
	}
	return false
}

func psiphonHasTunnel(socks string) bool {
	c, err := net.DialTimeout("tcp", socks, 2*time.Second)
	if err != nil {
		return false
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(8 * time.Second))
	if _, err := c.Write([]byte{5, 1, 0}); err != nil {
		return false
	}
	buf := make([]byte, 2)
	if _, err := io.ReadFull(c, buf); err != nil || buf[0] != 5 || buf[1] != 0 {
		return false
	}
	// CONNECT 1.1.1.1:80 — cheap, and the client's own egress does the work.
	req := []byte{5, 1, 0, 1, 1, 1, 1, 1, 0, 80}
	if _, err := c.Write(req); err != nil {
		return false
	}
	head := make([]byte, 4)
	if _, err := io.ReadFull(c, head); err != nil {
		return false
	}
	if head[0] != 5 || head[1] != 0 {
		return false
	}
	// Drain the bound address, then actually fetch something small. If the
	// client has no tunnel this fails and we keep waiting.
	switch head[3] {
	case 1:
		if _, err := io.ReadFull(c, make([]byte, 6)); err != nil {
			return false
		}
	case 4:
		if _, err := io.ReadFull(c, make([]byte, 18)); err != nil {
			return false
		}
	case 3:
		l := make([]byte, 1)
		if _, err := io.ReadFull(c, l); err != nil {
			return false
		}
		if _, err := io.ReadFull(c, make([]byte, int(l[0])+2)); err != nil {
			return false
		}
	default:
		return false
	}
	_ = c.SetDeadline(time.Now().Add(12 * time.Second))
	if _, err := io.WriteString(c, "HEAD /generate_204 HTTP/1.1\r\nHost: 1.1.1.1\r\nConnection: close\r\n\r\n"); err != nil {
		return false
	}
	line, err := bufio.NewReader(c).ReadString('\n')
	if err != nil {
		return false
	}
	return strings.HasPrefix(line, "HTTP/")
}

// psiphonSelfTest asks the client's SOCKS port for a real page and reports
// what it got. A listening port is not a tunnel: psiphon-tunnel-core answers
// the CONNECT and only then fails the fetch. The check therefore has to read
// an HTTP status line.
func psiphonSelfTest(socks string) (string, bool) {
	c, err := net.DialTimeout("tcp", socks, 3*time.Second)
	if err != nil {
		return "", false
	}
	defer c.Close()
	_ = c.SetDeadline(time.Now().Add(18 * time.Second))
	if _, err := c.Write([]byte{5, 1, 0}); err != nil {
		return "", false
	}
	b := make([]byte, 2)
	if _, err := io.ReadFull(c, b); err != nil || b[1] != 0 {
		return "", false
	}
	if _, err := c.Write([]byte{5, 1, 0, 1, 1, 1, 1, 1, 0, 80}); err != nil {
		return "", false
	}
	h := make([]byte, 4)
	if _, err := io.ReadFull(c, h); err != nil {
		return "", false
	}
	if h[1] != 0 {
		return "", false
	}
	var n int
	switch h[3] {
	case 1:
		n = 6
	case 4:
		n = 18
	case 3:
		l := make([]byte, 1)
		if _, err := io.ReadFull(c, l); err != nil {
			return "", false
		}
		n = int(l[0]) + 2
	default:
		return "", false
	}
	if _, err := io.ReadFull(c, make([]byte, n)); err != nil {
		return "", false
	}
	if _, err := io.WriteString(c, "HEAD / HTTP/1.1\r\nHost: 1.1.1.1\r\nConnection: close\r\n\r\n"); err != nil {
		return "", false
	}
	line, err := bufio.NewReader(c).ReadString('\n')
	if err != nil {
		return "", false
	}
	if !strings.HasPrefix(line, "HTTP/") {
		return "", false
	}
	return strings.TrimSpace(line), true
}

// socksReplyName turns a SOCKS5 reply code into the reason a person needs.
func socksReplyName(b byte) string {
	switch b {
	case 1:
		return "general failure — the proxy could not reach the destination"
	case 2:
		return "connection not allowed by ruleset"
	case 3:
		return "network unreachable"
	case 4:
		return "host unreachable"
	case 5:
		return "connection refused"
	case 6:
		return "TTL expired"
	case 7:
		return "command not supported"
	case 8:
		return "address type not supported"
	}
	return "unknown"
}

func upstreamNote(u string) string {
	if u == "" {
		return ""
	}
	return ", egress via " + u
}

// psiphonDiagnosis turns the client's notice log into one useful sentence.
func psiphonDiagnosis(log string) string {
	low := strings.ToLower(log)
	switch {
	case strings.Contains(low, "flag provided but not defined"):
		return "this binary does not accept that flag — point -psiphon at the upstream console client"
	case strings.Contains(low, "propagation channel id is missing"):
		return "the client rejected our config (no propagation channel ID)"
	case strings.Contains(low, "datarootdirectory does not exist"):
		return "the client needs its DataRootDirectory to exist — pass -psiphon-data"
	case strings.Contains(low, "no server entries"), strings.Contains(low, "failed to fetch"):
		return "the client could not reach any Psiphon server list — the network is blocking it"
	}
	if log == "" {
		return "(the client printed nothing)"
	}
	return log
}

func (p *psiphonProc) stop() {
	if p == nil {
		return
	}
	p.exitMu.Lock()
	stop := p.onStop
	p.onStop = nil
	p.exitMu.Unlock()
	if stop != nil {
		stop()
	}
	if p.cmd == nil || p.cmd.Process == nil {
		return
	}
	_ = p.cmd.Process.Kill()
	select {
	case <-p.done:
	case <-time.After(3 * time.Second):
	}
}

// --------------------------------------------------------------- WireGuard

// wgDevice is a userspace WireGuard endpoint: an ipTransport, so a Stack runs
// on it exactly as it runs on MASQUE.
type wgDevice struct {
	dev      *wgdevice.Device
	tun      *chanTUN
	once     sync.Once
	lastRecv atomic.Int64 // unix nanos of the last packet WireGuard decrypted
	// lastHandshake is refreshed from the device's own state (see
	// lastHandshakeFrom); created is only the fallback for a device that has
	// never completed one.
	lastHandshake atomic.Int64
	created       time.Time
	stallReports  atomic.Int64
}

func dialWireGuard(ctx context.Context, keys wgKeyPair, peerPub, endpoint, v4, v6 string, mtu int) (*wgDevice, error) {
	priv, err := parseWGKey(keys.Private)
	if err != nil {
		return nil, fmt.Errorf("wireguard private key: %w", err)
	}
	pub, err := parseWGKey(peerPub)
	if err != nil {
		return nil, fmt.Errorf("wireguard peer key: %w", err)
	}
	tdev := newChanTUN(mtu)
	dev := wgdevice.NewDevice(tdev, wgconn.NewDefaultBind(), deviceLogger())
	if err := dev.IpcSet(fmt.Sprintf(
		"private_key=%x\npublic_key=%x\nendpoint=%s\nallowed_ip=0.0.0.0/0\nallowed_ip=::/0\npersistent_keepalive_interval=25\n",
		priv[:], pub[:], endpoint)); err != nil {
		dev.Close()
		return nil, fmt.Errorf("wireguard config: %w", err)
	}
	if err := dev.Up(); err != nil {
		dev.Close()
		return nil, err
	}
	if os.Getenv("WASSOX_DEBUG") != "" {
		if st, err := dev.IpcGet(); err == nil {
			log.Printf("wg state after up:\n%s", st)
		}
	}
	w := &wgDevice{dev: dev, tun: tdev, created: time.Now()}
	w.lastHandshake.Store(time.Now().UnixNano())
	return w, nil
}

// deviceLogger must have non-nil func fields: WireGuard calls Verbosef
// unconditionally, so a bare &Logger{} panics on the first configuration line.
func deviceLogger() *wgdevice.Logger {
	return &wgdevice.Logger{
		Verbosef: func(string, ...any) {},
		Errorf:   func(string, ...any) {},
	}
}

// chanTUN is a tun.Device backed by two channels instead of a kernel
// interface, so WireGuard works without root or an adapter.
//
// The two directions are easy to get backwards, because "Read" and "Write"
// mean opposite things to a netstack and to WireGuard:
//
//	WireGuard calls Read  to get a packet it must ENCRYPT and send  -> outbound
//	WireGuard calls Write to hand over a packet it DECRYPTED        -> inbound
//	netstack calls Read   to get a packet it wants to SEND          -> outbound
//	netstack calls Write  to inject a packet it RECEIVED            -> inbound
//
// So there are exactly two queues: one carrying outbound packets into
// WireGuard's Read, one carrying inbound packets out of WireGuard's Write.
type chanTUN struct {
	outbound chan []byte // our WritePacket -> WireGuard Read (to encrypt)
	inbound  chan []byte // WireGuard Write -> our ReadPacket (decrypted)
	mtu      int
	closed   chan struct{}
	events   chan wgtun.Event
	once     sync.Once
}

func newChanTUN(mtu int) *chanTUN {
	if mtu < 576 || mtu > 1500 {
		mtu = 1280
	}
	return &chanTUN{
		outbound: make(chan []byte, 512),
		inbound:  make(chan []byte, 512),
		mtu:      mtu,
		closed:   make(chan struct{}),
		events:   make(chan wgtun.Event),
	}
}

func (c *chanTUN) File() *os.File { return nil }

// Read is called by WireGuard's encoder: hand it the next packet to encrypt.
func (c *chanTUN) Read(bufs [][]byte, sizes []int, offset int) (int, error) {
	select {
	case <-c.closed:
		return 0, os.ErrClosed
	case pkt := <-c.outbound:
		if len(pkt) > len(bufs[0])-offset {
			return 0, nil // cannot happen at a sane MTU, but never panic
		}
		n := copy(bufs[0][offset:], pkt)
		sizes[0] = n
		return 1, nil
	}
}

// Write is called by WireGuard's decoder: a packet arrived from the peer.
func (c *chanTUN) Write(bufs [][]byte, offset int) (int, error) {
	for _, b := range bufs {
		if offset > len(b) {
			continue
		}
		pkt := make([]byte, len(b)-offset)
		copy(pkt, b[offset:])
		select {
		case <-c.closed:
			return 0, os.ErrClosed
		case c.inbound <- pkt:
		}
	}
	return len(bufs), nil
}

func (c *chanTUN) MTU() (int, error)          { return c.mtu, nil }
func (c *chanTUN) Name() (string, error)      { return "warpnest-wg", nil }
func (c *chanTUN) Events() <-chan wgtun.Event { return c.events }
func (c *chanTUN) BatchSize() int             { return 1 }

func (c *chanTUN) Close() error {
	c.once.Do(func() {
		close(c.closed)
		close(c.events)
	})
	return nil
}

// ReadPacket returns a decrypted packet from the peer (netstack inbound).
func (w *wgDevice) ReadPacket(b []byte, _ bool) (int, error) {
	// A WireGuard session silently stops carrying traffic when its handshake
	// expires (the free tier allows ~2 minutes of idle). Without this deadline
	// the read parks forever and the keepalive never sees the death.
	for {
		t := time.NewTimer(20 * time.Second)
		select {
		case <-w.tun.closed:
			t.Stop()
			return 0, io.EOF
		case <-t.C:
			// A quiet 20s is normal. healthy() only fails when the *handshake*
			// is older than a rekey window, not merely because no payload
			// arrived. Even then, do not kill the pump: WireGuard rekeys by
			// itself, so report the stall once and keep waiting. Exiting here
			// is what made a healthy idle tunnel look permanently dead.
			if w.healthy() != nil {
				w.stallReports.Add(1)
				if w.stallReports.Load() == 1 {
					log.Printf("wireguard: no handshake for over 3 minutes; keeping the session, the rekey may still land")
				}
				continue
			}
		case pkt := <-w.tun.inbound:
			t.Stop()
			if len(pkt) > len(b) {
				return 0, fmt.Errorf("packet of %d bytes does not fit in a %d-byte buffer", len(pkt), len(b))
			}
			w.lastRecv.Store(time.Now().UnixNano())
			return copy(b, pkt), nil
		}
	}
}

// errWGStalled is what the pumps see when the WireGuard session goes quiet.
var errWGStalled = errors.New("the WireGuard session stopped carrying traffic")

// healthy reports a stalled session so the keepalive can rebuild it.
//
// The test is an *unsuccessful handshake*, not silence: keepalives carry no
// payload, so a genuinely idle tunnel sends and receives nothing for minutes
// and used to be declared dead after 45s — killing a perfectly good session
// and forcing a reconnect (the "it dies when I leave it alone" report). The
// WireGuard device is only ever built after a successful handshake, so a
// handshake older than the 3-minute rekey window with no traffic since is the
// real signal.
// lastHandshakeFrom reads the *real* last-handshake time out of WireGuard's
// own state. lastHandshake used to be stamped once at construction, so three
// minutes after start every quiet 45s window declared a perfectly healthy
// tunnel stalled and the pump exited for good.
func (w *wgDevice) lastHandshakeFrom() time.Time {
	if w.dev != nil {
		if st, err := w.dev.IpcGet(); err == nil {
			var sec, nsec int64
			for _, line := range strings.Split(st, "\n") {
				k, v, ok := strings.Cut(strings.TrimSpace(line), "=")
				if !ok {
					continue
				}
				switch k {
				case "last_handshake_time_sec":
					sec, _ = strconv.ParseInt(v, 10, 64)
				case "last_handshake_time_nsec":
					nsec, _ = strconv.ParseInt(v, 10, 64)
				}
			}
			if sec > 0 {
				t := time.Unix(sec, nsec)
				w.lastHandshake.Store(t.UnixNano())
				return t
			}
		}
	}
	if ns := w.lastHandshake.Load(); ns != 0 {
		return time.Unix(0, ns)
	}
	return w.created
}

func (w *wgDevice) healthy() error {
	if ns := w.lastRecv.Load(); ns == 0 {
		return nil // never received anything: not idle, not yet proven either
	}
	// A rekey happens every ~2 minutes; anything inside 3 minutes is a live
	// session, however quiet the payload.
	hs := w.lastHandshakeFrom()
	if !hs.IsZero() && time.Since(hs) > 3*time.Minute {
		return errWGStalled
	}
	return nil
}

// Close tears down the WireGuard session. The channel device is closed first
// so both pumps see a closed channel instead of blocking forever.
func (w *wgDevice) Close() error {
	w.once.Do(func() {
		_ = w.tun.Close()
		w.dev.Close()
	})
	return nil
}

// WritePacket encrypts one packet and sends it to the peer (netstack outbound).
func (w *wgDevice) WritePacket(b []byte) ([]byte, error) {
	pkt := make([]byte, len(b))
	copy(pkt, b)
	select {
	case <-w.tun.closed:
		return nil, io.ErrClosedPipe
	case w.tun.outbound <- pkt:
		return nil, nil
	}
}

// ------------------------------------------------------------ engine bring-up
//
// bringUp is the single place a mode is turned into a packet transport, so the
// CLI and the GUI cannot drift apart. It returns the innermost transport (the
// one that carries your packets) plus whatever has to stay alive for it.

type engineOpts struct {
	engine       string
	carrier      string
	endpoint     string
	h2           bool
	sni          string
	frag         string
	upstream     string
	psiphon      string
	psiphonData  string
	lantern      string
	lanternData  string
	lanternAuth  string
	lanternPorts lanternPorts
	fingerprint  string
	cdn          cdnFront
	useCDN       bool
	region       string
	inner        string
	mtu          int
	wgPort       int
	// sstp is the whole configuration of the MS-SSTP engine: the user imports a
	// server hostname and a login, exactly as they would type them into the
	// Windows VPN dialog.
	sstp sstpConfig
	save func(*Config) error // where to persist a freshly minted inner identity
}

type engineHandle struct {
	cancel context.CancelFunc
	// mtu is the largest packet the final stack may emit. For a chained
	// engine it is smaller than the outer link, because every packet also
	// carries the outer CONNECT-IP and QUIC headers.
	mtu         int
	outer       *Transport
	inner       *Stack // stack used by psiphon-rev
	innerTunnel *Stack // stack carrying the mim loopback proxy
	innerCfg    *Config
	ps          *psiphonProc
	wg          *wgDevice
	sstp        *sstpClient
	// sstpCfg carries the address the SSTP server assigned. It is not part of
	// the saved Config: that belongs to the WARP device, and writing an SSTP
	// lease into it would make the next WireGuard start dial that address.
	sstpCfg *Config
	// sstpDNS is the server list IPCP handed out; the tunnel's resolver is
	// built from it (plain UDP/53 through the SSTP link, no DoH needed).
	sstpDNS []string
	// lantern marks a handle whose transport is nil on purpose: the flows go
	// to a Lantern client, not to a WARP stack.
	lantern bool
	// ln is the mim loopback SOCKS listener; it has to be closed or the inner
	// hop's proxy port stays bound for the life of the process.
	ln        net.Listener
	closeOnce sync.Once
}

func (h *engineHandle) close() {
	if h == nil {
		return
	}
	h.closeOnce.Do(func() {
		if h.cancel != nil {
			h.cancel()
		}
		if h.ps != nil {
			h.ps.stop()
		}
		// Outer first. Everything above it (inner stacks, the mim loopback
		// listener, the psiphon child's carrier) rides on the outer transport,
		// and closing the outer is what unblocks their packet pumps. The old
		// order closed the stacks first, which waited on a pump that could
		// never return until the outer transport went away.
		if h.outer != nil {
			_ = h.outer.Close()
		}
		if h.ln != nil {
			_ = h.ln.Close()
		}
		if h.inner != nil {
			h.inner.Close()
		}
		if h.innerTunnel != nil {
			h.innerTunnel.Close()
		}
		if h.wg != nil {
			h.wg.Close()
		}
		if h.sstp != nil {
			_ = h.sstp.Close()
		}
	})
}

// Bound establishment without putting a deadline on the resulting live stream.
// The handle owns cancellation after a successful connection.
func connectEngine(ctx context.Context, timeout time.Duration, dial func(context.Context) (ipTransport, *engineHandle, error)) (ipTransport, *engineHandle, error) {
	attCtx, cancel := context.WithCancel(ctx)
	timer := time.AfterFunc(timeout, cancel)
	tr, h, err := dial(attCtx)
	stopped := timer.Stop()
	if !stopped && err == nil {
		err = context.DeadlineExceeded
	}
	if err == nil {
		err = attCtx.Err()
	}
	if err != nil {
		cancel()
		if tr != nil {
			_ = tr.Close()
		}
		h.close()
		return nil, nil, err
	}
	if h == nil {
		h = &engineHandle{}
	}
	h.cancel = cancel
	return tr, h, nil
}

func bringUpBounded(ctx context.Context, cfg *Config, o engineOpts) (ipTransport, *engineHandle, error) {
	return connectEngine(ctx, 180*time.Second, func(attCtx context.Context) (ipTransport, *engineHandle, error) {
		return bringUp(attCtx, cfg, o)
	})
}

func bringUp(ctx context.Context, cfg *Config, o engineOpts) (ipTransport, *engineHandle, error) {
	if o.engine == "" {
		o.engine = "masque"
	}
	if o.endpoint == "" {
		o.endpoint = cfg.EndpointH2V4
	}
	if o.endpoint == "" {
		o.endpoint = defaultH2V4
	}
	if o.mtu < 1280 {
		o.mtu = 1280
	}
	h := &engineHandle{}
	if o.carrier == "psiphon" {
		if o.psiphon == "" {
			return nil, nil, errors.New("Psiphon-first carrier needs -psiphon <path>")
		}
		ps, err := launchPsiphon(ctx, o.psiphon, o.region, "", o.psiphonData, log.Printf)
		if err != nil {
			return nil, nil, err
		}
		h.ps = ps
		line, ok := ps.waitForTunnel(120 * time.Second)
		if !ok {
			h.close()
			return nil, nil, fmt.Errorf("Psiphon-first carrier did not become ready: %s", line)
		}
		log.Printf("psiphon carrier: tunnel up (%s)", line)
		o.upstream = "socks5://" + ps.socks
	}
	dial := func(ep string, h2 bool, upper *Stack, upstream string) (*Transport, error) {
		return newTransport(ctx, cfg, dialOptions{
			endpoint: ep, useH2: h2, sni: o.sni, frag: o.frag, upper: upper, upstream: upstream,
			fingerprint: o.fingerprint, cdn: o.cdn, useCDN: o.useCDN,
		})
	}

	switch o.engine {
	case "wg":
		peer := cfg.WGPeerPublic
		if peer == "" {
			peer = warpWGPeer
		}
		if cfg.WGPrivate == "" {
			return nil, nil, fmt.Errorf("no WireGuard key, which is a different key from the MASQUE one: run -register-wg")
		}
		// A WireGuard identity enrolled against the *consumer* API only ever
		// talks to the plain WARP endpoint 162.159.192.1:2408 — the MASQUE
		// edges (162.159.198.x) speak CONNECT-IP and will never answer a
		// WireGuard handshake, which looked exactly like "the tunnel is up and
		// carries nothing" (handshake_time 0 for ever, every port).
		// config.endpoint_v4 from -register-wg wins when it is a WARP endpoint.
		addr := ""
		if cfg.EndpointV4 != "" && !strings.HasPrefix(cfg.EndpointV4, "162.159.198.") &&
			!strings.HasPrefix(cfg.EndpointV4, "162.159.199.") {
			addr = cfg.EndpointV4
		}
		// Only an endpoint the user explicitly asked for overrides that.
		if o.endpoint != "" && o.endpoint != cfg.EndpointH2V4 && o.endpoint != defaultH2V4 {
			addr = o.endpoint
		}
		if addr == "" {
			addr = warpWGV4
		}
		if _, _, splitErr := net.SplitHostPort(addr); splitErr != nil {
			// No port in the address: fall back to -wgport (2408 by default).
			port := o.wgPort
			if port == 0 {
				port = 2408
			}
			addr = net.JoinHostPort(addr, strconv.Itoa(port))
		}
		// The WireGuard identity has its own addresses: using the MASQUE
		// device's ones made IPv6 fail outright and IPv4 work only by luck.
		v4, v6 := cfg.WGIPv4, cfg.WGIPv6
		if v4 == "" {
			v4 = cfg.IPv4
		}
		if v6 == "" {
			v6 = cfg.IPv6
		}
		wgd, err := dialWireGuard(ctx, wgKeyPair{Private: cfg.WGPrivate, Public: cfg.WGPublic},
			peer, addr, v4, v6, o.mtu)
		if err != nil {
			return nil, nil, err
		}
		h.wg = wgd
		return wgd, h, nil

	case "mim":
		tryDial := func() (*Transport, error) {
			tr, derr := dial(o.endpoint, o.h2, nil, o.upstream)
			if derr == nil || !errIsBadRequest(derr) {
				return tr, derr
			}
			// One edge refusing is routine (400 bursts happen); walk a few
			// before declaring the engine dead.
			seen := map[string]bool{o.endpoint: true}
			tried := 0
			for _, r := range pool() {
				if seen[r.IP] || tried >= 6 {
					continue
				}
				seen[r.IP] = true
				tried++
				log.Printf("carrier refused %s; trying %s", o.endpoint, r.IP)
				if tr2, e2 := dial(r.IP, o.h2, nil, o.upstream); e2 == nil {
					return tr2, nil
				}
			}
			return nil, derr
		}
		outer, err := tryDial()
		if err != nil {
			return nil, nil, err
		}
		h.outer = outer

		// The inner hop is dialled through a loopback SOCKS proxy sitting on
		// the outer tunnel, not by reaching into the netstack directly. The
		// proxy is what makes the source address of the second CONNECT the
		// outer tunnel's own address, which is what the edge accepts.
		ost, err := newStack(outer, cfg, "1.1.1.1", o.mtu)
		if err != nil {
			h.close()
			return nil, nil, err
		}
		h.innerTunnel = ost

		second := o.inner
		if second == "" {
			second = pickSecond(cfg.EndpointH2V4, o.endpoint)
		}
		// A second identity when one exists: the edge refuses a second
		// CONNECT-IP session on one device (400), so reusing the primary
		// identity here could never work. The GUI promised this was automatic
		// and nothing ever did it.
		innerCfg := cfg
		if cfg.Secondary == nil {
			log.Printf("mim: no inner identity yet; registering one (the edge allows one session per device)")
			s2, rerr := register(ctx, "warpnest-inner", "PC", "en_US", "")
			if rerr != nil {
				h.close()
				return nil, nil, fmt.Errorf("mim needs a second identity and registering one failed: %w", rerr)
			}
			log.Printf("mim: inner device %s enrolled (%s)", shortID(s2.ID), s2.IPv4)
			if o.save != nil {
				if serr := o.save(s2); serr != nil {
					log.Printf("mim: WARNING: could not persist the inner identity: %v", serr)
				}
			}
			// Do NOT write cfg.Secondary here: this goroutine does not own that
			// struct and a concurrent Generate swaps the pointer. o.save (the
			// app's hook) publishes it under a.mu and persists it.
			innerCfg = s2
		} else {
			innerCfg = cfg.Secondary
		}
		second = pickSecond(innerCfg.EndpointH2V4, o.endpoint)
		if o.inner != "" {
			second = o.inner
		}
		log.Printf("mim: inner %s (%s)", second, innerCfg.IPv4)
		opts := dialOptions{
			endpoint: second, useH2: o.h2, sni: o.sni, frag: o.frag,
			// The inner link can only carry what the outer tunnel leaves room
			// for. linkMTU existed for exactly this and was never set, so inner
			// QUIC packets could exceed the outer MTU and be dropped.
			linkMTU: 1100,
		}
		if o.h2 {
			// HTTP/2 inside HTTP/2 is a TCP flow: give it a loopback SOCKS
			// proxy on the outer tunnel and dial the inner hop through it.
			ln, lerr := net.Listen("tcp", "127.0.0.1:0")
			if lerr != nil {
				h.close()
				return nil, nil, lerr
			}
			opts.upstream = "socks5://" + ln.Addr().String()
			// Kept on the handle: a reconnect used to leak this listener and
			// its port for the rest of the process.
			h.ln = ln
			go func() {
				for {
					c, aerr := ln.Accept()
					if aerr != nil {
						return
					}
					go func(c net.Conn) {
						defer c.Close()
						host, port, serr := socksServerNegotiate(c)
						if serr != nil {
							return
						}
						up, derr := ost.dial(ctx, "tcp", net.JoinHostPort(host, port))
						if derr != nil {
							_, _ = c.Write([]byte{5, 5, 0, 1, 0, 0, 0, 0, 0, 0})
							return
						}
						_, _ = c.Write([]byte{5, 0, 0, 1, 0, 0, 0, 0, 0, 0})
						splice(c, up)
					}(c)
				}
			}()
			log.Printf("mim: outer %s up, inner dials through %s", o.endpoint, ln.Addr())
		} else {
			// QUIC inside the tunnel gets a real UDP flow from the outer
			// stack: no proxy hop at all.
			opts.upper = ost
			log.Printf("mim: outer %s up, inner uses the outer stack's UDP", o.endpoint)
		}
		t0 := time.Now()
		tr, err := newTransport(ctx, innerCfg, opts)
		if err != nil {
			log.Printf("mim: inner hop failed after %dms: %v", time.Since(t0).Milliseconds(), err)
			h.close()
			return nil, nil, err
		}
		log.Printf("mim: inner hop up in %dms", time.Since(t0).Milliseconds())
		h.innerCfg = innerCfg
		// 1280 outer minus the outer CONNECT-IP and QUIC headers, so an
		// inner packet never has to be split to fit.
		h.mtu = 1100
		return tr, h, nil

	case "psiphon":
		if o.psiphon == "" {
			return nil, nil, fmt.Errorf("engine psiphon needs -psiphon <path to a Psiphon client>")
		}
		// Psiphon is the exit here: user traffic leaves through the client's
		// local SOCKS port (start() hands it every flow). The MASQUE session
		// built below is the client's own carrier and the health signal for
		// the reconnect watcher, so it stays open for the life of the engine.
		// The comment here used to claim it was closed straight away, which
		// never happened and made the code look like a bug.
		ps, err := launchPsiphon(ctx, o.psiphon, o.region, "", o.psiphonData, log.Printf)
		if err != nil {
			return nil, nil, err
		}
		h.ps = ps
		tline, tok := ps.waitForTunnel(120 * time.Second)
		if !tok {
			h.close()
			return nil, nil, fmt.Errorf("the Psiphon client did not open a working tunnel within 120s (%s)", tline)
		}
		log.Printf("psiphon: tunnel up (%s)", tline)
		tr, err := dial(o.endpoint, o.h2, nil, "socks5://"+ps.socks)
		if err != nil {
			h.close()
			return nil, nil, fmt.Errorf("%w\n  hint: with -engine psiphon, -h2 (TCP carrier) is the "+
				"portable choice; QUIC needs UDP through the Psiphon SOCKS port", err)
		}
		h.outer = tr
		return tr, h, nil

	case "sstp":
		// MS-SSTP: the tunnel is PPP inside HTTPS, so the transport is the
		// SSTP connection itself and the Stack above it behaves exactly as it
		// does on WireGuard or MASQUE. Authentication, address assignment and
		// the crypto-binding all happen inside dialSSTP, so it either returns a
		// working link or an error that says which stage failed.
		// VPN Gate relays are busy public machines: a single attempt fails
		// often enough to be the normal case (measured in the field: TCP 443
		// timeout, then "disconnected during authentication", then
		// "disconnected during IPCP" on the same relay minutes apart, while
		// the next attempt connected). A terminal answer — bad password, bad
		// authenticator, cert — is not retried; a busy relay is.
		cli, err := sstpDialRetry(ctx, o.sstp, 3, log.Printf)
		if err != nil {
			return nil, nil, err
		}
		// The link's own MTU is 1400 including the PPP header, so the stack is
		// told the usable payload size.
		h.mtu = 1400 - 8
		h.sstp = cli
		// The stack above needs the address the server assigned; SSTP hands it
		// out over IPCP rather than minting it here, so it is copied into the
		// config the stack reads. IPv6 is left alone: VPN Gate does not offer it.
		if cli.conn.ourIP != nil {
			// A bare address: the config stores addresses without a prefix, and
			// the stack parses them with netip.ParseAddr, which refuses "a.b.c.d/32".
			h.sstpCfg = &Config{IPv4: cli.conn.ourIP.String()}
		}
		// The resolver is not opts.DNS here: the session's own IPCP handed us
		// one, and it is the only DNS that reaches outside from behind this
		// exit (measured: DoH :443 times out, this answers in 1-4 ms).
		if cli.conn.dns1 != nil {
			h.sstpDNS = append(h.sstpDNS, cli.conn.dns1.String())
		}
		if cli.conn.dns2 != nil {
			h.sstpDNS = append(h.sstpDNS, cli.conn.dns2.String())
		}
		if len(h.sstpDNS) > 0 {
			log.Printf("sstp: the server's resolver is %s (plain DNS through the tunnel)", strings.Join(h.sstpDNS, ", "))
		}
		return cli, h, nil

	case "lantern":
		// Deliberately no MASQUE session: Lantern reaches its own servers and
		// they are not Cloudflare edges. Building a WARP tunnel here would only
		// hold a CONNECT-IP slot that nothing uses (the same mistake the
		// psiphon branch had).
		if err := lanternAuth(ctx, o.lantern, o.lanternData, o.lanternAuth, log.Printf); err != nil {
			return nil, nil, err
		}
		lp := o.lanternPorts
		if lp.Socks == "" {
			lp.Socks = defaultLanternSocks
		}
		if lp.HTTP == "" {
			lp.HTTP = defaultLanternHTTP
		}
		p, err := launchLantern(ctx, o.lantern, o.lanternData, lp.Socks, lp.HTTP, log.Printf)
		if err != nil {
			return nil, nil, err
		}
		h.ps = p
		h.lantern = true
		return nil, h, nil

	case "psiphon-rev":
		if o.psiphon == "" {
			return nil, nil, fmt.Errorf("engine psiphon-rev needs -psiphon <path to a Psiphon client>")
		}
		tryDial := func() (*Transport, error) {
			tr, derr := dial(o.endpoint, o.h2, nil, o.upstream)
			if derr == nil || !errIsBadRequest(derr) {
				return tr, derr
			}
			// One edge refusing is routine (400 bursts happen); walk a few
			// before declaring the engine dead.
			seen := map[string]bool{o.endpoint: true}
			tried := 0
			for _, r := range pool() {
				if seen[r.IP] || tried >= 6 {
					continue
				}
				seen[r.IP] = true
				tried++
				log.Printf("carrier refused %s; trying %s", o.endpoint, r.IP)
				if tr2, e2 := dial(r.IP, o.h2, nil, o.upstream); e2 == nil {
					return tr2, nil
				}
			}
			return nil, derr
		}
		outer, err := tryDial()
		if err != nil {
			return nil, nil, err
		}
		h.outer = outer
		inner, err := newStack(outer, cfg, "1.1.1.1", o.mtu)
		if err != nil {
			h.close()
			return nil, nil, err
		}
		h.inner = inner
		ps, err := startPsiphonInTunnel(ctx, o.psiphon, o.region, inner, o.psiphonData, log.Printf)
		if err != nil {
			h.close()
			return nil, nil, err
		}
		h.ps = ps
		// Last gate: a listening SOCKS port means nothing if the client has
		// no tunnel (it accepts, then answers reply 1). Prove the path end to
		// end before calling the engine up.
		deadline := time.Now().Add(45 * time.Second)
		for {
			if p, ok := psiphonSelfTest(ps.socks); ok {
				log.Printf("psiphon-rev: end-to-end check ok (%s)", p)
				break
			}
			if !time.Now().Before(deadline) {
				h.close()
				return nil, nil, fmt.Errorf("engine psiphon-rev: the Psiphon client is running inside the " +
					"tunnel but cannot carry a request (no tunnel / peers unreachable through MASQUE) — " +
					"this engine needs the client to reach its own servers through the outer hop")
			}
			select {
			case err := <-ps.done:
				h.close()
				return nil, nil, fmt.Errorf("engine psiphon-rev: psiphon exited: %v — %s", err, psiphonDiagnosis(ps.logBuf.tail(8)))
			case <-time.After(2 * time.Second):
			}
		}
		return outer, h, nil
	}

	tr, err := dial(o.endpoint, o.h2, nil, o.upstream)
	if err != nil {
		return nil, nil, err
	}
	h.outer = tr
	return tr, h, nil
}
