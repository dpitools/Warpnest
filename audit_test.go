package main

import (
	"context"
	"errors"
	"flag"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"testing"
	"time"
)

func TestEngineContextSurvivesEstablishment(t *testing.T) {
	parent, cancel := context.WithCancel(context.Background())
	defer cancel()
	var live context.Context
	_, h, err := connectEngine(parent, 20*time.Millisecond, func(ctx context.Context) (ipTransport, *engineHandle, error) {
		live = ctx
		return nil, &engineHandle{}, nil
	})
	if err != nil {
		t.Fatal(err)
	}
	defer h.close()
	select {
	case <-live.Done():
		t.Fatal("successful connection canceled on return")
	case <-time.After(50 * time.Millisecond):
	}
	h.close()
	if live.Err() == nil {
		t.Fatal("closing engine did not cancel stream")
	}
}

func TestEngineEstablishmentTimeout(t *testing.T) {
	_, _, err := connectEngine(context.Background(), time.Millisecond, func(ctx context.Context) (ipTransport, *engineHandle, error) {
		<-ctx.Done()
		return nil, nil, ctx.Err()
	})
	if !errors.Is(err, context.Canceled) && !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("timeout: %v", err)
	}
}

func TestCLIProfileExplicitDefaults(t *testing.T) {
	fs := flag.NewFlagSet("test", flag.ContinueOnError)
	fs.Bool("h2", true, "")
	fs.Bool("full", true, "")
	fs.String("engine", "masque", "")
	fs.String("socks", "127.0.0.1:1080", "")
	if err := fs.Parse([]string{"-h2=false", "-full=false", "-engine=masque", "-socks=127.0.0.1:1080"}); err != nil {
		t.Fatal(err)
	}
	base := defaultOptions()
	base.UseH2, base.Full = false, false
	base.LanternAuth = "runtime-only"
	p := profile{Options: options{Engine: "sstp", Protocol: "warp", Socks: "127.0.0.1:9999", Endpoint: "saved.example", UseH2: true, Full: true, SSTPUser: "custom"}}
	got := applyCLIProfile(base, p, fs)
	if got.UseH2 || got.Full || got.Engine != "masque" || got.Protocol != "" || got.Socks != base.Socks || got.Endpoint != "saved.example" || got.SSTPUser != "custom" || got.LanternAuth != base.LanternAuth {
		t.Fatalf("bad profile precedence: %+v", got)
	}
}

func TestSOCKSRejectsUnsupportedAuthentication(t *testing.T) {
	a, b := net.Pipe()
	defer b.Close()
	_ = b.SetDeadline(time.Now().Add(time.Second))
	go handleSOCKS(context.Background(), a, hostDialer{})
	if _, err := b.Write([]byte{5, 1, 2}); err != nil {
		t.Fatal(err)
	}
	var reply [2]byte
	if _, err := io.ReadFull(b, reply[:]); err != nil {
		t.Fatal(err)
	}
	if reply != [2]byte{5, 255} {
		t.Fatalf("unsupported method accepted: %x", reply)
	}
}

func TestProxyStripsHopHeadersBothDirections(t *testing.T) {
	origin := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.Header.Get("X-Request-Hop") != "" {
			t.Error("request hop header forwarded")
		}
		w.Header().Set("Connection", "X-Response-Hop")
		w.Header().Set("X-Response-Hop", "private")
		w.Header().Set("X-End-To-End", "kept")
		_, _ = io.WriteString(w, "body")
	}))
	defer origin.Close()
	req := httptest.NewRequest("GET", origin.URL, nil)
	req.Header.Set("Connection", "X-Request-Hop")
	req.Header.Set("X-Request-Hop", "private")
	w := httptest.NewRecorder()
	(&httpProxy{d: hostDialer{}}).ServeHTTP(w, req)
	if w.Code != 200 || w.Body.String() != "body" || w.Header().Get("Connection") != "" || w.Header().Get("X-Response-Hop") != "" || w.Header().Get("X-End-To-End") != "kept" {
		t.Fatalf("bad response: %d %v %q", w.Code, w.Header(), w.Body.String())
	}
}

func TestListenRejectsNonLoopback(t *testing.T) {
	t.Setenv("WARPNEST_ALLOW_OPEN_PROXY", "")
	for _, addr := range []string{"192.0.2.1:1080", "example.com:1080", "0.0.0.0:1080", "[::]:1080"} {
		if checkListenAddr("test", addr) == nil {
			t.Errorf("accepted %s", addr)
		}
	}
	for _, addr := range []string{"127.0.0.1:0", "[::1]:0", "localhost:0"} {
		if err := checkListenAddr("test", addr); err != nil {
			t.Error(err)
		}
	}
}

func TestServeViaReportsBindFailure(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	defer cancel()
	busy, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer busy.Close()
	opts := defaultOptions()
	opts.Socks, opts.HTTP = busy.Addr().String(), "127.0.0.1:0"
	a := &app{}
	if a.serveVia(ctx, hostDialer{}, opts, "test") == nil {
		t.Fatal("port conflict reported as success")
	}
}

func TestStopWaitsAndClearsState(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	done := make(chan struct{})
	a := &app{running: true, cancel: cancel, runDone: done, errMsg: "old error", phase: "error"}
	go func() { <-ctx.Done(); close(done) }()
	a.stop()
	if a.running || a.errMsg != "" || a.phase != "idle" || a.runDone != nil {
		t.Fatalf("stale state: %v", a.status())
	}
}

func TestSSTPStartDoesNotRequireWARPDevice(t *testing.T) {
	ctx, cancel := context.WithCancel(context.Background())
	cancel()
	a := &app{}
	o := defaultOptions()
	o.Engine = "sstp"
	if err := a.start(ctx, o); err != nil {
		t.Fatalf("SSTP rejected without WARP: %v", err)
	}
	a.stop()
}

func TestUnsupportedCarriersFailBeforeConnecting(t *testing.T) {
	a := &app{}
	o := defaultOptions()
	o.Carrier = "psiphon"
	if err := a.start(context.Background(), o); err == nil {
		t.Fatal("unimplemented carrier silently accepted")
	}
	o = defaultOptions()
	o.Engine, o.Upstream = "wg", "http://127.0.0.1:9999"
	if err := a.start(context.Background(), o); err == nil {
		t.Fatal("WireGuard upstream silently ignored")
	}
}

func TestStackConfigUsesEngineLease(t *testing.T) {
	cfg := &Config{IPv4: "192.0.2.1", IPv6: "2001:db8::1", WGIPv4: "192.0.2.2", WGIPv6: "2001:db8::2"}
	h := &engineHandle{sstpCfg: &Config{IPv4: "192.0.2.3"}, sstpDNS: []string{"192.0.2.53"}}
	wg := stackConfig(cfg, h, "wg")
	ss := stackConfig(cfg, h, "sstp")
	if wg.IPv4 != cfg.WGIPv4 || wg.IPv6 != cfg.WGIPv6 || ss.IPv4 != h.sstpCfg.IPv4 || ss.IPv6 != "" || len(ss.PlainDNS) != 1 || cfg.IPv4 != "192.0.2.1" {
		t.Fatalf("incorrect engine addresses: wg=%+v sstp=%+v", wg, ss)
	}
}
