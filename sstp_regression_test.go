package main

import (
	"bytes"
	"crypto/sha256"
	"encoding/binary"
	"encoding/hex"
	"errors"
	"io"
	"net"
	"testing"
	"time"
)

// Fixed independently with Python's hashlib/hmac, using the RFC 2759/3079
// credentials and MS-SSTP's SHA-256 crypto-binding layout and PRF+.
func TestSSTPCryptoBindingVector(t *testing.T) {
	ntResponse := hx("82309ecd8d708b5ea08faa3981cd83544233114a3d85d6df")
	hlak := hlakFrom("clientPass", ntResponse)
	if got := hex.EncodeToString(hlak); got != "d5f0e9521e3ea9589645e86051c822268b7cdc149b993a1ba118cb153f56dccb" {
		t.Fatalf("HLAK uses incorrect MPPE keys: %s", got)
	}
	cmk := prfPlus(hlak, []byte("SSTP inner method derived CMK"), 32)
	if got := hex.EncodeToString(cmk); got != "150707e682b16f4ca9430560c562894afd10050db4182d35c3e9e06284445271" {
		t.Fatalf("incorrect compound MAC key: %s", got)
	}
	nonce := make([]byte, 32)
	for i := range nonce {
		nonce[i] = byte(i)
	}
	certHash := sha256.Sum256([]byte("test-certificate"))
	pkt, err := buildCryptoBindingPacket(nonce, hlak, 2, certHash[:])
	if err != nil {
		t.Fatal(err)
	}
	want := hx("10010070000400010003006800000002" +
		"000102030405060708090a0b0c0d0e0f101112131415161718191a1b1c1d1e1f" +
		"52e6a94793e2f34cfcf40646b31650cb9d72ebda7a063024c385a5cad3ef353e" +
		"947b819de86573caff973384dee52b360811a0a1ab03ff0ae3f0b62fdc9b17ea")
	if !bytes.Equal(pkt, want) {
		t.Fatalf("crypto-binding packet:\n got %x\nwant %x", pkt, want)
	}
}

func TestSSTPCryptoBindingRejectsInvalidInputs(t *testing.T) {
	for _, tc := range []struct {
		name             string
		nonce, key, cert []byte
		protocol         byte
	}{
		{"short nonce", make([]byte, 31), make([]byte, 32), make([]byte, 32), 2},
		{"short key", make([]byte, 32), make([]byte, 16), make([]byte, 32), 2},
		{"short certificate hash", make([]byte, 32), make([]byte, 32), make([]byte, 20), 2},
		{"unsupported hash", make([]byte, 32), make([]byte, 32), make([]byte, 32), 1},
	} {
		t.Run(tc.name, func(t *testing.T) {
			if _, err := buildCryptoBindingPacket(tc.nonce, tc.key, tc.protocol, tc.cert); err == nil {
				t.Fatal("invalid crypto-binding input accepted")
			}
		})
	}
}

func TestPPPControlLengths(t *testing.T) {
	for _, tc := range []struct {
		name string
		wire []byte
		ok   bool
		body []byte
	}{
		{"empty", nil, false, nil},
		{"length below header", []byte{1, 2, 0, 3}, false, nil},
		{"truncated", []byte{1, 2, 0, 6, 42}, false, nil},
		{"exact", []byte{1, 2, 0, 5, 42}, true, []byte{42}},
		{"padding", []byte{1, 2, 0, 5, 42, 99, 99}, true, []byte{42}},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, ok := parseCP(tc.wire)
			if ok != tc.ok || ok && !bytes.Equal(got.Body, tc.body) {
				t.Fatalf("parseCP(%x) = %+v, %v", tc.wire, got, ok)
			}
		})
	}
	pkt := cpPacket{Code: 1, ID: 2, Body: []byte{42}}.marshal()
	if binary.BigEndian.Uint16(pkt[2:4]) != uint16(len(pkt)) {
		t.Fatalf("PPP length excludes its control header: %x", pkt)
	}
}

func TestSSTPReadRetainsPartialFrame(t *testing.T) {
	for _, split := range []int{2, 6} {
		t.Run(string(rune('0'+split)), func(t *testing.T) {
			client, server := net.Pipe()
			defer client.Close()
			defer server.Close()
			c := &sstpConn{conn: client}
			wire := []byte{0x10, 0, 0, 8, 0xff, 3, 0, 0x21}
			resume := make(chan struct{})
			go func() {
				_, _ = server.Write(wire[:split])
				<-resume
				_, _ = server.Write(wire[split:])
			}()
			_, _, err := c.readPacketWithin(10 * time.Millisecond)
			if ne, ok := err.(net.Error); !ok || !ne.Timeout() {
				t.Fatalf("expected a partial-read timeout, got %v", err)
			}
			close(resume)
			msg, body, err := c.readPacketWithin(time.Second)
			if err != nil || msg != sstpData || !bytes.Equal(body, wire[4:]) {
				t.Fatalf("partial frame lost across timeout: msg=%d body=%x err=%v", msg, body, err)
			}
		})
	}
}

func TestSSTPRejectsTruncatedControlAttributes(t *testing.T) {
	client, server := net.Pipe()
	defer client.Close()
	defer server.Close()
	go func() { _, _ = server.Write([]byte{0x10, 1, 0, 8, 0, 2, 0, 1}) }()
	if _, _, err := (&sstpConn{conn: client}).readPacketWithin(time.Second); err == nil {
		t.Fatal("Call Connect Ack with a missing declared attribute accepted")
	}
}

func TestSSTPBindingPrecedesIPCP(t *testing.T) {
	client, server := net.Pipe()
	defer client.Close()
	defer server.Close()
	certHash := sha256.Sum256([]byte("test-certificate"))
	p := &pppNeg{
		c:    &sstpConn{conn: client, nonce: make([]byte, 32), certHash: certHash[:]},
		pass: "clientPass", user: "User", phase: phaseAuth,
		peerCh:  hx("21402324255e262a28295f2b3a337c7e"),
		authCh:  hx("5b5d7c7d7b3f2f3e3c2c602132262628"),
		lastNTR: hx("82309ecd8d708b5ea08faa3981cd83544233114a3d85d6df"),
		logf:    t.Logf,
	}
	done := make(chan struct{})
	go func() {
		defer close(done)
		p.handleCHAP(pppFrame(pppProtocolCHAP, chapSuccess, 0,
			[]byte("S=407A5589115FD0D6209F510FE9C04566932CDA56"))[4:])
	}()
	peer := &sstpConn{conn: server}
	msg, attrs, err := peer.readPacketWithin(time.Second)
	if err != nil || msg != sstpCallConned || len(attrs) != 104 {
		t.Fatalf("first packet after authentication must be crypto-binding: msg=%d len=%d err=%v", msg, len(attrs), err)
	}
	msg, payload, err := peer.readPacketWithin(time.Second)
	proto, _ := stripPPP(payload)
	if err != nil || msg != sstpData || proto != pppProtocolIPCP {
		t.Fatalf("IPCP did not follow the binding: msg=%d proto=%x err=%v", msg, proto, err)
	}
	select {
	case <-done:
	case <-time.After(time.Second):
		t.Fatal("authentication handler did not finish")
	}
}

func TestMPPEMalformedPacketDoesNotPanic(t *testing.T) {
	c := &rc4State{}
	c.SetKeys(bytes.Repeat([]byte{1}, 16), bytes.Repeat([]byte{1}, 16))
	if _, err := c.decrypt([]byte{0, 0xfd, 0x10, 0}); err == nil {
		t.Fatal("empty encrypted packet accepted")
	}
}

func TestSSTPCryptoBindingPublishedVector(t *testing.T) {
	// sstp-client's SHA-256 CMAC test vector, independent of our key derivation.
	nonce := hx("412b489aebd7ecc7d08966f26be7cd72b231a0e9210d7c91b308862b0344c435")
	cert := hx("7993ef314c493dace9f02d60e7e61c84b6690aafe9d7aeea92cbbe8ad599422d")
	key := hx("2a1bb40d55ab0f5ef32f06f2b3cc73c48fd3fac41d7a1315a19228d9024ca164")
	pkt, err := buildCryptoBindingPacket(nonce, key, 2, cert)
	if err != nil {
		t.Fatal(err)
	}
	want := hx("52a68efd8cffbf52770b8f0fe8ec73716583af6d611eb6d179b3b20840985449")
	if !bytes.Equal(pkt[len(pkt)-32:], want) {
		t.Fatalf("published compound MAC: got %x want %x", pkt[len(pkt)-32:], want)
	}
}

func TestPPPAcknowledgmentMustMatchRequest(t *testing.T) {
	for _, proto := range []uint16{pppProtocolLCP, pppProtocolIPCP} {
		t.Run(map[uint16]string{pppProtocolLCP: "LCP", pppProtocolIPCP: "IPCP"}[proto], func(t *testing.T) {
			body := []byte{optMRU, 4, 5, 120}
			p := &pppNeg{c: &sstpConn{}, phase: phaseLCP, lcpReqID: 7, ipcpReqID: 7}
			p.lcpSent = cpPacket{Code: codeConfigureRequest, ID: 7, Body: body}.marshal()
			p.ipcpSent = append([]byte(nil), p.lcpSent...)
			ack := cpPacket{Code: codeConfigureAck, ID: 7, Body: []byte{optMRU, 4, 5, 0}}.marshal()
			if proto == pppProtocolLCP {
				p.handleLCP(ack)
			} else {
				p.phase = phaseIPCP
				p.handleIPCP(ack)
			}
			if p.localOpen || p.ipcpLocal {
				t.Fatal("acknowledgment with altered options opened PPP")
			}
		})
	}
}

func TestIPCPNeedsUsableAddress(t *testing.T) {
	p := &pppNeg{c: &sstpConn{}, phase: phaseIPCP, ipcpLocal: true, ipcpRemote: true, reqIP: net.IPv4zero}
	p.maybeIPCPUp()
	if p.phase == phaseUp || p.c.fatal == nil {
		t.Fatal("IPCP reported a connected tunnel with address 0.0.0.0")
	}
}

func TestCHAPSuccessIdentifierMustMatchChallenge(t *testing.T) {
	p := &pppNeg{
		c: &sstpConn{}, phase: phaseAuth, user: "User", pass: "clientPass",
		peerCh:  hx("21402324255e262a28295f2b3a337c7e"),
		authCh:  hx("5b5d7c7d7b3f2f3e3c2c602132262628"),
		lastNTR: hx("82309ecd8d708b5ea08faa3981cd83544233114a3d85d6df"),
	}
	// No challenge with ID 99 was answered. It must not attempt a binding write.
	p.handleCHAP(cpPacket{Code: chapSuccess, ID: 99,
		Body: []byte("S=407A5589115FD0D6209F510FE9C04566932CDA56")}.marshal())
	if p.c.fatal != nil || p.phase != phaseAuth {
		t.Fatalf("stale CHAP Success affected negotiation: phase=%d err=%v", p.phase, p.c.fatal)
	}
}

func TestSSTPClosedTransportRejectsWrites(t *testing.T) {
	client, server := net.Pipe()
	defer server.Close()
	c := &sstpClient{conn: &sstpConn{conn: client}, closed: make(chan struct{}), outbound: make(chan []byte, 256)}
	_ = c.Close()
	for i := 0; i < 20; i++ {
		if _, err := c.WritePacket([]byte{0x45}); err == nil {
			t.Fatal("closed transport accepted a packet into its abandoned queue")
		}
	}
}

func TestSSTPRejectsOversizedDataFrame(t *testing.T) {
	c := &sstpConn{conn: &captureSSTPConn{}}
	if err := c.writeData(make([]byte, 4092)); err == nil {
		t.Fatal("oversized SSTP frame wrapped its 12-bit length field")
	}
}

type captureSSTPConn struct {
	bytes.Buffer
}

func (c *captureSSTPConn) Read([]byte) (int, error)         { return 0, io.EOF }
func (c *captureSSTPConn) Close() error                     { return nil }
func (c *captureSSTPConn) LocalAddr() net.Addr              { return &net.TCPAddr{} }
func (c *captureSSTPConn) RemoteAddr() net.Addr             { return &net.TCPAddr{} }
func (c *captureSSTPConn) SetDeadline(time.Time) error      { return nil }
func (c *captureSSTPConn) SetReadDeadline(time.Time) error  { return nil }
func (c *captureSSTPConn) SetWriteDeadline(time.Time) error { return nil }

func TestSSTPTerminationAfterConnect(t *testing.T) {
	for _, proto := range []uint16{pppProtocolLCP, pppProtocolIPCP} {
		t.Run(map[uint16]string{pppProtocolLCP: "LCP", pppProtocolIPCP: "IPCP"}[proto], func(t *testing.T) {
			wire := &captureSSTPConn{}
			c := &sstpClient{conn: &sstpConn{conn: wire}, closed: make(chan struct{})}
			c.handleLatePPP(proto, cpPacket{Code: codeTerminateRequest, ID: 42}.marshal())
			if err := c.healthy(); err == nil {
				t.Fatal("PPP termination left the tunnel healthy")
			}
			frame := wire.Bytes()
			if len(frame) < 12 || frame[8] != 6 || frame[9] != 42 {
				t.Fatalf("missing Terminate-Ack: %x", frame)
			}
		})
	}
}

func TestPPPSendErrorEndsNegotiation(t *testing.T) {
	client, server := net.Pipe()
	_ = client.Close()
	defer server.Close()
	p := &pppNeg{c: &sstpConn{conn: client}, logf: t.Logf}
	err := p.negotiate(time.Now().Add(time.Second))
	if !errors.Is(err, io.ErrClosedPipe) || p.c.fatal == nil {
		t.Fatalf("initial PPP write failure was discarded: fatal=%v returned=%v", p.c.fatal, err)
	}
}
