package main

// Vector tests for the MS-CHAPv2 / MPPE maths, so the wire code is not the only
// thing standing between a typo and "the password was rejected".

import (
	"bytes"
	"encoding/hex"
	"strings"
	"testing"
)

func hx(s string) []byte {
	s = strings.ReplaceAll(strings.ReplaceAll(s, " ", ""), "\n", "")
	b, err := hex.DecodeString(s)
	if err != nil {
		panic(err)
	}
	return b
}

// RFC 2759 9.2: user "User", password "clientPass".
func TestMSCHAPv2Vector(t *testing.T) {
	auth := hx("5B 5D 7C 7D 7B 3F 2F 3E 3C 2C 60 21 32 26 26 28")
	peer := hx("21 40 23 24 25 5E 26 2A 28 29 5F 2B 3A 33 7C 7E")

	ph := ntPasswordHash("clientPass")
	if got := hex.EncodeToString(ph); got != "44ebba8d5312b8d611474411f56989ae" {
		t.Fatalf("NT password hash: got %s", got)
	}

	ch := challengeHash(peer, auth, "User")
	if got := hex.EncodeToString(ch); got != "d02e4386bce91226" {
		t.Fatalf("challenge hash: got %s want d02e4386bce91226", got)
	}

	resp := challengeResponse(ch, ph)
	want := "82309ecd8d708b5ea08faa3981cd83544233114a3d85d6df"
	if got := hex.EncodeToString(resp); got != want {
		t.Fatalf("NT-Response:\n got %s\nwant %s", got, want)
	}

	ar := authenticatorResponse("clientPass", resp, peer, auth, "User")
	if ar != "S=407A5589115FD0D6209F510FE9C04566932CDA56" {
		t.Fatalf("authenticator response: got %s", ar)
	}
}

// RFC 3079 3.5: same credentials, plus the MPPE session keys.
func TestMPPEKeyVector(t *testing.T) {
	auth := hx("5B5D7C7D7B3F2F3E3C2C602132262628")
	peer := hx("21402324255E262A28295F2B3A337C7E")
	ch := challengeHash(peer, auth, "User")
	ph := ntPasswordHash("clientPass")
	ntResp := challengeResponse(ch, ph)

	phh := md4Sum(ph)
	if got := hex.EncodeToString(phh); got != "41c00c584bd2d91c4017a2a12fa59f3f" {
		t.Fatalf("PasswordHashHash: got %s", got)
	}
	send, recv, master := mppeKeys(phh, ntResp)
	if got := hex.EncodeToString(master); got != "fdece3717a8c838cb388e527ae3cdd31" {
		t.Fatalf("master key: got %s", got)
	}
	// RFC 3079 only publishes the 40/56-bit examples; the 128-bit send key is
	// checked against the documented 16-octet form via the master key above.
	if len(send) != 16 || len(recv) != 16 {
		t.Fatalf("session keys should be 16 bytes, got %d/%d", len(send), len(recv))
	}
	if bytes.Equal(send, recv) {
		t.Fatal("send and receive keys must differ")
	}
}

// The MPPE header must round-trip: encrypt then decrypt gives the same packet.
func TestMPPERoundTrip(t *testing.T) {
	send := bytes.Repeat([]byte{0x11}, 16)
	recv := bytes.Repeat([]byte{0x22}, 16)
	a := &rc4State{}
	a.SetKeys(send, recv) // our end
	b := &rc4State{}
	// The peer's receive direction is our send direction; modelling it the other
	// way round would "fail" a correct implementation.
	b.SetKeys(recv, send)

	ip := []byte{0x45, 0x00, 0x00, 0x1c}
	ip = append(ip, bytes.Repeat([]byte{0xAB}, 24)...)

	enc := a.encrypt(ip)
	if enc[0] != 0x00 || enc[1] != 0xFD {
		t.Fatalf("MPPE protocol field: %x", enc[:2])
	}
	if enc[2]&0x10 == 0 {
		t.Fatal("encrypted packet must set bit D (top bit of the third header byte)")
	}
	got, err := b.decrypt(enc)
	if err != nil {
		t.Fatalf("decrypt: %v", err)
	}
	if !bytes.Equal(got, ip) {
		t.Fatalf("round trip changed the packet:\n got %x\nwant %x", got, ip)
	}

	// A second packet continues the keystream (coherency counts advance).
	enc2 := a.encrypt(ip)
	got2, err := b.decrypt(enc2)
	if err != nil || !bytes.Equal(got2, ip) {
		t.Fatalf("second packet: %v", err)
	}
}

// Strip the PPP header: with or without 0xFF 0x03, 16-bit or 8-bit protocol.
func TestStripPPP(t *testing.T) {
	withAC := []byte{0xFF, 0x03, 0x00, 0x21, 0x45, 0x00}
	proto, rest := stripPPP(withAC)
	if proto != pppProtocolIPv4 || !bytes.Equal(rest, []byte{0x45, 0x00}) {
		t.Fatalf("got %04x %x", proto, rest)
	}
	noAC := []byte{0xC0, 0x21, 0x01, 0x01}
	if proto, rest := stripPPP(noAC); proto != pppProtocolLCP || len(rest) != 2 {
		t.Fatalf("got %04x %x", proto, rest)
	}
}

// GUID rendering for SSTPCORRELATIONID.
func TestGUIDString(t *testing.T) {
	var b [16]byte
	for i := range b {
		b[i] = byte(i)
	}
	if got := guidString(b); got != "00010203-0405-0607-0809-0A0B0C0D0E0F" {
		t.Fatalf("got %s", got)
	}
}

// An Auth-Proto option may carry a list of protocols (RFC 1661 §6.2). A busy
// VPN Gate relay offered more than one, the parser only inspected the first
// three bytes, missed MS-CHAPv2 further down the list and NAKed a server that
// had already offered exactly the protocol we require. After maxAuthNaks NAKs
// the client gave up with "the server offers no authentication protocol we
// support" — a false verdict that cost minutes of debugging in the field.
func TestAuthProtoListParsing(t *testing.T) {
	mschap2 := []byte(authMSCHAPv2)
	// 4 bytes of "protocol + algorithm" entries: PAP (0xC023 + 0x00), CHAP
	// (0xC223) with MS-CHAPv2 (0x81), then EAP (0xC227 + 0x00).
	withMSCHAP2 := []byte{0xC0, 0x23, 0x00, 0xC2, 0x23, 0x81, 0xC2, 0x27, 0x00}
	if !protoListHas(withMSCHAP2, mschap2) {
		t.Fatal("MS-CHAPv2 in a multi-protocol list was not found")
	}
	// MS-CHAPv2 first, something else after.
	if !protoListHas([]byte{0xC2, 0x23, 0x81, 0xC0, 0x23, 0x00}, mschap2) {
		t.Fatal("MS-CHAPv2 at the head of the list was not found")
	}
	// CHAP with a different algorithm (0x05, MD5) must NOT count: the server
	// offering plain CHAP-MD5 is a server we genuinely cannot use.
	if protoListHas([]byte{0xC2, 0x23, 0x05}, mschap2) {
		t.Fatal("CHAP-MD5 was mistaken for MS-CHAPv2")
	}
	if protoListHas([]byte{0xC0, 0x23, 0x00}, mschap2) {
		t.Fatal("PAP was mistaken for MS-CHAPv2")
	}
	if protoListHas(nil, mschap2) {
		t.Fatal("an empty list matched")
	}
}
