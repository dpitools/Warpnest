package main

// MS-SSTP client: PPP inside HTTP/1.1-over-TLS, with MS-CHAPv2 authentication.
// TLS encrypts the link; MPPE key material binds the login to the TLS session.
//
// Bring-up order, and why it is this order:
//
//	TLS to host:443        server certificate checked like any HTTPS host
//	SSTP Call Connect      Call Connect Request -> Ack (carries the binding nonce)
//	PPP LCP                MRU, ACCM, magic; echo/reply for keepalive
//	PPP CHAP (MS-CHAPv2)   RFC 2759: MD4, DES, SHA-1
//	SSTP Call Connected    crypto-binding, computed from the MPPE keys
//	PPP IPCP               our address, DNS, and the peer's address
//
// From then on every packet is [SSTP data header][PPP][IP], encrypted by TLS.

import (
	"bytes"
	"context"
	"crypto/des" //nolint:staticcheck // MS-CHAPv2 requires single DES; there is no alternative
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha1"
	"crypto/sha256"
	"crypto/tls"
	"crypto/x509"
	"encoding/binary"
	"encoding/csv"
	"errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"os"
	"sort"
	"strconv"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"golang.org/x/crypto/md4"
)

// ---------------------------------------------------------------- MS-CHAPv2

// ntPasswordHash is NtPasswordHash: MD4 over the UTF-16LE password (RFC 2759 8.3).
func ntPasswordHash(password string) []byte {
	u := utf16le(password)
	h := md4.New()
	h.Write(u)
	return h.Sum(nil)
}

// md4Sum is HashNtPasswordHash: the second MD4, used as the MPPE key basis.
func md4Sum(b []byte) []byte {
	h := md4.New()
	h.Write(b)
	return h.Sum(nil)
}

func utf16le(s string) []byte {
	rs := []rune(s)
	out := make([]byte, 0, len(rs)*2)
	for _, r := range rs {
		if r > 0xFFFF {
			// surrogate pair
			r -= 0x10000
			hi := 0xD800 + (r >> 10)
			lo := 0xDC00 + (r & 0x3FF)
			out = append(out, byte(hi), byte(hi>>8), byte(lo), byte(lo>>8))
			continue
		}
		out = append(out, byte(r), byte(r>>8))
	}
	return out
}

// challengeHash is ChallengeHash: the 8-byte challenge actually used, SHA1(peer |
// auth | username) truncated (RFC 2759 8.2).
func challengeHash(peerChallenge, authChallenge []byte, userName string) []byte {
	// MS-CHAPv2 hashes the account name without its optional Windows domain.
	if i := strings.LastIndexByte(userName, '\\'); i >= 0 {
		userName = userName[i+1:]
	}
	h := sha1.New()
	h.Write(peerChallenge)
	h.Write(authChallenge)
	h.Write([]byte(userName))
	return h.Sum(nil)[:8]
}

// desParity fixes the odd-parity bits of a 7-byte key expanded to 8.
func desParity(k []byte) []byte {
	out := make([]byte, 8)
	out[0] = k[0] & 0xFE
	bits := func(b byte, n int) byte { return b >> uint(n) }
	out[1] = ((k[0] << 7) | bits(k[1], 1)) & 0xFE
	out[2] = ((k[1] << 6) | bits(k[2], 2)) & 0xFE
	out[3] = ((k[2] << 5) | bits(k[3], 3)) & 0xFE
	out[4] = ((k[3] << 4) | bits(k[4], 4)) & 0xFE
	out[5] = ((k[4] << 3) | bits(k[5], 5)) & 0xFE
	out[6] = ((k[5] << 2) | bits(k[6], 6)) & 0xFE
	out[7] = (k[6] << 1) & 0xFE
	// odd parity
	for i := range out {
		b := out[i] >> 1
		p := byte(1)
		for j := 0; j < 7; j++ {
			p ^= (b >> uint(j)) & 1
		}
		out[i] |= p
	}
	return out
}

// challengeResponse is ChallengeResponse: three single-DES blocks over the
// zero-padded 21-byte password hash (RFC 2759 8.5/8.6).
func challengeResponse(challenge, passwordHash []byte) []byte {
	z := make([]byte, 21)
	copy(z, passwordHash)
	out := make([]byte, 24)
	for i := 0; i < 3; i++ {
		key := desParity(z[i*7 : i*7+7])
		block, err := des.NewCipher(key)
		if err != nil {
			return nil
		}
		block.Encrypt(out[i*8:i*8+8], challenge)
	}
	return out
}

var (
	magic1 = []byte("Magic server to client signing constant")
	magic2 = []byte("Pad to make it do more than one iteration")
)

// authenticatorResponse builds the "S=..." string the server sends back so the
// client can prove the server knows the password too (RFC 2759 8.7).
func authenticatorResponse(password string, ntResponse, peerChallenge, authChallenge []byte, userName string) string {
	ph := ntPasswordHash(password)
	hh := md4.New()
	hh.Write(ph)
	phh := hh.Sum(nil)

	d := sha1.New()
	d.Write(phh)
	d.Write(ntResponse)
	d.Write(magic1)
	digest := d.Sum(nil)

	ch := challengeHash(peerChallenge, authChallenge, userName)

	f := sha1.New()
	f.Write(digest)
	f.Write(ch)
	f.Write(magic2)
	sum := f.Sum(nil)
	return fmt.Sprintf("S=%X", sum)
}

// mppeStartKeys derives the asymmetric MPPE start keys used by SSTP's HLAK.
func mppeStartKeys(passwordHashHash, ntResponse []byte) (send, recv []byte, master []byte) {
	pad1 := make([]byte, 40)
	pad2 := bytes.Repeat([]byte{0xF2}, 40)
	magicKey := []byte("This is the MPPE Master Key")
	// "On the client side, this is the send key; on the server side, it is the
	// receive key."  For a client: send uses Magic2, receive uses Magic3.
	sendMagic := []byte("On the client side, this is the send key; on the server side, it is the receive key.")
	recvMagic := []byte("On the client side, this is the receive key; on the server side, it is the send key.")

	m := sha1.New()
	m.Write(passwordHashHash)
	m.Write(ntResponse)
	m.Write(magicKey)
	master = m.Sum(nil)[:16]

	derive := func(magic []byte) []byte {
		h := sha1.New()
		h.Write(master)
		h.Write(pad1)
		h.Write(magic)
		h.Write(pad2)
		return h.Sum(nil)[:16]
	}
	return derive(sendMagic), derive(recvMagic), master
}

func mppeKeys(passwordHashHash, ntResponse []byte) (send, recv []byte, master []byte) {
	sendMaster, recvMaster, master := mppeStartKeys(passwordHashHash, ntResponse)
	pad1 := make([]byte, 40)
	pad2 := bytes.Repeat([]byte{0xF2}, 40)
	newKey := func(k []byte) []byte {
		h := sha1.New()
		h.Write(k)
		h.Write(pad1)
		h.Write(k)
		h.Write(pad2)
		return h.Sum(nil)[:16]
	}
	return newKey(sendMaster), newKey(recvMaster), master
}

// ------------------------------------------------------------------- PPP

const (
	pppProtocolIPv4  = 0x0021
	pppProtocolLCP   = 0xC021
	pppProtocolCHAP  = 0xC223
	pppProtocolCCP   = 0x80FD
	pppProtocolIPCP  = 0x8021
	lcpEchoReq       = 9
	lcpEchoRep       = 10
	lcpTerminateReq  = 5
	lcpProtocolRejct = 8
)

// pppLen expands the PPP length field: 16-bit, or the 12-bit form when bit 0 is
// clear (RFC 1661 A.2).
func pppLen(b []byte) int {
	if b[0]&1 == 1 {
		if len(b) < 2 {
			return 0
		}
		return int(b[0])<<8 | int(b[1])
	}
	if len(b) < 2 {
		return 0
	}
	return int(b[0])<<4 | int(b[1]>>4)
}

// pppFrame builds one PPP control packet the way SSTP carries PPP:
//
//	FF 03 | protocol (2) | code | id | length(2) | data
//
// There is no 16-bit length in front of the protocol field — that belongs to
// other PPP framings. An earlier version inserted one, so the server read
// "protocol 0x0014" and dropped the call with a Call Disconnect.
func pppFrame(proto uint16, code, id byte, body []byte) []byte {
	out := make([]byte, 0, 8+len(body))
	out = append(out, 0xFF, 0x03, byte(proto>>8), byte(proto))
	// The length field counts the whole packet: code + identifier + length + data.
	n := 4 + len(body)
	out = append(out, code, id, byte(n>>8), byte(n))
	return append(out, body...)
}

// ------------------------------------------------------------------ SSTP

const (
	// sstpURIGUID is the fixed request URI component from MS-SSTP.
	sstpURIGUID    = "BA195980-CD49-458b-9E23-C84EE0ADCD75"
	sstpVersion    = 0x10
	sstpCallConnct = 0x0001
	sstpData       = 0x0000 // internal marker; distinct from every control message
)

// sstpConn is the control/data channel. Data packets are the only thing that
// flows after the handshake, so the reader hands them to the PPP machine and
// keeps the lock for the write side (HTTP/1.1 over TLS is one ordered stream; we
// never write two SSTP packets concurrently).
type sstpConn struct {
	conn    net.Conn // the TLS connection after its handshake completes
	readBuf []byte   // retain an incomplete frame across PPP restart timeouts

	wmu    sync.Mutex
	ctrlID byte

	// the crypto-binding nonce from the server's Call Connect Ack, and the
	// server's certificate DER, which the crypto-binding hashes
	nonce       []byte
	certDER     []byte
	certHash    []byte
	bindingSent bool

	// fatal records why the PPP machine gave up, and peerTerminated records that
	// the server sent an LCP Terminate-Request.
	fatal          error
	peerTerminated bool

	// negotiated by IPCP
	ourIP, peerIP net.IP
	dns1, dns2    net.IP
	mtu           int
}

func (c *sstpConn) writeRaw(b []byte) error {
	c.wmu.Lock()
	defer c.wmu.Unlock()
	_ = c.conn.SetWriteDeadline(time.Now().Add(20 * time.Second))
	_, err := c.conn.Write(b)
	return err
}

// writeCtrl sends one SSTP control packet:
//
//	Version(0x10) | R(7 bits) C=1 | Length(12 bits, whole packet)
//	MessageType(2) | NumAttributes(2) | attributes...
func (c *sstpConn) writeCtrl(msg uint16, attrs [][]byte) error {
	total := 8
	for _, a := range attrs {
		total += len(a)
	}
	if total > 4095 {
		return fmt.Errorf("sstp: control packet exceeds the 4095-byte frame limit: %d", total)
	}
	pkt := make([]byte, 8, total)
	pkt[0] = sstpVersion
	pkt[1] = 0x01 // C = 1: control packet
	pkt[2] = byte(total >> 8 & 0x0F)
	pkt[3] = byte(total)
	pkt[4] = byte(msg >> 8)
	pkt[5] = byte(msg)
	pkt[6] = byte(len(attrs) >> 8)
	pkt[7] = byte(len(attrs))
	for _, a := range attrs {
		pkt = append(pkt, a...)
	}
	return c.writeRaw(pkt)
}

// attr builds one control attribute: Reserved(1) | ID(1) | Length(12, incl.
// header) | value.
func attr(id byte, value []byte) []byte {
	n := 4 + len(value)
	out := make([]byte, 4, n)
	out[1] = id
	out[2] = byte(n >> 8 & 0x0F)
	out[3] = byte(n)
	return append(out, value...)
}

// writeData sends one SSTP data packet: the 4-byte header (C=0) followed by the
// PPP frame. Unlike control packets there is no 16-bit length field.
func (c *sstpConn) writeData(ppp []byte) error {
	n := 4 + len(ppp)
	if n > 4095 {
		return fmt.Errorf("sstp: data packet exceeds the 4095-byte frame limit: %d", n)
	}
	pkt := make([]byte, 4, n)
	pkt[0] = sstpVersion
	pkt[1] = 0x00 // C = 0: data packet
	pkt[2] = byte(n >> 8 & 0x0F)
	pkt[3] = byte(n)
	return c.writeRaw(append(pkt, ppp...))
}

// readPacket returns the next control message type (0 for data) and its payload.
// For data packets the payload is the PPP frame.
func (c *sstpConn) readPacket() (msg uint16, payload []byte, err error) {
	return c.readPacketWithin(90 * time.Second)
}

// readPacketWithin reads the next packet, giving up after d. PPP's Restart timer
// needs a deadline shorter than the link's, so that a lost Configure-Request can
// be retransmitted instead of stalling until the server drops the call.
func (c *sstpConn) readPacketWithin(d time.Duration) (msg uint16, payload []byte, err error) {
	_ = c.conn.SetReadDeadline(time.Now().Add(d))
	readTo := func(size int) error {
		if len(c.readBuf) >= size {
			return nil
		}
		missing := make([]byte, size-len(c.readBuf))
		n, err := io.ReadFull(c.conn, missing)
		c.readBuf = append(c.readBuf, missing[:n]...)
		return err
	}
	if err := readTo(4); err != nil {
		return 0, nil, err
	}
	hdr := c.readBuf[:4]
	if hdr[0] != sstpVersion {
		return 0, nil, fmt.Errorf("sstp: unexpected version byte %#02x — the stream is out of sync", hdr[0])
	}
	control := hdr[1]&0x01 != 0
	total := int(hdr[2]&0x0F)<<8 | int(hdr[3])
	if total < 4 || total > 4095 {
		return 0, nil, fmt.Errorf("sstp: bad packet length %d", total)
	}
	if err := readTo(total); err != nil {
		return 0, nil, err
	}
	body := c.readBuf[4:total]
	c.readBuf = nil
	if !control {
		return sstpData, body, nil
	}
	if len(body) < 4 {
		return 0, nil, errors.New("sstp: short control message")
	}
	msg = uint16(body[0])<<8 | uint16(body[1])
	nattr := int(body[2])<<8 | int(body[3])
	rest := body[4:]
	for i := 0; i < nattr; i++ {
		if len(rest) < 4 {
			return 0, nil, errors.New("sstp: truncated control attribute")
		}
		n := int(rest[2]&0x0F)<<8 | int(rest[3])
		if n < 4 || n > len(rest) {
			return 0, nil, errors.New("sstp: invalid control attribute length")
		}
		rest = rest[n:]
	}
	if len(rest) != 0 {
		return 0, nil, errors.New("sstp: trailing control attribute data")
	}
	return msg, body[4:], nil
}

// readHTTPStatus reads exactly the response header and nothing more.
func readHTTPStatus(r io.Reader) (int, string, error) {
	buf := make([]byte, 0, 1024)
	one := make([]byte, 1)
	for {
		if _, err := io.ReadFull(r, one); err != nil {
			return 0, string(buf), err
		}
		buf = append(buf, one[0])
		if len(buf) >= 4 && string(buf[len(buf)-4:]) == "\r\n\r\n" {
			break
		}
		if len(buf) > 8192 {
			return 0, "", errors.New("HTTP header too long")
		}
	}
	lines := strings.Split(string(buf), "\r\n")
	parts := strings.Fields(lines[0])
	if len(parts) < 2 {
		return 0, string(buf), fmt.Errorf("malformed status line %q", lines[0])
	}
	n, err := strconv.Atoi(parts[1])
	if err != nil {
		return 0, string(buf), fmt.Errorf("malformed status %q", parts[1])
	}
	return n, strings.Join(lines[1:], "\r\n"), nil
}

func headerHint(h string) string {
	for _, l := range strings.Split(h, "\r\n") {
		if strings.HasPrefix(strings.ToLower(l), "www-authenticate") ||
			strings.HasPrefix(strings.ToLower(l), "server:") {
			return " — " + strings.TrimSpace(l)
		}
	}
	return ""
}

func checkCertNames(c *x509.Certificate, host string) error {
	if err := c.VerifyHostname(host); err != nil {
		return fmt.Errorf("sstp: the server's certificate is not valid for %s: %w", host, err)
	}
	return nil
}

// guidString renders 16 bytes as the {8-4-4-4-12} GUID form SSTP expects.
func guidString(b [16]byte) string {
	return fmt.Sprintf("%X-%X-%X-%X-%X", b[0:4], b[4:6], b[6:8], b[8:10], b[10:16])
}

// readLoop turns the SSTP byte stream into IP packets for the Stack.
func (c *sstpClient) readLoop() {
	defer c.Close()
	for {
		msg, payload, err := c.conn.readPacket()
		if err != nil {
			c.fail(fmt.Errorf("sstp: read: %w", err))
			return
		}
		c.lastRecv.Store(time.Now().UnixNano())
		switch msg {
		case sstpData:
			proto, body := stripPPP(payload)
			var ip []byte
			switch {
			case proto == pppProtocolIPv4:
				// Plain PPP: the payload is the IP packet itself. This is the
				// normal case, because MPPE is not negotiated on this link.
				ip = body
			case proto == 0x00FD:
				var derr error
				ip, derr = c.cc.decrypt(append([]byte{0, 0xFD}, body...))
				if derr != nil {
					continue
				}
			case proto == pppProtocolLCP || proto == pppProtocolCHAP || proto == pppProtocolIPCP:
				// Late control packets: answer LCP Echo Requests so the server
				// does not decide the link is dead.
				c.handleLatePPP(proto, body)
				continue
			default:
				continue
			}
			c.rx.Add(int64(len(ip)))
			select {
			case c.inbound <- ip:
			case <-c.closed:
				return
			default:
				// drop rather than block the whole link
			}
		case sstpEchoReq: // Echo Request -> Echo Response
			_ = c.conn.writeCtrl(sstpEchoResp, nil)
		case sstpCallDisc:
			c.fail(errors.New("sstp: the server disconnected the call"))
			return
		case sstpCallAbort:
			c.fail(errors.New("sstp: the server aborted the call"))
			return
		}
	}
}

// writeLoop encrypts outbound IP packets into SSTP data packets.
func (c *sstpClient) writeLoop() {
	defer c.Close()
	for {
		select {
		case p := <-c.outbound:
			var body []byte
			if c.cc.hasKeysNow() {
				body = c.cc.encrypt(p)
			} else {
				body = append([]byte{0xFF, 0x03, 0x00, 0x21}, p...)
			}
			if err := c.conn.writeData(body); err != nil {
				c.fail(fmt.Errorf("sstp: write: %w", err))
				return
			}
			c.tx.Add(int64(len(p)))
		case <-c.closed:
			return
		}
	}
}

// ------------------------------------------------------- SSTP message types

const (
	sstpCallReq    = 0x0001 // SSTP_MSG_CALL_CONNECT_REQUEST
	sstpCallAck    = 0x0002 // SSTP_MSG_CALL_CONNECT_ACK
	sstpCallNak    = 0x0003 // SSTP_MSG_CALL_CONNECT_NAK
	sstpCallConned = 0x0004 // SSTP_MSG_CALL_CONNECTED
	sstpCallAbort  = 0x0005 // SSTP_MSG_CALL_ABORT
	sstpCallDisc   = 0x0006 // SSTP_MSG_CALL_DISCONNECT
	sstpCallDiscA  = 0x0007 // SSTP_MSG_CALL_DISCONNECT_ACK
	sstpEchoReq    = 0x0008 // SSTP_MSG_ECHO_REQUEST
	sstpEchoResp   = 0x0009 // SSTP_MSG_ECHO_RESPONSE

	sstpAttrNoError    = 0x00
	sstpAttrProtoID    = 0x01
	sstpAttrStatusInfo = 0x02
	sstpAttrCryptoBind = 0x03
	sstpAttrCryptoReq  = 0x04
)

// sstpAttr is one parsed control attribute.
type sstpAttr struct {
	ID    byte
	Value []byte
}

// parseAttrs walks the attribute list of a control message.
func parseAttrs(body []byte) []sstpAttr {
	var out []sstpAttr
	for len(body) >= 4 {
		n := int(body[2]&0x0F)<<8 | int(body[3])
		if n < 4 || n > len(body) {
			break
		}
		out = append(out, sstpAttr{ID: body[1], Value: body[4:n]})
		body = body[n:]
	}
	return out
}

// nonceFromAttrs pulls the 32-byte challenge out of a Crypto-Binding Request.
func nonceFromAttrs(_ []byte, attrs []sstpAttr) []byte {
	for _, a := range attrs {
		if a.ID != sstpAttrCryptoReq && a.ID != sstpAttrCryptoBind {
			continue
		}
		// Reserved(3) | HashProtocol(1) | Nonce(32) | ...
		if len(a.Value) >= 36 {
			return append([]byte(nil), a.Value[4:36]...)
		}
	}
	return nil
}

// statusText explains a Status Info attribute in words rather than in numbers.
func statusText(attrs []sstpAttr) string {
	for _, a := range attrs {
		if a.ID != sstpAttrStatusInfo || len(a.Value) < 8 {
			continue
		}
		code := int(a.Value[4])<<24 | int(a.Value[5])<<16 | int(a.Value[6])<<8 | int(a.Value[7])
		bad := a.Value[3]
		switch code {
		case 0x0000000A:
			return fmt.Sprintf("a mandatory attribute (id %d) was missing", bad)
		case 0x0000000B:
			return fmt.Sprintf("attribute id %d is not understood", bad)
		case 0x0000000C:
			return fmt.Sprintf("attribute id %d has a bad value", bad)
		default:
			return fmt.Sprintf("status 0x%08X for attribute id %d", code, bad)
		}
	}
	return "no status given"
}

// prfPlus derives the SHA-256 compound MAC key with MS-SSTP's PRF+.
func prfPlus(key, seed []byte, n int) []byte {
	var out []byte
	var prev []byte
	length := []byte{byte(n), byte(n >> 8)}
	var counter byte
	for len(out) < n {
		counter++
		h := hmac.New(sha256.New, key)
		h.Write(prev)
		h.Write(seed)
		h.Write(length)
		h.Write([]byte{counter})
		prev = h.Sum(nil)
		out = append(out, prev...)
	}
	return out[:n]
}

// ------------------------------------------------------------ PPP machine

// pppPhase is how far the link has come: LCP, then MS-CHAPv2, then IPCP.
type pppPhase int

const (
	phaseLCP pppPhase = iota
	phaseAuth
	phaseIPCP
	phaseUp
)

// pppNeg drives LCP -> MS-CHAPv2 -> IPCP. It runs strictly before any IP packet
// is carried, because the server challenges for authentication only after both
// sides have agreed on LCP and assigns our address only after the CHAP success.
type pppNeg struct {
	c    *sstpConn
	cfg  sstpConfig
	logf func(string, ...any)
	user string
	pass string

	magic  uint32
	reqID  byte
	reqMRU uint16
	useMRU bool
	useMag bool

	lcpReqID    byte
	lcpSent     []byte
	localOpen   bool
	remoteOpen  bool
	peerNeedsAu bool

	ipcpReqID  byte
	ipcpSent   []byte
	ipcpLocal  bool
	ipcpRemote bool

	reqIP   net.IP
	reqDNS1 net.IP
	reqDNS2 net.IP
	peerIP  net.IP

	phase    pppPhase
	hlak     []byte
	lastNTR  []byte
	chapID   byte
	peerCh   []byte
	authCh   []byte
	authNaks int
}

func (p *pppNeg) send(frame []byte) error {
	if sstpDebug() {
		proto, _ := stripPPP(frame)
		if proto == pppProtocolCHAP {
			p.logf("sstp>> MS-CHAPv2 response (authentication data redacted)")
		} else {
			p.logf("sstp>> ppp % x", frame[:min(len(frame), 40)])
		}
	}
	err := p.c.writeData(frame)
	if err != nil && p.c.fatal == nil {
		p.c.fatal = fmt.Errorf("sstp: sending PPP during %s: %w", p.stageName(), err)
	}
	return err
}

// cpPacket is one PPP control packet: code, identifier, and body.
type cpPacket struct {
	Code byte
	ID   byte
	Body []byte
}

const (
	codeConfigureRequest = 1
	codeConfigureAck     = 2
	codeConfigureNak     = 3
	codeConfigureReject  = 4
	codeTerminateRequest = 5
	codeEchoRequest      = 9
	codeEchoReply        = 10

	optMRU        = 1
	optACCM       = 2
	optAuthProto  = 3
	optMagic      = 5
	optPFC        = 7
	optACFC       = 8
	optIPAddress  = 3
	optPrimaryNS  = 129
	optSecondayNS = 131

	chapChallenge = 1
	chapResponse  = 2
	chapSuccess   = 3
	chapFailure   = 4

	// authMSCHAPv2 is CHAP with algorithm 0x81: MS-CHAPv2 (RFC 2759).
	authMSCHAPv2 = "\xc2\x23\x81"
)

func (c cpPacket) marshal() []byte {
	out := make([]byte, 4, 4+len(c.Body))
	out[0], out[1] = c.Code, c.ID
	binary.BigEndian.PutUint16(out[2:4], uint16(4+len(c.Body)))
	return append(out, c.Body...)
}

// parseCP splits a PPP control payload into code, identifier and body.
func parseCP(b []byte) (cpPacket, bool) {
	if len(b) < 4 {
		return cpPacket{}, false
	}
	n := int(b[2])<<8 | int(b[3])
	if n < 4 || n > len(b) {
		return cpPacket{}, false
	}
	return cpPacket{Code: b[0], ID: b[1], Body: b[4:n]}, true
}

// marshalOptions serialises a list of (type, value) pairs.
func marshalOptions(opts []byte) []byte { return opts }

// splitOptions splits an option list into individual options.
func splitOptions(b []byte) [][]byte {
	var out [][]byte
	for len(b) >= 2 {
		n := int(b[1])
		if n < 2 || n > len(b) {
			return nil
		}
		out = append(out, b[:n])
		b = b[n:]
	}
	if len(b) != 0 {
		return nil
	}
	return out
}

func (p *pppNeg) negotiate(deadline time.Time) error {
	var raw [4]byte
	_, _ = rand.Read(raw[:])
	p.magic = uint32(raw[0])<<24 | uint32(raw[1])<<16 | uint32(raw[2])<<8 | uint32(raw[3])
	p.reqID = 0
	p.reqMRU = 1400
	// Only the MRU is proposed. SoftEther's server, which is what VPN Gate runs,
	// ignores a Magic Number proposal: it acknowledges the first request and then
	// never answers again, and eventually drops the call. Proposing the MRU alone
	// converges immediately, and the Magic Number is optional (RFC 1661 6.4).
	p.useMRU, p.useMag = true, false

	p.phase = phaseLCP
	p.sendLCPConfigReq()

	retries := 0
	for {
		if p.c.fatal != nil {
			return p.c.fatal
		}
		if time.Now().After(deadline) {
			return fmt.Errorf("sstp: PPP negotiation timed out during %s", p.stageName())
		}
		msg, payload, err := p.c.readPacketWithin(1500 * time.Millisecond)
		if err != nil {
			var ne net.Error
			if errors.As(err, &ne) && ne.Timeout() {
				// The Restart timer: an unanswered Configure-Request has to be
				// sent again. Servers drop the call if the link never completes,
				// and the first request can be lost if it arrives before the
				// server has opened its own side of LCP.
				retries++
				if retries > 8 {
					return fmt.Errorf("sstp: no answer from the server during %s", p.stageName())
				}
				p.resend()
				continue
			}
			return fmt.Errorf("sstp: PPP read: %w", err)
		}
		retries = 0
		switch msg {
		case sstpData:
			proto, body := stripPPP(payload)
			if sstpDebug() {
				p.logf("sstp<< ppp proto=%04x % x", proto, body[:min(len(body), 40)])
			}
			switch proto {
			case pppProtocolLCP:
				p.handleLCP(body)
			case pppProtocolCHAP:
				p.handleCHAP(body)
			case pppProtocolIPCP:
				p.handleIPCP(body)
			}
		case sstpEchoReq:
			_ = p.c.writeCtrl(sstpEchoResp, nil)
		case sstpCallDisc, sstpCallAbort:
			// Deliberately NOT reported as "the credentials were refused":
			// the relay hangs up at the same stage for load reasons too (seen
			// in the field on a relay that connected fine a minute later), and
			// calling that a refused password sent the user hunting for a
			// credential problem that did not exist.
			return fmt.Errorf("%w: during %s", errSSTPServerDropped, p.stageName())
		}
		if p.c.peerTerminated {
			return fmt.Errorf("%w: the peer terminated PPP during %s", errSSTPServerDropped, p.stageName())
		}
		if p.c.fatal != nil {
			return p.c.fatal
		}
		if p.phase == phaseUp {
			return nil
		}
	}
}

func (p *pppNeg) stageName() string {
	switch p.phase {
	case phaseLCP:
		return "LCP (link negotiation)"
	case phaseAuth:
		return "MS-CHAPv2 authentication"
	case phaseIPCP:
		return "IPCP (address assignment)"
	}
	return "startup"
}

// resend retransmits the request the link is currently waiting on.
func (p *pppNeg) resend() {
	switch p.phase {
	case phaseLCP:
		if !p.localOpen && len(p.lcpSent) > 0 {
			_ = p.send(pppFrame(pppProtocolLCP, p.lcpSent[0], p.lcpSent[1], p.lcpSent[4:]))
		}
	case phaseIPCP:
		if !p.ipcpLocal && len(p.ipcpSent) > 0 {
			_ = p.send(pppFrame(pppProtocolIPCP, p.ipcpSent[0], p.ipcpSent[1], p.ipcpSent[4:]))
		}
	}
}

func (p *pppNeg) nextID() byte {
	p.reqID++
	return p.reqID
}

// --- LCP ---------------------------------------------------------------

func (p *pppNeg) sendLCPConfigReq() {
	var opts []byte
	if p.useMRU {
		opts = append(opts, optMRU, 4, byte(p.reqMRU>>8), byte(p.reqMRU))
	}
	if p.useMag {
		opts = append(opts, optMagic, 6, byte(p.magic>>24), byte(p.magic>>16), byte(p.magic>>8), byte(p.magic))
	}

	p.lcpReqID = p.nextID()
	p.lcpSent = cpPacket{Code: codeConfigureRequest, ID: p.lcpReqID, Body: opts}.marshal()
	_ = p.send(pppFrame(pppProtocolLCP, p.lcpSent[0], p.lcpSent[1], p.lcpSent[4:]))
}

func (p *pppNeg) handleLCP(b []byte) {
	pkt, ok := parseCP(b)
	if !ok {
		return
	}
	switch pkt.Code {
	case codeConfigureRequest:
		p.handleLCPConfigReq(pkt)
	case codeConfigureAck:
		if pkt.ID == p.lcpReqID && len(p.lcpSent) >= 4 && bytes.Equal(pkt.Body, p.lcpSent[4:]) {
			p.localOpen = true
			p.maybeUp()
		}
	case codeConfigureNak:
		if pkt.ID == p.lcpReqID {
			// Adopt what the server suggested (typically a smaller MRU) so the
			// next request converges instead of being Nak'd again.
			for _, o := range splitOptions(pkt.Body) {
				switch o[0] {
				case optMRU:
					if len(o) == 4 {
						p.reqMRU = uint16(o[2])<<8 | uint16(o[3])
					}
				case optMagic:
					if len(o) == 6 {
						p.magic = uint32(o[2])<<24 | uint32(o[3])<<16 | uint32(o[4])<<8 | uint32(o[5])
					}
				}
			}
			p.sendLCPConfigReq()
		}
	case codeConfigureReject:
		if pkt.ID == p.lcpReqID {
			for _, o := range splitOptions(pkt.Body) {
				switch o[0] {
				case optMRU:
					p.useMRU = false
				case optMagic:
					p.useMag = false
				}
			}
			p.sendLCPConfigReq()
		}
	case codeTerminateRequest:
		_ = p.send(pppFrame(pppProtocolLCP, 6, pkt.ID, nil)) // Terminate-Ack
		p.c.peerTerminated = true
	case codeEchoRequest:
		_ = p.send(pppFrame(pppProtocolLCP, codeEchoReply, pkt.ID, pkt.Body))
	}
}

// maxAuthNaks bounds how often we ask the server to change its authentication
// protocol, so a server that offers only something we cannot do fails cleanly.
const maxAuthNaks = 5

// errSSTPServerDropped is the "the relay hung up mid-handshake" family: not a
// credential verdict and not a protocol we cannot speak, just a busy public
// relay. It is retried; a real E=691 is not.
var errSSTPServerDropped = errors.New("sstp: the server dropped the call during negotiation")

func (p *pppNeg) handleLCPConfigReq(pkt cpPacket) {
	opts := splitOptions(pkt.Body)
	if len(opts) == 0 && len(pkt.Body) > 0 {
		return
	}
	var rejected, naked []byte
	for _, o := range opts {
		switch o[0] {
		case optMRU, optMagic, optPFC, optACFC:
			// Acceptable. ACFC/PFC only permit compression; we still send full
			// frames, so agreeing costs nothing.
		case optAuthProto:
			// One option can offer a *list* of protocols, each a 2-byte
			// protocol plus a 1-byte algorithm (RFC 1661 §6.2). A busy VPN Gate
			// relay was seen offering several at once; the old code only looked
			// at the first three bytes, missed MS-CHAPv2 in the list, and NAKed
			// a server that had already offered the protocol we wanted. After
			// maxAuthNaks NAKs it gave up with "the server offers no
			// authentication protocol we support" — for a server that offered
			// exactly that.
			if len(o) < 3 || (len(o)-2)%3 != 0 {
				// Malformed: say so instead of silently accepting it.
				naked = append(naked, []byte{optAuthProto, 5, 0xC2, 0x23, 0x81}...)
				continue
			}
			if protoListHas(o[2:], []byte(authMSCHAPv2)) {
				continue
			}

			// Understood but unacceptable: Nak the server towards MS-CHAPv2
			// rather than Reject, because a Reject means "I do not know this
			// option" and the server would keep re-offering the same thing.
			naked = append(naked, []byte{optAuthProto, 5, 0xC2, 0x23, 0x81}...)
		default:
			rejected = append(rejected, o...)
		}
	}
	switch {
	case len(rejected) > 0:
		_ = p.send(pppFrame(pppProtocolLCP, codeConfigureReject, pkt.ID, rejected))
	case len(naked) > 0:
		p.authNaks++
		if p.authNaks > maxAuthNaks {
			p.phase = phaseAuth
			p.c.fatal = errors.New("sstp: the server offers no authentication protocol we support (MS-CHAPv2 is required)")
			return
		}
		_ = p.send(pppFrame(pppProtocolLCP, codeConfigureNak, pkt.ID, naked))
	default:
		p.peerNeedsAu = hasAuthProto(opts)
		_ = p.send(pppFrame(pppProtocolLCP, codeConfigureAck, pkt.ID, pkt.Body))
		p.remoteOpen = true

		p.maybeUp()
	}
}

// protoListHas reports whether one of the 3-byte entries at the start of b
// equals want. It exists because an Auth-Proto option may carry a list.
func protoListHas(b, want []byte) bool {
	if len(want) != 3 {
		return false
	}
	for i := 0; i+3 <= len(b); i += 3 {
		if b[i] == want[0] && b[i+1] == want[1] && b[i+2] == want[2] {
			return true
		}
	}
	return false
}

func hasAuthProto(opts [][]byte) bool {
	for _, o := range opts {
		if o[0] == optAuthProto {
			return true
		}
	}
	return false
}

// maybeUp leaves LCP once both directions are open.
func (p *pppNeg) maybeUp() {
	if p.phase != phaseLCP || !p.localOpen || !p.remoteOpen {
		return
	}
	if p.peerNeedsAu {
		// The server will challenge us with MS-CHAPv2; wait for it rather than
		// starting IPCP, which would be ignored at this stage.
		p.phase = phaseAuth
		return
	}
	p.c.fatal = errors.New("sstp: the server offers no authentication protocol we support (MS-CHAPv2 is required)")
}

// --- MS-CHAPv2 ---------------------------------------------------------

func (p *pppNeg) handleCHAP(b []byte) {
	pkt, ok := parseCP(b)
	if !ok || p.phase != phaseAuth {
		return
	}
	if pkt.Code != chapChallenge && pkt.ID != p.chapID {
		return
	}
	switch pkt.Code {
	case chapChallenge:
		// MS-CHAPv2 Challenge (RFC 2759 4): Value-Size (1), Challenge (16),
		// Name (the rest, with no length prefix).
		if len(pkt.Body) < 17 {
			p.c.fatal = errors.New("sstp: the server sent a malformed MS-CHAPv2 challenge")
			return
		}
		size := int(pkt.Body[0])
		if size != 16 || len(pkt.Body) < 1+size {
			p.c.fatal = fmt.Errorf("sstp: MS-CHAPv2 challenge has an unexpected size %d", size)
			return
		}
		authChallenge := pkt.Body[1 : 1+size]
		p.chapID = pkt.ID
		peerName := string(pkt.Body[1+size:])
		if sstpDebug() {
			p.logf("sstp: MS-CHAPv2 challenge from %q", peerName)
		}

		// The Peer-Challenge is ours to choose; the Auth-Challenge is the
		// server's. The Challenge is SHA-1 over both plus the user name.
		peerChallenge := make([]byte, 16)
		_, _ = rand.Read(peerChallenge)
		p.peerCh = peerChallenge
		p.authCh = append([]byte(nil), authChallenge...)

		ph := ntPasswordHash(p.pass)
		ch := challengeHash(peerChallenge, authChallenge, p.user)
		ntResp := challengeResponse(ch, ph)
		p.lastNTR = append([]byte(nil), ntResp...)

		// Response value: Peer-Challenge (16), Reserved (8), NT-Response (24),
		// Flags (1) = 49 octets, with the user name after it.
		//
		// The 49-octet length octet in front of the value and the trailing user
		// name are both required: SoftEther's PPP server (which is what VPN Gate
		// runs) rejects the packet outright unless the body is at least 51 octets
		// and starts with 49, and it takes the account name from the tail. Without
		// the name it cannot look the user up and answers E=691.
		value := make([]byte, 0, 49)
		value = append(value, peerChallenge...)
		value = append(value, make([]byte, 8)...)
		value = append(value, ntResp...)
		value = append(value, 0) // Flags
		body := make([]byte, 0, 1+len(value)+len(p.user))
		body = append(body, 49)
		body = append(body, value...)
		body = append(body, p.user...)
		_ = p.send(pppFrame(pppProtocolCHAP, chapResponse, pkt.ID, body))

	case chapSuccess:
		// The Success body is "S=<hex>" starting at its first byte — there is no
		// message-length octet in front of it. Skipping two bytes (as an earlier
		// version did) meant the "S=" branch never matched, so this end accepted
		// any server that merely said Success and never checked the one value
		// that proves the server knows the password too.
		if p.peerCh == nil {
			p.c.fatal = errors.New("sstp: the server answered CHAP Success without a preceding challenge")
			return
		}
		msg := strings.TrimSpace(string(pkt.Body))
		if !strings.HasPrefix(msg, "S=") {
			p.c.fatal = fmt.Errorf("sstp: malformed MS-CHAPv2 Success message %q", shortS(msg))
			return
		}
		want := authenticatorResponse(p.pass, p.lastNTR, p.peerCh, p.authCh, p.user)
		if !strings.EqualFold(strings.TrimSpace(strings.SplitN(msg, " ", 2)[0]), want) {
			p.c.fatal = errors.New("sstp: the server's MS-CHAPv2 authenticator is wrong — " +
				"it does not know the password either, so the tunnel is not trusted " +
				"(possible impostor or intercepted session)")
			return
		}
		p.hlak = hlakFrom(p.pass, p.lastNTR)
		if err := p.c.sendBinding(p.hlak); err != nil {
			p.c.fatal = err
			return
		}
		p.phase = phaseIPCP
		p.sendIPCPConfigReq()

	case chapFailure:
		p.c.fatal = fmt.Errorf("sstp: authentication failed: %s", decodeChapError(pkt.Body))
	}
}

// hlakFrom is the SSTP higher-layer authentication key: the client's MPPE send
// key followed by its receive key (MS-SSTP 3.2.5.2.2). The crypto-binding MAC is
// keyed with it, which is what ties the PPP login to this TLS session.
func hlakFrom(password string, ntResponse []byte) []byte {
	if len(ntResponse) != 24 {
		return nil
	}
	send, recv, _ := mppeStartKeys(md4Sum(ntPasswordHash(password)), ntResponse)
	return append(send, recv...)
}

// shortS clips a text value for an error message.
func shortS(s string) string {
	if len(s) > 60 {
		return s[:60] + "…"
	}
	return s
}

// decodeChapError turns an MS-CHAPv2 Failure body into a sentence. The body is
// "E=<error> R=<retry> C=<challenge> V=<version> M=<text>", where E=691 means the
// user name or password was rejected.
func decodeChapError(b []byte) string {
	if len(b) >= 2 {
		// A leading length byte is used by some servers, but MS-CHAPv2 puts the
		// "E=" text straight in; skip it only if it is not printable ASCII.
		if b[0] < 0x20 && int(b[0]) <= len(b)-2 {
			b = b[2:]
		}
	}
	msg := string(b)
	if strings.HasPrefix(msg, "E=") {
		code := msg[2:]
		if i := strings.IndexByte(code, ' '); i > 0 {
			code = code[:i]
		}
		switch code {
		case "691":
			return "the server rejected the user name or password (E=691)"
		case "646":
			return "the account is restricted to certain times of day (E=646)"
		case "647":
			return "the account is disabled (E=647)"
		case "648":
			return "the account's password has expired (E=648)"
		case "649":
			return "the account has no dial-in permission (E=649)"
		case "709":
			return "the server cannot change the password on this domain (E=709)"
		}
		return "MS-CHAPv2 error " + code
	}
	return "no reason given"
}

// --- IPCP --------------------------------------------------------------

func (p *pppNeg) sendIPCPConfigReq() {
	p.reqIP = net.IPv4zero.To4()
	p.reqDNS1 = net.IPv4zero.To4()
	p.reqDNS2 = net.IPv4zero.To4()
	// Each option is Type | Length(6) | 4-byte address. Asking for 0.0.0.0 is how
	// a client says "assign me an address".
	opts := []byte{
		optIPAddress, 6, 0, 0, 0, 0,
		optPrimaryNS, 6, 0, 0, 0, 0,
		optSecondayNS, 6, 0, 0, 0, 0,
	}
	p.ipcpReqID = p.nextID()
	p.ipcpSent = cpPacket{Code: codeConfigureRequest, ID: p.ipcpReqID, Body: opts}.marshal()
	_ = p.send(pppFrame(pppProtocolIPCP, p.ipcpSent[0], p.ipcpSent[1], p.ipcpSent[4:]))
}

func (p *pppNeg) handleIPCP(b []byte) {
	pkt, ok := parseCP(b)
	if !ok {
		return
	}
	switch pkt.Code {
	case codeConfigureRequest:
		// What the server asks us to believe is its own address. Some servers
		// send 0.0.0.0 or a placeholder here, so this is only used as the
		// gateway when it is a real, non-zero address.
		for _, o := range splitOptions(pkt.Body) {
			if o[0] == optIPAddress && len(o) >= 6 {
				if ip := net.IPv4(o[2], o[3], o[4], o[5]); !ip.Equal(net.IPv4zero) {
					p.peerIP = ip
				}
			}
		}
		_ = p.send(pppFrame(pppProtocolIPCP, codeConfigureAck, pkt.ID, pkt.Body))
		p.ipcpRemote = true
		p.maybeIPCPUp()
	case codeConfigureAck:
		if pkt.ID == p.ipcpReqID && len(p.ipcpSent) >= 4 && bytes.Equal(pkt.Body, p.ipcpSent[4:]) {
			p.ipcpLocal = true
			p.maybeIPCPUp()
		}
	case codeConfigureNak:
		if pkt.ID != p.ipcpReqID {
			return
		}
		// The server tells us which address and resolvers to use; adopt them and
		// ask again, which is how IPCP hands out an address.
		for _, o := range splitOptions(pkt.Body) {
			if len(o) < 6 {
				continue
			}
			v := net.IPv4(o[2], o[3], o[4], o[5]).To4()
			switch o[0] {
			case optIPAddress:
				p.reqIP = v
			case optPrimaryNS:
				p.reqDNS1 = v
			case optSecondayNS:
				p.reqDNS2 = v
			}
		}
		p.sendIPCPConfigReqAdopted()
	case codeConfigureReject:
		if pkt.ID != p.ipcpReqID {
			return
		}
		// Commonly the DNS options: drop them so the request converges.
		for _, o := range splitOptions(pkt.Body) {
			switch o[0] {
			case optPrimaryNS:
				p.reqDNS1 = nil
			case optSecondayNS:
				p.reqDNS2 = nil
			}
		}
		p.sendIPCPConfigReqAdopted()
	}
}

func (p *pppNeg) sendIPCPConfigReqAdopted() {
	var opts []byte
	opts = append(opts, optIPAddress, 6)
	opts = append(opts, p.reqIP.To4()...)
	if p.reqDNS1 != nil {
		opts = append(opts, optPrimaryNS, 6)
		opts = append(opts, p.reqDNS1.To4()...)
	}
	if p.reqDNS2 != nil {
		opts = append(opts, optSecondayNS, 6)
		opts = append(opts, p.reqDNS2.To4()...)
	}
	p.ipcpReqID = p.nextID()
	p.ipcpSent = cpPacket{Code: codeConfigureRequest, ID: p.ipcpReqID, Body: opts}.marshal()
	_ = p.send(pppFrame(pppProtocolIPCP, p.ipcpSent[0], p.ipcpSent[1], p.ipcpSent[4:]))
}

func (p *pppNeg) maybeIPCPUp() {
	if p.phase != phaseIPCP || !p.ipcpLocal || !p.ipcpRemote {
		return
	}
	if p.reqIP.To4() == nil || p.reqIP.IsUnspecified() || p.reqIP.IsMulticast() || p.reqIP.Equal(net.IPv4bcast) {
		p.c.fatal = errors.New("sstp: IPCP completed without a usable IPv4 address")
		return
	}
	p.phase = phaseUp
	p.c.ourIP = p.reqIP
	p.c.peerIP = p.peerIP
	if p.reqDNS1 != nil && !p.reqDNS1.Equal(net.IPv4zero) {
		p.c.dns1 = p.reqDNS1
	}
	if p.reqDNS2 != nil && !p.reqDNS2.Equal(net.IPv4zero) {
		p.c.dns2 = p.reqDNS2
	}
}

// ------------------------------------------------------------------- client

// sstpConfig is what the GUI's import form collects: a DDNS hostname (VPN Gate
// refuses bare IP addresses), a username and a password.
type sstpConfig struct {
	Host string `json:"host"`
	User string `json:"user"`
	Pass string `json:"pass"`
}

// rc4State is the MPPE cipher state for one direction each way. RC4 is a stream
// cipher, so the key stream position must survive from packet to packet; a
// fresh initialisation per packet decrypts the first packet and garbles the
// rest.
type rc4State struct {
	mu       sync.Mutex
	send     [256]byte
	recv     [256]byte
	si, sj   int
	ri, rj   int
	sendKey  []byte
	recvKey  []byte
	haveKeys bool
	sendCnt  uint16
	recvCnt  uint16
}

func rc4Init(key []byte, st *[256]byte) int {
	for i := 0; i < 256; i++ {
		st[i] = byte(i)
	}
	j := 0
	for i := 0; i < 256; i++ {
		j = (j + int(st[i]) + int(key[i%len(key)])) & 0xFF
		st[i], st[j] = st[j], st[i]
	}
	return 0
}

func rc4Crypt(st *[256]byte, i, j *int, data []byte) {
	for k := range data {
		*i = (*i + 1) & 0xFF
		*j = (*j + int(st[*i])) & 0xFF
		st[*i], st[*j] = st[*j], st[*i]
		data[k] ^= st[(int(st[*i])+int(st[*j]))&0xFF]
	}
}

func (c *rc4State) SetKeys(send, recv []byte) {
	if c == nil {
		return
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	c.sendKey = append([]byte(nil), send...)
	c.recvKey = append([]byte(nil), recv...)
	c.si, c.sj = rc4Init(send, &c.send), 0
	c.ri, c.rj = rc4Init(recv, &c.recv), 0
	c.haveKeys = true
}

// encrypt produces one MPPE packet: protocol 0x00FD, the 4-byte coherency
// header, then the encrypted "0x0021 | IP packet".
func (c *rc4State) encrypt(ip []byte) []byte {
	if c == nil {
		return append([]byte{0xFF, 0x03, 0x00, 0x21}, ip...)
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	if !c.haveKeys {
		// No keys: send plaintext, which MPPE allows (bit D clear).
		out := []byte{0x00, 0xFD, 0x00, byte(c.sendCnt)}
		c.sendCnt++
		return append(append(out, 0x00, 0x21), ip...)
	}
	payload := make([]byte, 2+len(ip))
	payload[0], payload[1] = 0x00, 0x21
	copy(payload[2:], ip)
	rc4Crypt(&c.send, &c.si, &c.sj, payload)
	count := c.sendCnt & 0x0FFF
	c.sendCnt = (count + 1) & 0x0FFF
	hdr := []byte{0x00, 0xFD, 0x10 | byte(count>>8), byte(count)}
	return append(hdr, payload...)
}

// decrypt turns one received MPPE packet back into an IP packet.
func (c *rc4State) decrypt(p []byte) ([]byte, error) {
	if c == nil {
		return nil, errors.New("mppe: no keys negotiated")
	}
	if len(p) < 4 || p[0] != 0x00 || p[1] != 0xFD {
		return nil, errors.New("mppe: bad protocol field")
	}
	count := uint16(p[2]&0x0F)<<8 | uint16(p[3])
	encrypted := p[2]&0x10 != 0
	flushed := p[2]&0x80 != 0
	body := append([]byte(nil), p[4:]...)
	c.mu.Lock()
	defer c.mu.Unlock()
	if flushed && c.recvKey != nil {
		c.ri, c.rj = rc4Init(c.recvKey, &c.recv), 0
		c.recvCnt = 0
	}
	if !encrypted {
		if len(body) >= 2 && body[0] == 0x00 && body[1] == 0x21 {
			return body[2:], nil
		}
		return body, nil
	}
	if !c.haveKeys {
		return nil, errors.New("mppe: encrypted packet before keys were derived")
	}
	_ = count
	rc4Crypt(&c.recv, &c.ri, &c.rj, body)
	c.recvCnt++
	if len(body) < 2 {
		return nil, errors.New("mppe: truncated inner protocol after decryption")
	}
	if body[0] != 0x00 || body[1] != 0x21 {
		return nil, fmt.Errorf("mppe: unexpected inner protocol %02x%02x after decryption", body[0], body[1])
	}
	return body[2:], nil
}

// sstpClient is the ipTransport the Stack runs on.
type sstpClient struct {
	conn   *sstpConn
	tlsCfg *tls.Config
	cfg    sstpConfig
	cc     *rc4State

	inbound  chan []byte
	outbound chan []byte
	closed   chan struct{}
	closeOne sync.Once

	mu       sync.Mutex
	err      error
	mtu      int
	rx, tx   atomic.Int64
	upAt     atomic.Int64
	lastRecv atomic.Int64
}

// -------------------------------------------------------- ipTransport API

func (c *sstpClient) MTU() int { return c.mtu }

func (c *sstpClient) ReadPacket(p []byte, wait bool) (int, error) {
	select {
	case pkt := <-c.inbound:
		return copy(p, pkt), nil
	case <-c.closed:
		return 0, c.reason()
	default:
	}
	if !wait {
		return 0, nil
	}
	select {
	case pkt := <-c.inbound:
		return copy(p, pkt), nil
	case <-c.closed:
		return 0, c.reason()
	case <-time.After(200 * time.Millisecond):
		return 0, nil
	}
}

// WritePacket hands one IP packet to the tunnel. The second return value is an
// ICMP packet the transport wants the stack to feed back (the CONNECT-IP
// transports use it); SSTP never has one, so it is always nil.
func (c *sstpClient) WritePacket(p []byte) ([]byte, error) {
	select {
	case <-c.closed:
		return nil, c.reason()
	default:
	}
	cp := append([]byte(nil), p...)
	select {
	case c.outbound <- cp:
		return nil, nil
	case <-c.closed:
		return nil, c.reason()
	case <-time.After(5 * time.Second):
		return nil, errors.New("sstp: the send queue is full (the link has stalled)")
	}
}

func (c *sstpClient) Close() error {
	c.closeOne.Do(func() {
		close(c.closed)
		// Close the socket first: a disconnect write can otherwise wait behind
		// a blocked writer for its full deadline and freeze Stop.
		_ = c.conn.conn.Close()
	})
	return nil
}

func (c *sstpClient) healthy() error {
	select {
	case <-c.closed:
		return c.reason()
	default:
		return nil
	}
}

func (c *sstpClient) reason() error {
	c.mu.Lock()
	defer c.mu.Unlock()
	if c.err != nil {
		return c.err
	}
	return errors.New("sstp: connection closed")
}

func (c *sstpClient) fail(err error) {
	c.mu.Lock()
	if c.err == nil {
		c.err = err
	}
	c.mu.Unlock()
	_ = c.Close()
}

// sstpStats is what the GUI's SSTP panel displays.
type sstpStats struct {
	RX    int64  `json:"rx"`
	TX    int64  `json:"tx"`
	UpSec int64  `json:"up_sec"`
	OurIP string `json:"our_ip"`
	DNS   string `json:"dns"`
	Host  string `json:"host"`
}

func (c *sstpClient) stat() sstpStats {
	rx, tx, up, ourIP, dns := c.stats()
	s := sstpStats{RX: rx, TX: tx, UpSec: int64(up.Seconds()), DNS: dns, Host: c.cfg.Host}
	if ourIP != nil {
		s.OurIP = ourIP.String()
	}
	return s
}

// stats reports what the GUI shows: bytes each way, the addresses, and uptime.
func (c *sstpClient) stats() (rx, tx int64, up time.Duration, ourIP net.IP, dns string) {
	rx, tx = c.rx.Load(), c.tx.Load()
	if t := c.upAt.Load(); t > 0 {
		up = time.Since(time.Unix(0, t)).Round(time.Second)
	}
	ourIP = c.conn.ourIP
	if c.conn.dns1 != nil {
		dns = c.conn.dns1.String()
	}
	return
}

func (c *rc4State) hasKeysNow() bool {
	if c == nil {
		return false
	}
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.haveKeys
}

// handleLatePPP answers the control packets that still arrive once the tunnel is
// carrying traffic. An unanswered LCP Echo Request makes the server drop a link
// that is working perfectly.
func (c *sstpClient) handleLatePPP(proto uint16, body []byte) {
	if proto != pppProtocolLCP && proto != pppProtocolIPCP {
		return
	}
	pkt, ok := parseCP(body)
	if !ok {
		return
	}
	if pkt.Code == codeTerminateRequest {
		_ = c.conn.writeData(pppFrame(proto, 6, pkt.ID, nil)) // Terminate-Ack
		c.fail(fmt.Errorf("sstp: the server terminated PPP protocol %#04x", proto))
		return
	}
	if proto == pppProtocolLCP && pkt.Code == lcpEchoReq {
		if err := c.conn.writeData(pppFrame(proto, lcpEchoRep, pkt.ID, pkt.Body)); err != nil {
			c.fail(fmt.Errorf("sstp: sending PPP Echo Reply: %w", err))
		}
	}
}

// stripPPP removes the PPP encapsulation from an SSTP data payload and returns
// the protocol it carries. Frames arrive as FF 03 <proto> ... or, when the peers
// agreed to field compression, <proto> ... directly.
func stripPPP(p []byte) (proto uint16, rest []byte) {
	if len(p) >= 2 && p[0] == 0xFF && p[1] == 0x03 {
		p = p[2:]
	}
	if len(p) < 1 {
		return 0, nil
	}
	// Protocol-Field-Compression (RFC 1661 6.5) drops the leading 0x00 of a
	// protocol number, and nothing else: 0x0021 arrives as one octet 0x21, while
	// 0xC021 (LCP) or 0xC223 (CHAP) stay two octets. Testing only the low bit
	// instead — the obvious-looking shortcut — misreads 0xC223 as 0x00C2 and
	// silently drops every authentication packet.
	if p[0] != 0x00 && p[0]&0x01 == 1 {
		return uint16(p[0]), p[1:]
	}
	if len(p) < 2 {
		return 0, nil
	}
	return uint16(p[0])<<8 | uint16(p[1]), p[2:]
}

// sstpDebug turns on the packet trace. It is an environment variable rather than
// a GUI switch so that a user who is debugging a server sees the same detail the
// tests do.
func sstpDebug() bool { return os.Getenv("WARPNEST_SSTP_DEBUG") != "" }

// ------------------------------------------------------------------- dial

// dialSSTP connects to an MS-SSTP server and returns a transport the Stack can
// run on. It returns only when the tunnel carries IP: TLS, the SSTP control
// exchange, PPP authentication, and IPCP have all finished.
func dialSSTP(ctx context.Context, cfg sstpConfig, logf func(string, ...any)) (*sstpClient, error) {
	if cfg.Host == "" {
		return nil, errors.New("sstp: no server hostname was given")
	}
	host, port := cfg.Host, "443"
	if h, p, err := net.SplitHostPort(cfg.Host); err == nil {
		host, port = h, p
	}
	user, pass := cfg.User, cfg.Pass
	if user == "" {
		user = "vpn"
	}
	if pass == "" {
		pass = "vpn"
	}

	// Verify the certificate against the system roots: VPN Gate serves a real
	// Let's Encrypt certificate for *.opengw.net, and skipping verification would
	// let anyone on the path impersonate the VPN.
	tlsCfg := &tls.Config{
		ServerName:         host,
		MinVersion:         tls.VersionTLS12,
		NextProtos:         []string{"http/1.1"},
		InsecureSkipVerify: os.Getenv("WARPNEST_SSTP_INSECURE") == "1",
	}
	if tlsCfg.InsecureSkipVerify {
		logf("sstp: WARNING certificate verification is disabled")
	}

	d := &net.Dialer{Timeout: 20 * time.Second}
	raw, err := d.DialContext(ctx, "tcp", net.JoinHostPort(host, port))
	if err != nil {
		return nil, fmt.Errorf("sstp: connect to %s: %w", net.JoinHostPort(host, port), err)
	}
	stopCancel := context.AfterFunc(ctx, func() { _ = raw.Close() })
	defer stopCancel()
	tc := tls.Client(raw, tlsCfg)
	if err := tc.HandshakeContext(ctx); err != nil {
		_ = raw.Close()
		return nil, fmt.Errorf("sstp: TLS handshake with %s: %w", host, err)
	}
	st := tc.ConnectionState()
	if len(st.PeerCertificates) > 0 {
		crt := st.PeerCertificates[0]
		if err := checkCertNames(crt, host); err != nil {
			_ = tc.Close()
			return nil, err
		}
		logf("sstp: TLS %s up, certificate CN=%s, valid to %s",
			tls.VersionName(st.Version), crt.Subject.CommonName, crt.NotAfter.Format("2006-01-02"))
	}

	// MS-SSTP fixes the request URI; only SSTPCORRELATIONID is per call. The
	// enormous Content-Length is how SSTP says "this POST never ends".
	var corr [16]byte
	_, _ = rand.Read(corr[:])
	hostHdr := host
	if port != "443" {
		hostHdr = net.JoinHostPort(host, port)
	}
	req := "SSTP_DUPLEX_POST /sra_{" + sstpURIGUID + "}/ HTTP/1.1\r\n" +
		"Host: " + hostHdr + "\r\n" +
		"SSTPCORRELATIONID: {" + guidString(corr) + "}\r\n" +
		"Content-Length: 18446744073709551615\r\n" +
		"\r\n"
	_ = tc.SetWriteDeadline(time.Now().Add(20 * time.Second))
	if _, err := tc.Write([]byte(req)); err != nil {
		_ = tc.Close()
		return nil, fmt.Errorf("sstp: sending the SSTP_DUPLEX_POST request: %w", err)
	}

	// Read the status line and headers one byte at a time: the body *is* the
	// SSTP stream, and reading ahead would swallow the first control packet.
	_ = tc.SetReadDeadline(time.Now().Add(25 * time.Second))
	status, hdrs, err := readHTTPStatus(tc)
	if err != nil {
		_ = tc.Close()
		return nil, fmt.Errorf("sstp: %s did not answer the SSTP request: %w", host, err)
	}
	if status != 200 {
		_ = tc.Close()
		return nil, fmt.Errorf("%s answered HTTP %d rather than establishing an SSTP tunnel%s "+
			"(check that the hostname really is an SSTP server)", host, status, headerHint(hdrs))
	}
	_ = tc.SetDeadline(time.Time{})

	c := &sstpConn{conn: tc, mtu: 1400}
	if len(st.PeerCertificates) > 0 {
		// The crypto-binding carries a hash of the server's certificate, so that a
		// session cannot be spliced onto a different TLS server.
		c.certDER = st.PeerCertificates[0].Raw
		sum := sha256.Sum256(c.certDER)
		c.certHash = sum[:]
	}

	// Control Connection phase. PPP must not start before this exchange: the
	// server answers a Call Connect Request with an Ack carrying the nonce that
	// the crypto-binding later has to repeat.
	if sstpDebug() {
		logf("sstp>> Call Connect Request (encapsulated protocol PPP)")
	}
	if err := c.writeCtrl(sstpCallReq, [][]byte{attr(sstpAttrProtoID, []byte{0x00, 0x01})}); err != nil {
		_ = tc.Close()
		return nil, err
	}
	msg, payload, err := c.readPacket()
	if err != nil {
		_ = tc.Close()
		return nil, fmt.Errorf("sstp: waiting for the Call Connect Ack: %w", err)
	}
	if sstpDebug() {
		logf("sstp<< control message %#04x, %d attribute bytes", msg, len(payload))
	}
	switch msg {
	case sstpCallAck:
		for _, a := range parseAttrs(payload) {
			if a.ID == sstpAttrCryptoReq && len(a.Value) == 36 && a.Value[3]&0x02 != 0 {
				c.nonce = append([]byte(nil), a.Value[4:36]...)
				break
			}
		}
		if len(c.nonce) != 32 {
			_ = tc.Close()
			return nil, errors.New("sstp: Call Connect Ack must offer a SHA-256 crypto-binding challenge")
		}
	case sstpCallNak:
		_ = tc.Close()
		return nil, fmt.Errorf("sstp: the server refused the call (%s)", statusText(parseAttrs(payload)))
	case sstpCallAbort, sstpCallDisc:
		_ = tc.Close()
		return nil, errors.New("sstp: the server aborted the call during connect")
	default:
		_ = tc.Close()
		return nil, fmt.Errorf("sstp: expected a Call Connect Ack, got control message %#04x", msg)
	}

	cli := &sstpClient{
		conn:     c,
		tlsCfg:   tlsCfg,
		cfg:      sstpConfig{Host: host, User: user, Pass: pass},
		inbound:  make(chan []byte, 256),
		outbound: make(chan []byte, 256),
		closed:   make(chan struct{}),
		mtu:      1400,
	}

	neg := &pppNeg{c: c, cfg: cli.cfg, logf: logf, user: user, pass: pass}
	if err := neg.negotiate(time.Now().Add(45 * time.Second)); err != nil {
		_ = tc.Close()
		return nil, err
	}
	if c.fatal != nil {
		_ = tc.Close()
		return nil, c.fatal
	}

	if !c.bindingSent {
		_ = tc.Close()
		return nil, errors.New("sstp: PPP completed without an authenticated crypto-binding")
	}
	if c.ourIP != nil {
		logf("sstp: tunnel up, our address %s", c.ourIP)
	} else {
		logf("sstp: tunnel up")
	}
	if c.peerIP != nil {
		// SoftEther announces 1.0.0.1 here as a placeholder: the link is
		// point-to-point, so the peer address is never a usable gateway and the
		// stack routes everything down the link regardless.
		logf("sstp: the server's stated peer address is %s (point-to-point link; "+
			"the assigned address above is what routes out)", c.peerIP)
	}
	if c.dns1 != nil {
		logf("sstp: DNS servers %s %s", c.dns1, c.dns2)
	}
	cli.upAt.Store(time.Now().UnixNano())

	go cli.readLoop()
	go cli.writeLoop()
	return cli, nil
}

func (c *sstpConn) sendBinding(hlak []byte) error {
	if c.bindingSent {
		return nil
	}
	pkt, err := buildCryptoBindingPacket(c.nonce, hlak, 0x02, c.certHash)
	if err != nil {
		return err
	}
	if err := c.writeRaw(pkt); err != nil {
		return fmt.Errorf("sstp: sending the crypto-binding: %w", err)
	}
	c.bindingSent = true
	return nil
}

// buildCryptoBindingPacket assembles the whole Call Connected packet, because
// the MAC covers the header and attributes together: the MAC field is zero on
// the wire while the HMAC is computed and only then filled in.
func buildCryptoBindingPacket(nonce, hlak []byte, hashProto byte, certHash []byte) ([]byte, error) {
	if len(nonce) != 32 {
		return nil, fmt.Errorf("sstp: crypto-binding needs a 32-byte nonce, got %d", len(nonce))
	}
	if len(hlak) != 32 {
		return nil, errors.New("sstp: crypto-binding needs 32 bytes of PPP authentication key material")
	}
	if hashProto != 0x02 || len(certHash) != sha256.Size {
		return nil, errors.New("sstp: crypto-binding requires SHA-256 and a 32-byte certificate hash")
	}
	cmk := prfPlus(hlak, []byte("SSTP inner method derived CMK"), 32)
	total := 8 + 4 + 100
	pkt := make([]byte, 0, total)
	pkt = append(pkt, sstpVersion, 0x01, byte(total>>8&0x0F), byte(total))
	pkt = append(pkt, 0x00, sstpCallConned, 0x00, 0x01)
	pkt = append(pkt, 0x00, sstpAttrCryptoBind, 0x00, 104)
	val := make([]byte, 100)
	val[3] = hashProto
	copy(val[4:36], nonce)
	copy(val[36:68], certHash)
	pkt = append(pkt, val...)

	mac := hmac.New(sha256.New, cmk)
	mac.Write(pkt)
	sum := mac.Sum(nil)[:32]
	copy(pkt[len(pkt)-32:], sum)
	return pkt, nil
}

// ---------------------------------------------------------------- VPN Gate

// vpnGateServer is one row of VPN Gate's public server list.
type vpnGateServer struct {
	HostName string `json:"host"`
	IP       string `json:"ip"`
	Score    int    `json:"score"`
	PingMs   int    `json:"ping"`
	SpeedBps int64  `json:"speed"`
	Country  string `json:"country"`
	CC       string `json:"cc"`
	NumUsers int    `json:"users"`
	Operator string `json:"operator"`
	SSTPHost string `json:"sstp_host"` // the DDNS name an SSTP client needs
}

// vpnGateListURL is the endpoint VPN Gate publishes for programmatic use; it is
// the same list its Windows client and the how-to page are based on.
const vpnGateListURL = "https://www.vpngate.net/api/iphone/"

// fetchVPNGateServers downloads and parses the server list. SSTP cannot dial a
// bare IP address (the servers select their certificate and their realm by
// hostname), so the DDNS name is derived from the "public-vpn-NNN" host column.
func fetchVPNGateServers(ctx context.Context) ([]vpnGateServer, error) {
	req, err := http.NewRequestWithContext(ctx, "GET", vpnGateListURL, nil)
	if err != nil {
		return nil, err
	}
	req.Header.Set("User-Agent", "warpnest/1.0 (MS-SSTP client)")
	cl := &http.Client{Timeout: 25 * time.Second}
	resp, err := cl.Do(req)
	if err != nil {
		return nil, fmt.Errorf("sstp: asking VPN Gate for its server list: %w", err)
	}
	defer resp.Body.Close()
	if resp.StatusCode != 200 {
		return nil, fmt.Errorf("sstp: VPN Gate answered HTTP %d", resp.StatusCode)
	}
	body, err := io.ReadAll(io.LimitReader(resp.Body, 8<<20))
	if err != nil {
		return nil, err
	}
	return parseVPNGateCSV(body)
}

// parseVPNGateCSV reads the list format: a "*vpn_servers" banner line, a "#"
// header line, then comma-separated rows. Columns whose text contains a comma
// are quoted, so this uses encoding/csv rather than splitting on commas.
func parseVPNGateCSV(b []byte) ([]vpnGateServer, error) {
	text := strings.ReplaceAll(string(b), "\r\n", "\n")
	lines := strings.Split(text, "\n")
	var rows []string
	for _, l := range lines {
		l = strings.TrimSpace(l)
		if l == "" || strings.HasPrefix(l, "*") || strings.HasPrefix(l, "#") {
			continue
		}
		rows = append(rows, l)
	}
	var out []vpnGateServer
	for _, r := range rows {
		rec, err := csv.NewReader(strings.NewReader(r)).Read()
		if err != nil || len(rec) < 7 {
			continue
		}
		num := func(s string) int {
			n, _ := strconv.Atoi(strings.TrimSpace(s))
			return n
		}
		srv := vpnGateServer{
			HostName: strings.TrimSpace(rec[0]),
			IP:       strings.TrimSpace(rec[1]),
			Score:    num(rec[2]),
			PingMs:   num(rec[3]),
			SpeedBps: int64(num(rec[4])),
			Country:  strings.TrimSpace(rec[5]),
			CC:       strings.TrimSpace(rec[6]),
		}
		if len(rec) > 7 {
			srv.NumUsers = num(rec[7])
		}
		if len(rec) > 12 {
			srv.Operator = strings.TrimSpace(rec[12])
		}
		// The list's host column is the DDNS name without its domain, because the
		// same name serves OpenVPN/L2TP/SSTP: "public-vpn-184" -> the SSTP host.
		if srv.HostName != "" && !strings.Contains(srv.HostName, ".") {
			srv.SSTPHost = srv.HostName + ".opengw.net"
		} else {
			srv.SSTPHost = srv.HostName
		}
		if srv.SSTPHost == "" {
			continue
		}
		out = append(out, srv)
	}
	if len(out) == 0 {
		return nil, errors.New("sstp: VPN Gate returned no usable server rows")
	}
	// Best first: the score is VPN Gate's own blend of speed and reachability.
	sort.SliceStable(out, func(i, j int) bool { return out[i].Score > out[j].Score })
	return out, nil
}

// printSSTPServers is the -sstp-list command.
func printSSTPServers(ctx context.Context) error {
	srvs, err := fetchVPNGateServers(ctx)
	if err != nil {
		return err
	}
	fmt.Printf("%-34s %-16s %7s %6s %9s  %s\n", "SSTP HOST", "IP", "SCORE", "PING", "SPEED", "COUNTRY")
	for i, s := range srvs {
		if i >= 40 {
			fmt.Printf("... %d more; use the first host name with -sstp-host\n", len(srvs)-i)
			break
		}
		fmt.Printf("%-34s %-16s %7d %5dms %7.1fMb  %s (%s)\n",
			s.SSTPHost, s.IP, s.Score, s.PingMs, float64(s.SpeedBps)/1e6, s.Country, s.CC)
	}
	fmt.Println("\nCredentials for every VPN Gate relay: -sstp-user vpn -sstp-pass vpn")
	return nil
}

// doctorSSTP is the SSTP part of -doctor. It answers the three questions a user
// actually has when an SSTP dial fails: does the name resolve, does the server
// speak TLS with a certificate for that name, and does it accept the login.
func doctorSSTP(ctx context.Context, cfg sstpConfig, logf func(string, ...any)) (bool, string) {
	if cfg.Host == "" {
		return true, "no SSTP server set (use -sstp-host, or the GUI's MS-SSTP panel)"
	}
	t0 := time.Now()
	addrs, err := net.DefaultResolver.LookupHost(ctx, cfg.Host)
	if err != nil {
		return false, fmt.Sprintf("%s does not resolve: %v", cfg.Host, err)
	}
	resolveMs := time.Since(t0).Milliseconds()
	t1 := time.Now()
	cli, err := dialSSTP(ctx, cfg, logf)
	if err != nil {
		return false, fmt.Sprintf("%s resolves (%s, %dms) but the tunnel did not come up: %v",
			cfg.Host, strings.Join(addrs, ", "), resolveMs, err)
	}
	defer cli.Close()
	ms := time.Since(t1).Milliseconds()
	st := cli.stat()
	return true, fmt.Sprintf("%s up in %dms — our address %s, DNS %s",
		cfg.Host, ms, st.OurIP, st.DNS)
}
