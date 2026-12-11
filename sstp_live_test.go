package main

import (
	"context"
	"encoding/binary"
	"io"
	"net"
	"net/http"
	"os"
	"testing"
	"time"
)

// TestLiveSSTP talks to a real VPN Gate server: TLS, SSTP, MS-CHAPv2, IPCP, and
// then a DNS query and a TCP handshake carried inside the tunnel. It is skipped
// unless WARPNEST_LIVE_SSTP=1, because it needs internet access.
func TestLiveSSTP(t *testing.T) {
	if os.Getenv("WARPNEST_LIVE_SSTP") == "" {
		t.Skip("set WARPNEST_LIVE_SSTP=1 to talk to a real VPN Gate server")
	}
	host := os.Getenv("WARPNEST_SSTP_HOST")
	if host == "" {
		t.Fatal("set WARPNEST_SSTP_HOST to a currently available VPN Gate hostname (-sstp-list)")
	}
	ctx, cancel := context.WithTimeout(context.Background(), 60*time.Second)
	defer cancel()

	c, err := dialSSTP(ctx, sstpConfig{Host: host, User: "vpn", Pass: "vpn"}, t.Logf)
	if err != nil {
		t.Fatalf("dial: %v", err)
	}
	defer c.Close()
	t.Logf("tunnel up: our IP %v, gateway %v, DNS %v %v", c.conn.ourIP, c.conn.peerIP, c.conn.dns1, c.conn.dns2)

	// A DNS query for example.com A, sent to the resolver the server gave us.
	query := []byte{
		0xAB, 0xCD, 0x01, 0x00, 0x00, 0x01, 0x00, 0x00, 0x00, 0x00, 0x00, 0x00,
		7, 'e', 'x', 'a', 'm', 'p', 'l', 'e', 3, 'c', 'o', 'm', 0, 0, 1, 0, 1,
	}
	dst := c.conn.dns1
	if dst == nil {
		dst = net.IPv4(8, 8, 8, 8)
	}
	ip, err := buildIPv4UDP(c.conn.ourIP.To4(), dst.To4(), 40000, 53, query)
	if err != nil {
		t.Fatalf("build packet: %v", err)
	}
	if _, err := c.WritePacket(ip); err != nil {
		t.Fatalf("write: %v", err)
	}

	deadline := time.Now().Add(15 * time.Second)
	retryAt := time.Now().Add(3 * time.Second)
	buf := make([]byte, 2048)
	dnsAnswered := false
	for time.Now().Before(deadline) {
		if time.Now().After(retryAt) {
			if _, err := c.WritePacket(ip); err != nil {
				t.Fatalf("retry DNS: %v", err)
			}
			retryAt = time.Now().Add(3 * time.Second)
		}
		n, err := c.ReadPacket(buf, true)
		if err != nil {
			t.Fatalf("read: %v", err)
		}
		if n < 20 || buf[0]>>4 != 4 {
			continue
		}
		ihl := int(buf[0]&0x0F) * 4
		if ihl < 20 || buf[9] != 17 || n < ihl+20 {
			continue
		}
		sport := binary.BigEndian.Uint16(buf[ihl : ihl+2])
		dport := binary.BigEndian.Uint16(buf[ihl+2 : ihl+4])
		if sport == 53 && dport == 40000 && binary.BigEndian.Uint16(buf[ihl+8:ihl+10]) == 0xABCD && buf[ihl+10]&0x80 != 0 {
			dnsAnswered = true
			t.Logf("DNS answer received inside the tunnel: %d bytes of IP, %d of UDP payload",
				n, n-ihl-8)
			rx, tx, up, ourIP, dns := c.stats()
			t.Logf("stats: rx=%d tx=%d up=%s ourIP=%s dns=%s", rx, tx, up, ourIP, dns)
			break
		}
	}
	if !dnsAnswered {
		t.Fatalf("no DNS answer came back through the tunnel (rx=%d tx=%d)", c.rx.Load(), c.tx.Load())
	}

	// Exercise the same TCP/IP stack as the app's proxies, with DNS inside SSTP.
	st, err := newStack(c, &Config{IPv4: c.conn.ourIP.String()}, dst.String(), 1280)
	if err != nil {
		t.Fatal(err)
	}
	defer st.Close()
	transport := &http.Transport{Proxy: nil, DialContext: st.dial, DisableKeepAlives: true}
	defer transport.CloseIdleConnections()
	httpClient := &http.Client{Transport: transport, Timeout: 20 * time.Second}
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, "https://example.com/", nil)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := httpClient.Do(req)
	if err != nil {
		t.Fatalf("HTTPS through SSTP: %v", err)
	}
	defer resp.Body.Close()
	body, err := io.ReadAll(io.LimitReader(resp.Body, 1<<20))
	if err != nil || resp.StatusCode != http.StatusOK || len(body) == 0 {
		t.Fatalf("HTTPS through SSTP: status=%d bytes=%d err=%v", resp.StatusCode, len(body), err)
	}
	t.Logf("HTTPS response received inside the tunnel: status=%d bytes=%d", resp.StatusCode, len(body))
}

// buildIPv4UDP builds a minimal IPv4/UDP datagram with correct checksums.
func buildIPv4UDP(src, dst net.IP, sport, dport uint16, payload []byte) ([]byte, error) {
	total := 20 + 8 + len(payload)
	pkt := make([]byte, total)
	pkt[0] = 0x45
	binary.BigEndian.PutUint16(pkt[2:4], uint16(total))
	binary.BigEndian.PutUint16(pkt[4:6], 0x1234)
	pkt[8] = 64
	pkt[9] = 17
	copy(pkt[12:16], src.To4())
	copy(pkt[16:20], dst.To4())
	binary.BigEndian.PutUint16(pkt[10:12], checksum16(pkt[:20]))

	udp := pkt[20:]
	binary.BigEndian.PutUint16(udp[0:2], sport)
	binary.BigEndian.PutUint16(udp[2:4], dport)
	binary.BigEndian.PutUint16(udp[4:6], uint16(8+len(payload)))
	copy(udp[8:], payload)

	// UDP checksum over the pseudo header. A zero checksum is legal for IPv4,
	// and the tunnel accepts it, so this is a convenience not a requirement.
	sum := uint32(0)
	for _, part := range [][]byte{src.To4(), dst.To4(), {0, 17}, {byte(len(udp) >> 8), byte(len(udp))}, udp} {
		for i := 0; i+1 < len(part); i += 2 {
			sum += uint32(part[i])<<8 | uint32(part[i+1])
		}
		if len(part)%2 == 1 {
			sum += uint32(part[len(part)-1]) << 8
		}
	}
	for sum>>16 != 0 {
		sum = (sum & 0xFFFF) + (sum >> 16)
	}
	binary.BigEndian.PutUint16(udp[6:8], ^uint16(sum))
	return pkt, nil
}

func checksum16(b []byte) uint16 {
	sum := uint32(0)
	for i := 0; i+1 < len(b); i += 2 {
		sum += uint32(b[i])<<8 | uint32(b[i+1])
	}
	if len(b)%2 == 1 {
		sum += uint32(b[len(b)-1]) << 8
	}
	for sum>>16 != 0 {
		sum = (sum & 0xFFFF) + (sum >> 16)
	}
	return ^uint16(sum)
}
