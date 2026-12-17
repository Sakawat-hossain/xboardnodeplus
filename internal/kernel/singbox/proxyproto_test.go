package singbox

import (
	"context"
	"encoding/binary"
	"fmt"
	"io"
	"net"
	"testing"
	"time"

	proxyproto "github.com/pires/go-proxyproto"

	"xboardplus.local/node/internal/admission"
	"xboardplus.local/node/internal/config"
	"xboardplus.local/node/internal/kernel"
	"xboardplus.local/node/internal/model"
)

func reserveFreeTCPPort(t *testing.T) int {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("reserve port: %v", err)
	}
	port := ln.Addr().(*net.TCPAddr).Port
	_ = ln.Close()
	return port
}

func startEchoTCPServer(t *testing.T) (net.Listener, *net.TCPAddr) {
	t.Helper()
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatalf("echo listen: %v", err)
	}
	t.Cleanup(func() { _ = ln.Close() })
	go func() {
		for {
			c, err := ln.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				_, _ = io.Copy(conn, conn)
			}(c)
		}
	}()
	return ln, ln.Addr().(*net.TCPAddr)
}

func buildVLESSRequestHeader(uuidBytes [16]byte, dstIP net.IP, dstPort int) []byte {
	// Version (1B=0x00) + UUID (16B) + AddonsLen (1B=0) + Cmd (1B=TCP 0x01) + Port (2B BE) + AddrType (1B=IPv4 0x01) + IP (4B)
	buf := make([]byte, 26)
	buf[0] = 0x00
	copy(buf[1:17], uuidBytes[:])
	buf[17] = 0x00
	buf[18] = 0x01
	binary.BigEndian.PutUint16(buf[19:21], uint16(dstPort))
	buf[21] = 0x01
	copy(buf[22:26], dstIP.To4())
	return buf
}

func TestSingBoxProxyProtoBridge_VLESSAndDeviceLimit(t *testing.T) {
	_, echoAddr := startEchoTCPServer(t)
	port := reserveFreeTCPPort(t)

	uuidStr := "aaaaaaaa-1111-2222-3333-444444444444"
	uuidBytes := [16]byte{0xaa, 0xaa, 0xaa, 0xaa, 0x11, 0x11, 0x22, 0x22, 0x33, 0x33, 0x44, 0x44, 0x44, 0x44, 0x44, 0x44}
	users := []model.UserSpec{
		{ID: 7, UUID: uuidStr, DeviceLimit: 1},
	}

	mgr := admission.New(nil)
	sb := New(config.KernelConfig{Type: "singbox", LogLevel: "warn"})
	sb.SetSessionManager(mgr)
	sb.SetDeviceLimitFunc(func(userUUID string) (int, bool) {
		if userUUID == uuidStr {
			return 1, true
		}
		return 0, false
	})

	nc := &model.NodeSpec{
		Protocol:            "vless",
		ServerPort:          port,
		Network:             "tcp",
		AcceptProxyProtocol: true,
		// Allow local echo destination through sing-box's SSRF block rule for this loopback test.
		CustomRoutes: []map[string]any{
			{"outbound": "direct", "ip_cidr": []string{"127.0.0.1/32"}},
		},
	}

	if err := sb.Start(nc, users, kernel.TLSCert{}); err != nil {
		t.Fatalf("SingBox.Start failed: %v", err)
	}
	t.Cleanup(func() { sb.Stop() })

	addr := fmt.Sprintf("127.0.0.1:%d", port)
	vlessReq := buildVLESSRequestHeader(uuidBytes, net.ParseIP("127.0.0.1"), echoAddr.Port)

	// 1. Direct connection WITHOUT PROXY v2 header must be rejected.
	rawConn, err := net.DialTimeout("tcp", addr, 2*time.Second)
	if err != nil {
		t.Fatalf("dial without PROXY header: %v", err)
	}
	_ = rawConn.SetDeadline(time.Now().Add(2 * time.Second))
	_, _ = rawConn.Write(vlessReq)
	_, _ = rawConn.Write([]byte("should-fail"))
	resp := make([]byte, 32)
	if n, err := rawConn.Read(resp); err == nil && n > 0 {
		_ = rawConn.Close()
		t.Fatalf("expected connection without PROXY v2 header to be rejected, got %d bytes", n)
	}
	_ = rawConn.Close()

	// 2. Connection WITH valid PROXY v2 header claiming 203.0.113.42 succeeds and tracks that real IP.
	c1, err := net.DialTimeout("tcp", addr, 2*time.Second)
	if err != nil {
		t.Fatalf("dial c1: %v", err)
	}
	defer c1.Close()
	_ = c1.SetDeadline(time.Now().Add(3 * time.Second))

	hdr1 := proxyproto.HeaderProxyFromAddrs(2, &net.TCPAddr{IP: net.ParseIP("203.0.113.42"), Port: 41001}, &net.TCPAddr{IP: net.ParseIP("127.0.0.1"), Port: port})
	if _, err := hdr1.WriteTo(c1); err != nil {
		t.Fatalf("write PROXY v2 header c1: %v", err)
	}
	if _, err := c1.Write(append(vlessReq, []byte("hello-proxyproto")...)); err != nil {
		t.Fatalf("write VLESS request c1: %v", err)
	}

	// Expect VLESS 2-byte response header (0x00 0x00) + echoed payload.
	wantTail := "hello-proxyproto"
	got := make([]byte, 2+len(wantTail))
	if _, err := io.ReadFull(c1, got); err != nil {
		t.Fatalf("read echoed VLESS response: %v", err)
	}
	if got[0] != 0x00 || string(got[2:]) != wantTail {
		t.Fatalf("unexpected VLESS echo response: %x (%q)", got, string(got[2:]))
	}

	// Verify tracker recorded spoofed real IP 203.0.113.42, not 127.0.0.1.
	_, alive, _, err := sb.GetUserTraffic(context.Background())
	if err != nil {
		t.Fatalf("GetUserTraffic failed: %v", err)
	}
	ipSet := alive[7]
	if len(ipSet) != 1 || !ipSet["203.0.113.42"] {
		t.Fatalf("expected tracked alive IP map[203.0.113.42:true], got %v", ipSet)
	}

	// 3. Second simultaneous connection from a DIFFERENT spoofed IP (203.0.113.43) must hit DeviceLimit=1.
	c2, err := net.DialTimeout("tcp", addr, 2*time.Second)
	if err != nil {
		t.Fatalf("dial c2: %v", err)
	}
	defer c2.Close()
	_ = c2.SetDeadline(time.Now().Add(2 * time.Second))

	hdr2 := proxyproto.HeaderProxyFromAddrs(2, &net.TCPAddr{IP: net.ParseIP("203.0.113.43"), Port: 41002}, &net.TCPAddr{IP: net.ParseIP("127.0.0.1"), Port: port})
	if _, err := hdr2.WriteTo(c2); err != nil {
		t.Fatalf("write PROXY v2 header c2: %v", err)
	}
	if _, err := c2.Write(append(vlessReq, []byte("second-device")...)); err != nil {
		t.Fatalf("write VLESS request c2: %v", err)
	}
	buf2 := make([]byte, 32)
	if n, err := c2.Read(buf2); err == nil && n > 2 {
		t.Fatalf("expected second distinct device IP to be denied by DeviceLimit=1, got %q", string(buf2[:n]))
	}

	// 4. Reload keeps bridge healthy and Stop releases the listening port.
	_ = c1.Close()
	_ = c2.Close()
	if err := sb.Reload(nc, users, kernel.TLSCert{}); err != nil {
		t.Fatalf("SingBox.Reload failed: %v", err)
	}
	sb.Stop()

	ln, err := net.Listen("tcp", addr)
	if err != nil {
		t.Fatalf("expected port %d to be released after Stop, listen failed: %v", port, err)
	}
	_ = ln.Close()
}

func TestParseTrustedProxyCIDRs(t *testing.T) {
	prefixes, err := parseTrustedProxyCIDRs(
		[]string{" 198.51.100.10 ", "10.0.0.0/8", ""},
		[]string{"198.51.100.10/32", "2001:db8::/32"},
	)
	if err != nil {
		t.Fatalf("unexpected error: %v", err)
	}
	if len(prefixes) != 3 {
		t.Fatalf("expected 3 deduplicated prefixes, got %d (%v)", len(prefixes), prefixes)
	}
	if _, err := parseTrustedProxyCIDRs([]string{"not-an-ip"}); err == nil {
		t.Fatal("expected error for invalid IP/CIDR")
	}
}

func TestSingBoxProxyProtoBridge_TrustedCIDRs(t *testing.T) {
	_, echoAddr := startEchoTCPServer(t)
	port := reserveFreeTCPPort(t)

	uuidStr := "aaaaaaaa-1111-2222-3333-444444444444"
	uuidBytes := [16]byte{0xaa, 0xaa, 0xaa, 0xaa, 0x11, 0x11, 0x22, 0x22, 0x33, 0x33, 0x44, 0x44, 0x44, 0x44, 0x44, 0x44}
	users := []model.UserSpec{{ID: 7, UUID: uuidStr}}

	sb := New(config.KernelConfig{Type: "singbox", LogLevel: "warn"})
	nc := &model.NodeSpec{
		Protocol:                  "vless",
		ServerPort:                port,
		Network:                   "tcp",
		AcceptProxyProtocol:       true,
		ProxyProtocolTrustedCIDRs: []string{"198.51.100.0/24"},
		CustomRoutes: []map[string]any{
			{"outbound": "direct", "ip_cidr": []string{"127.0.0.1/32"}},
		},
	}
	if err := sb.Start(nc, users, kernel.TLSCert{}); err != nil {
		t.Fatalf("SingBox.Start failed: %v", err)
	}
	t.Cleanup(func() { sb.Stop() })

	addr := fmt.Sprintf("127.0.0.1:%d", port)
	vlessReq := buildVLESSRequestHeader(uuidBytes, net.ParseIP("127.0.0.1"), echoAddr.Port)
	hdr := proxyproto.HeaderProxyFromAddrs(2, &net.TCPAddr{IP: net.ParseIP("203.0.113.55"), Port: 41005}, &net.TCPAddr{IP: net.ParseIP("127.0.0.1"), Port: port})

	// 1. Connection from untrusted 127.0.0.1 must be rejected even with a valid PROXY v2 header.
	c1, err := net.DialTimeout("tcp", addr, 2*time.Second)
	if err == nil {
		_ = c1.SetDeadline(time.Now().Add(time.Second))
		_, _ = hdr.WriteTo(c1)
		_, _ = c1.Write(append(vlessReq, []byte("blocked")...))
		buf := make([]byte, 32)
		n, rErr := c1.Read(buf)
		_ = c1.Close()
		if rErr == nil && n > 0 {
			t.Fatalf("expected untrusted peer 127.0.0.1 to be rejected, got %d bytes", n)
		}
	}

	// 2. Reload adding 127.0.0.1 to trusted CIDRs -> connection succeeds and echoes cleanly.
	ncAllowed := *nc
	ncAllowed.ProxyProtocolTrustedCIDRs = []string{"127.0.0.1"}
	if err := sb.Reload(&ncAllowed, users, kernel.TLSCert{}); err != nil {
		t.Fatalf("SingBox.Reload failed: %v", err)
	}

	c2, err := net.DialTimeout("tcp", addr, 2*time.Second)
	if err != nil {
		t.Fatalf("dial after trusted reload: %v", err)
	}
	defer c2.Close()
	_ = c2.SetDeadline(time.Now().Add(3 * time.Second))
	if _, err := hdr.WriteTo(c2); err != nil {
		t.Fatalf("write header c2: %v", err)
	}
	if _, err := c2.Write(append(vlessReq, []byte("trusted-ok")...)); err != nil {
		t.Fatalf("write payload c2: %v", err)
	}
	got := make([]byte, 2+len("trusted-ok"))
	if _, err := io.ReadFull(c2, got); err != nil {
		t.Fatalf("read echoed response: %v", err)
	}
	if string(got[2:]) != "trusted-ok" {
		t.Fatalf("unexpected echo payload: %q", string(got[2:]))
	}
}

func TestSingBoxProxyProtoBridgeRejectsLocalCommand(t *testing.T) {
	srvConn, cliConn := net.Pipe()
	defer cliConn.Close()

	ln := &fakeSingleConnListener{conn: srvConn}
	ppLn := &proxyproto.Listener{
		Listener: ln,
		ConnPolicy: func(connPolicy proxyproto.ConnPolicyOptions) (proxyproto.Policy, error) {
			return proxyproto.REQUIRE, nil
		},
	}
	bridge := &proxyProtoBridge{rawLn: ln, ppLn: ppLn}
	go func() {
		defer srvConn.Close()
		hdr := &proxyproto.Header{Version: 2, Command: proxyproto.LOCAL}
		_, _ = hdr.WriteTo(cliConn)
	}()

	c, err := ppLn.Accept()
	if err != nil {
		t.Fatalf("ppLn.Accept failed: %v", err)
	}
	bridge.handleRawConn(c)
	// handleRawConn closes conn when Command != PROXY so subsequent Write on cliConn fails or sees EOF.
	_ = cliConn.SetReadDeadline(time.Now().Add(time.Second))
	buf := make([]byte, 1)
	if _, rErr := cliConn.Read(buf); rErr == nil {
		t.Fatal("expected connection with LOCAL PROXY header to be closed")
	}
}

type fakeSingleConnListener struct {
	conn net.Conn
	used bool
}

func (f *fakeSingleConnListener) Accept() (net.Conn, error) {
	if f.used {
		return nil, io.EOF
	}
	f.used = true
	return f.conn, nil
}
func (f *fakeSingleConnListener) Close() error   { return nil }
func (f *fakeSingleConnListener) Addr() net.Addr { return &net.TCPAddr{IP: net.ParseIP("127.0.0.1"), Port: 443} }
