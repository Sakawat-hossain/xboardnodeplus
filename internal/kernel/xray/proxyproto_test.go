package xray

import (
	"io"
	"net"
	"net/netip"
	"testing"
	"time"

	proxyproto "github.com/pires/go-proxyproto"

	"xboardplus.local/node/internal/config"
	"xboardplus.local/node/internal/kernel"
	"xboardplus.local/node/internal/model"
)

func TestOutboundConfigToXrayExtractsStreamSettings(t *testing.T) {
	oc := model.OutboundConfig{
		Tag:      "exit-vless",
		Protocol: "vless",
		ProxyTag: "upstream-hop",
		Settings: map[string]any{
			"vnext": []any{},
			"streamSettings": map[string]any{
				"network":  "tcp",
				"security": "reality",
			},
		},
	}

	out := outboundConfigToXray(oc)
	if out["proxySettings"] == nil {
		t.Fatal("expected proxySettings")
	}
	ss, ok := out["streamSettings"].(map[string]any)
	if !ok || ss["security"] != "reality" {
		t.Fatalf("expected extracted streamSettings, got %#v", out["streamSettings"])
	}
	settings := out["settings"].(M)
	if _, exists := settings["streamSettings"]; exists {
		t.Fatal("streamSettings should not remain inside settings")
	}
}

func TestShouldUseXrayProxyBridge(t *testing.T) {
	nc := &model.NodeSpec{
		Protocol:                  "vless",
		AcceptProxyProtocol:       true,
		ProxyProtocolTrustedCIDRs: []string{"192.0.2.10/32"},
	}
	prefixes, use, err := shouldUseXrayProxyBridge(config.KernelConfig{}, nc)
	if err != nil || !use || len(prefixes) != 1 {
		t.Fatalf("expected bridge enabled for vless with trusted CIDR, got prefixes=%v use=%v err=%v", prefixes, use, err)
	}

	nc.Protocol = "hysteria"
	_, use, err = shouldUseXrayProxyBridge(config.KernelConfig{}, nc)
	if err != nil || use {
		t.Fatalf("expected bridge disabled for hysteria UDP, got use=%v err=%v", use, err)
	}

	// Verify hysteria inbound config omits acceptProxyProtocol.
	hys := buildInbound(&model.NodeSpec{Protocol: "hysteria", Version: 2, ServerPort: 8443, AcceptProxyProtocol: true}, nil, kernel.TLSCert{})
	if hys == nil {
		t.Fatal("expected hysteria inbound")
	}
	ss := hys["streamSettings"].(M)
	if sockopt, ok := ss["sockopt"].(M); ok {
		if _, hasPP := sockopt["acceptProxyProtocol"]; hasPP {
			t.Fatal("hysteria sockopt must not contain acceptProxyProtocol")
		}
	}
}

func TestXrayProxyProtoBridgeEnforcesTrustedCIDR(t *testing.T) {
	backendLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer backendLn.Close()
	ppBackend := &proxyproto.Listener{Listener: backendLn}

	receivedSrc := make(chan string, 1)
	go func() {
		for {
			c, err := ppBackend.Accept()
			if err != nil {
				return
			}
			go func(conn net.Conn) {
				defer conn.Close()
				receivedSrc <- conn.RemoteAddr().String()
				_, _ = io.Copy(io.Discard, conn)
			}(c)
		}
	}()

	// Case 1: Trusted loopback peer -> accepted & forwards verified spoof-proof client IP via PROXY v2.
	p, err := reserveLoopbackPort()
	if err != nil {
		t.Fatal(err)
	}
	trusted := []netip.Prefix{netip.MustParsePrefix("127.0.0.0/8")}
	bridge, err := startXrayProxyProtoBridge("127.0.0.1", p, backendLn.Addr().String(), trusted)
	if err != nil {
		t.Fatal(err)
	}
	defer bridge.Close()

	client, err := net.DialTimeout("tcp", bridge.listenAddr, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	hdr := &proxyproto.Header{
		Version:           2,
		Command:           proxyproto.PROXY,
		TransportProtocol: proxyproto.TCPv4,
		SourceAddr:        &net.TCPAddr{IP: net.ParseIP("198.51.100.77"), Port: 54321},
		DestinationAddr:   &net.TCPAddr{IP: net.ParseIP("203.0.113.10"), Port: 443},
	}
	if _, err := hdr.WriteTo(client); err != nil {
		t.Fatal(err)
	}
	_, _ = client.Write([]byte("ping"))
	_ = client.Close()

	select {
	case src := <-receivedSrc:
		if src != "198.51.100.77:54321" {
			t.Fatalf("forwarded RemoteAddr = %q, want 198.51.100.77:54321", src)
		}
	case <-time.After(2 * time.Second):
		t.Fatal("timed out waiting for bridged connection")
	}

	// Case 2: Untrusted CIDR -> bridge rejects before backend receives anything.
	bridge.Close()
	p2, err := reserveLoopbackPort()
	if err != nil {
		t.Fatal(err)
	}
	untrustedOnly := []netip.Prefix{netip.MustParsePrefix("198.51.100.0/24")}
	bridge2, err := startXrayProxyProtoBridge("127.0.0.1", p2, backendLn.Addr().String(), untrustedOnly)
	if err != nil {
		t.Fatal(err)
	}
	defer bridge2.Close()

	c2, err := net.DialTimeout("tcp", bridge2.listenAddr, 2*time.Second)
	if err == nil {
		_ = c2.SetReadDeadline(time.Now().Add(time.Second))
		buf := make([]byte, 16)
		_, readErr := c2.Read(buf)
		_ = c2.Close()
		if readErr == nil {
			t.Fatal("expected rejected connection to close immediately")
		}
	}
}

func TestXrayProxyProtoBridgeRejectsLocalCommandHeader(t *testing.T) {
	backendLn, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	defer backendLn.Close()

	forwarded := make(chan struct{}, 1)
	go func() {
		c, err := backendLn.Accept()
		if err == nil {
			_ = c.Close()
			forwarded <- struct{}{}
		}
	}()

	port, err := reserveLoopbackPort()
	if err != nil {
		t.Fatal(err)
	}
	trusted := []netip.Prefix{netip.MustParsePrefix("127.0.0.1/32")}
	bridge, err := startXrayProxyProtoBridge("127.0.0.1", port, backendLn.Addr().String(), trusted)
	if err != nil {
		t.Fatal(err)
	}
	defer bridge.Close()

	c, err := net.DialTimeout("tcp", bridge.listenAddr, 2*time.Second)
	if err != nil {
		t.Fatal(err)
	}
	defer c.Close()

	localHdr := &proxyproto.Header{
		Version: 2,
		Command: proxyproto.LOCAL,
	}
	if _, err := localHdr.WriteTo(c); err != nil {
		t.Fatal(err)
	}
	_, _ = c.Write([]byte("should-not-forward"))

	select {
	case <-forwarded:
		t.Fatal("PROXY v2 LOCAL command must be rejected and not forwarded to backend")
	case <-time.After(150 * time.Millisecond):
	}
}
