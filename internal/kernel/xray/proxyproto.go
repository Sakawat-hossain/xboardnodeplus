package xray

import (
	"fmt"
	"io"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"time"

	proxyproto "github.com/pires/go-proxyproto"

	"xboardplus.local/node/internal/config"
	"xboardplus.local/node/internal/model"
)

const proxyHeaderReadTimeout = 5 * time.Second

// xrayProxyProtoBridge enforces proxy_protocol_trusted_cidrs on incoming TCP connections
// using go-proxyproto (REQUIRE for trusted peers, REJECT for untrusted peers) and relays
// the verified client address via PROXY Protocol v2 to Xray's loopback inbound.
type xrayProxyProtoBridge struct {
	listenAddr string
	targetAddr string
	rawLn      net.Listener
	ppLn       *proxyproto.Listener

	stopOnce sync.Once
	closed   chan struct{}
	wg       sync.WaitGroup
}

func parseTrustedProxyCIDRs(lists ...[]string) ([]netip.Prefix, error) {
	seen := make(map[netip.Prefix]struct{})
	var prefixes []netip.Prefix
	for _, list := range lists {
		for _, raw := range list {
			s := strings.TrimSpace(raw)
			if s == "" {
				continue
			}
			var p netip.Prefix
			if strings.Contains(s, "/") {
				parsed, err := netip.ParsePrefix(s)
				if err != nil {
					return nil, fmt.Errorf("invalid proxy_protocol_trusted_cidrs entry %q: %w", s, err)
				}
				p = netip.PrefixFrom(parsed.Addr().Unmap(), parsed.Bits()).Masked()
				if parsed.Addr().Is4In6() {
					p = netip.PrefixFrom(parsed.Addr().Unmap(), parsed.Bits()-96).Masked()
				}
			} else {
				addr, err := netip.ParseAddr(s)
				if err != nil {
					return nil, fmt.Errorf("invalid proxy_protocol_trusted_cidrs IP %q: %w", s, err)
				}
				addr = addr.Unmap()
				p = netip.PrefixFrom(addr, addr.BitLen())
			}
			if _, ok := seen[p]; !ok {
				seen[p] = struct{}{}
				prefixes = append(prefixes, p)
			}
		}
	}
	return prefixes, nil
}

func isTrustedProxyPeer(addr net.Addr, trusted []netip.Prefix) bool {
	if len(trusted) == 0 {
		return true
	}
	if addr == nil {
		return false
	}
	var ip netip.Addr
	switch a := addr.(type) {
	case *net.TCPAddr:
		ip = a.AddrPort().Addr().Unmap()
	default:
		ap, err := netip.ParseAddrPort(addr.String())
		if err != nil {
			parsed, err := netip.ParseAddr(addr.String())
			if err != nil {
				return false
			}
			ip = parsed.Unmap()
		} else {
			ip = ap.Addr().Unmap()
		}
	}
	for _, p := range trusted {
		if p.Contains(ip) {
			return true
		}
	}
	return false
}

func shouldUseXrayProxyBridge(kcfg config.KernelConfig, nc *model.NodeSpec) ([]netip.Prefix, bool, error) {
	if nc == nil || !nc.GetProxyProtocol() || strings.EqualFold(nc.Protocol, "hysteria") {
		return nil, false, nil
	}
	prefixes, err := parseTrustedProxyCIDRs(nc.ProxyProtocolTrustedCIDRs, kcfg.ProxyProtocolTrustedCIDRs)
	if err != nil {
		return nil, false, err
	}
	if len(prefixes) == 0 {
		return nil, false, nil
	}
	return prefixes, true, nil
}

func reserveLoopbackPort() (int, error) {
	ln, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		return 0, err
	}
	defer ln.Close()
	addr, ok := ln.Addr().(*net.TCPAddr)
	if !ok {
		return 0, fmt.Errorf("unexpected loopback listener address %T", ln.Addr())
	}
	return addr.Port, nil
}

func startXrayProxyProtoBridge(listenIP string, listenPort int, targetAddr string, trusted []netip.Prefix) (*xrayProxyProtoBridge, error) {
	host := strings.TrimSpace(listenIP)
	if host == "" {
		host = "0.0.0.0"
	}
	listenAddr := net.JoinHostPort(host, strconv.Itoa(listenPort))
	rawLn, err := net.Listen("tcp", listenAddr)
	if err != nil {
		return nil, fmt.Errorf("xray proxyproto listen %s: %w", listenAddr, err)
	}

	trustedCopy := make([]netip.Prefix, len(trusted))
	copy(trustedCopy, trusted)

	ppLn := &proxyproto.Listener{
		Listener:          rawLn,
		ReadHeaderTimeout: proxyHeaderReadTimeout,
		Policy: func(upstream net.Addr) (proxyproto.Policy, error) {
			if !isTrustedProxyPeer(upstream, trustedCopy) {
				return proxyproto.REJECT, nil
			}
			return proxyproto.REQUIRE, nil
		},
	}

	b := &xrayProxyProtoBridge{
		listenAddr: rawLn.Addr().String(),
		targetAddr: targetAddr,
		rawLn:      rawLn,
		ppLn:       ppLn,
		closed:     make(chan struct{}),
	}

	b.wg.Add(1)
	go b.serve()
	return b, nil
}

func (b *xrayProxyProtoBridge) serve() {
	defer b.wg.Done()
	for {
		c, err := b.ppLn.Accept()
		if err != nil {
			select {
			case <-b.closed:
				return
			default:
				continue
			}
		}
		b.wg.Add(1)
		go b.handleConn(c)
	}
}

func (b *xrayProxyProtoBridge) handleConn(c net.Conn) {
	defer b.wg.Done()
	defer c.Close()

	if ppConn, ok := c.(*proxyproto.Conn); ok {
		hdr := ppConn.ProxyHeader()
		if hdr == nil || hdr.Command != proxyproto.PROXY {
			return
		}
	}

	up, err := net.DialTimeout("tcp", b.targetAddr, 5*time.Second)
	if err != nil {
		return
	}
	defer up.Close()

	hdr := proxyproto.HeaderProxyFromAddrs(2, c.RemoteAddr(), c.LocalAddr())
	if hdr != nil {
		_ = up.SetWriteDeadline(time.Now().Add(5 * time.Second))
		if _, err := hdr.WriteTo(up); err != nil {
			return
		}
		_ = up.SetWriteDeadline(time.Time{})
	}

	done := make(chan struct{}, 2)
	copySide := func(dst, src net.Conn) {
		_, _ = io.Copy(dst, src)
		if tc, ok := dst.(*net.TCPConn); ok {
			_ = tc.CloseWrite()
		}
		_ = dst.SetReadDeadline(time.Now().Add(30 * time.Second))
		done <- struct{}{}
	}
	go copySide(up, c)
	go copySide(c, up)
	<-done
	<-done
}

func (b *xrayProxyProtoBridge) Close() {
	if b == nil {
		return
	}
	b.stopOnce.Do(func() {
		close(b.closed)
		_ = b.ppLn.Close()
		b.wg.Wait()
	})
}
