package singbox

import (
	"context"
	"errors"
	"fmt"
	"net"
	"net/netip"
	"strconv"
	"strings"
	"sync"
	"time"

	proxyproto "github.com/pires/go-proxyproto"
	"github.com/sagernet/sing-box/adapter"
	boxTLS "github.com/sagernet/sing-box/common/tls"
	singLog "github.com/sagernet/sing-box/log"
	"github.com/sagernet/sing-box/option"
	"github.com/sagernet/sing-box/transport/v2ray"
	E "github.com/sagernet/sing/common/exceptions"
	meta "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"

	"xboardplus.local/node/internal/model"
	"xboardplus.local/node/internal/nlog"
)

const proxyHeaderReadTimeout = 5 * time.Second

// proxyProtoBridge fronts a sing-box TCP/V2Ray inbound with a strict
// go-proxyproto v1/v2 listener because sing-box 1.6+ removed ListenOptions.ProxyProtocol.
// Accepted connections have their real client IP preserved in adapter.InboundContext.Source
// and injected directly into the sing-box inbound via TCPInjectableInbound.NewConnectionEx.
type proxyProtoBridge struct {
	port      int
	rawLn     net.Listener
	ppLn      *proxyproto.Listener
	target    adapter.TCPInjectableInbound
	inbound   string
	inbType   string
	tlsConfig boxTLS.ServerConfig
	transport adapter.V2RayServerTransport

	ctx    context.Context
	cancel context.CancelFunc
	wg     sync.WaitGroup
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
					// Normalize ::ffff:10.0.0.0/104 bits if someone passed IPv4-mapped CIDR.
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

func startProxyProtoBridge(parentCtx context.Context, nc *model.NodeSpec, inb option.Inbound, inbound adapter.Inbound, extraTrustedCIDRs []string) (*proxyProtoBridge, error) {
	target, ok := inbound.(adapter.TCPInjectableInbound)
	if !ok {
		return nil, fmt.Errorf("inbound %s (%s) does not support TCP injection for PROXY protocol", inb.Tag, inb.Type)
	}

	var nodeTrusted []string
	if nc != nil {
		nodeTrusted = nc.ProxyProtocolTrustedCIDRs
	}
	trusted, err := parseTrustedProxyCIDRs(extraTrustedCIDRs, nodeTrusted)
	if err != nil {
		return nil, err
	}

	rawLn, err := net.Listen("tcp", net.JoinHostPort("", strconv.Itoa(nc.ServerPort)))
	if err != nil {
		return nil, fmt.Errorf("listen PROXY protocol on :%d: %w", nc.ServerPort, err)
	}

	ppLn := &proxyproto.Listener{
		Listener: rawLn,
		ConnPolicy: func(opts proxyproto.ConnPolicyOptions) (proxyproto.Policy, error) {
			if !isTrustedProxyPeer(opts.Upstream, trusted) {
				nlog.Core().Warn("rejecting PROXY protocol connection from untrusted source", "upstream", opts.Upstream)
				return proxyproto.REJECT, proxyproto.ErrInvalidUpstream
			}
			return proxyproto.REQUIRE, nil
		},
		ReadHeaderTimeout: proxyHeaderReadTimeout,
	}

	ctx, cancel := context.WithCancel(parentCtx)
	bridge := &proxyProtoBridge{
		port:    nc.ServerPort,
		rawLn:   rawLn,
		ppLn:    ppLn,
		target:  target,
		inbound: inb.Tag,
		inbType: inb.Type,
		ctx:     ctx,
		cancel:  cancel,
	}

	tlsOpts, transportOpts := extractInboundTLSAndTransport(inb.Options)
	if transportOpts != nil && transportOpts.Type != "" {
		logger := singLog.NewNOPFactory().NewLogger(fmt.Sprintf("proxyproto/%s[%s]", inb.Type, inb.Tag))
		if tlsOpts != nil && tlsOpts.Enabled {
			tlsCfg, err := boxTLS.NewServerWithOptions(boxTLS.ServerOptions{
				Context: ctx,
				Logger:  logger,
				Options: *tlsOpts,
			})
			if err != nil {
				bridge.Close()
				return nil, fmt.Errorf("create proxyproto TLS config: %w", err)
			}
			if err := tlsCfg.Start(); err != nil {
				_ = tlsCfg.Close()
				bridge.Close()
				return nil, fmt.Errorf("start proxyproto TLS config: %w", err)
			}
			bridge.tlsConfig = tlsCfg
		}

		transport, err := v2ray.NewServerTransport(ctx, logger, *transportOpts, bridge.tlsConfig, bridge)
		if err != nil {
			bridge.Close()
			return nil, fmt.Errorf("create proxyproto V2Ray transport %s: %w", transportOpts.Type, err)
		}
		bridge.transport = transport

		bridge.wg.Add(1)
		go func() {
			defer bridge.wg.Done()
			if err := transport.Serve(ppLn); err != nil && !E.IsClosed(err) && ctx.Err() == nil {
				nlog.Core().Warn("sing-box proxyproto transport stopped", "tag", inb.Tag, "error", err)
			}
		}()
		nlog.Core().Debug("sing-box proxyproto transport bridge started", "port", nc.ServerPort, "transport", transportOpts.Type)
		return bridge, nil
	}

	bridge.wg.Add(1)
	go bridge.serveRaw()
	nlog.Core().Debug("sing-box proxyproto TCP bridge started", "port", nc.ServerPort)
	return bridge, nil
}

func (b *proxyProtoBridge) serveRaw() {
	defer b.wg.Done()
	backoff := 5 * time.Millisecond
	for {
		conn, err := b.ppLn.Accept()
		if err != nil {
			if b.ctx.Err() != nil || errors.Is(err, net.ErrClosed) || E.IsClosed(err) {
				return
			}
			if ne, ok := err.(net.Error); ok && ne.Temporary() {
				time.Sleep(backoff)
				if backoff < time.Second {
					backoff *= 2
				}
				continue
			}
			nlog.Core().Warn("sing-box proxyproto accept error, backing off", "port", b.port, "error", err)
			time.Sleep(backoff)
			if backoff < time.Second {
				backoff *= 2
			}
			continue
		}
		backoff = 5 * time.Millisecond
		go b.handleRawConn(conn)
	}
}

func (b *proxyProtoBridge) handleRawConn(conn net.Conn) {
	if ppConn, ok := conn.(*proxyproto.Conn); ok {
		hdr := ppConn.ProxyHeader()
		if hdr == nil || hdr.Command != proxyproto.PROXY {
			_ = conn.Close()
			return
		}
	}

	var metadata adapter.InboundContext
	metadata.Inbound = b.inbound
	metadata.InboundType = b.inbType
	metadata.Source = meta.SocksaddrFromNet(conn.RemoteAddr()).Unwrap()
	metadata.OriginDestination = meta.SocksaddrFromNet(conn.LocalAddr()).Unwrap()

	b.target.NewConnectionEx(singLog.ContextWithNewID(b.ctx), conn, metadata, nil)
}

// NewConnectionEx implements adapter.V2RayServerTransportHandler.
func (b *proxyProtoBridge) NewConnectionEx(ctx context.Context, conn net.Conn, source meta.Socksaddr, destination meta.Socksaddr, onClose N.CloseHandlerFunc) {
	if ppConn, ok := conn.(*proxyproto.Conn); ok {
		hdr := ppConn.ProxyHeader()
		if hdr == nil || hdr.Command != proxyproto.PROXY {
			_ = conn.Close()
			return
		}
	}
	var metadata adapter.InboundContext
	metadata.Inbound = b.inbound
	metadata.InboundType = b.inbType
	metadata.Source = source
	metadata.Destination = destination
	b.target.NewConnectionEx(ctx, conn, metadata, onClose)
}

func (b *proxyProtoBridge) Addr() net.Addr {
	if b == nil || b.rawLn == nil {
		return nil
	}
	return b.rawLn.Addr()
}

func (b *proxyProtoBridge) Close() {
	if b == nil {
		return
	}
	if b.cancel != nil {
		b.cancel()
	}
	if b.ppLn != nil {
		_ = b.ppLn.Close()
	} else if b.rawLn != nil {
		_ = b.rawLn.Close()
	}
	if b.transport != nil {
		_ = b.transport.Close()
	}
	if b.tlsConfig != nil {
		_ = b.tlsConfig.Close()
	}
	b.wg.Wait()
}

func extractInboundTLSAndTransport(opts any) (*option.InboundTLSOptions, *option.V2RayTransportOptions) {
	switch o := opts.(type) {
	case *option.VLESSInboundOptions:
		return o.TLS, o.Transport
	case *option.VMessInboundOptions:
		return o.TLS, o.Transport
	case *option.TrojanInboundOptions:
		return o.TLS, o.Transport
	case *option.HTTPMixedInboundOptions:
		return o.TLS, nil
	case *option.AnyTLSInboundOptions:
		return o.TLS, nil
	default:
		return nil, nil
	}
}
