package xray

import (
	"context"
	"io"
	"net/netip"

	"reflect"

	"sync"
	"sync/atomic"
	_ "unsafe"

	xrayDispatcher "github.com/xtls/xray-core/app/dispatcher"
	"github.com/xtls/xray-core/common"
	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/common/net"
	"github.com/xtls/xray-core/common/session"
	"github.com/xtls/xray-core/features/routing"
	"github.com/xtls/xray-core/transport"

	"xboardplus.local/node/internal/admission"
	"xboardplus.local/node/internal/nlog"
)

// Access xray's internal config creator registry so we can replace the
// default dispatcher factory with ours. This runs AFTER xray's init()
// functions because our package imports xray (dependency order guarantee).
//
//go:linkname typeCreatorRegistry github.com/xtls/xray-core/common.typeCreatorRegistry
var typeCreatorRegistry map[reflect.Type]common.ConfigCreator

var origDispatcherFactory common.ConfigCreator

// globalLimitDispatcher is set when the factory creates a LimitDispatcher.
// The Xray kernel reads it to configure limits and get connections.
var globalLimitDispatcher atomic.Pointer[LimitDispatcher]

func init() {
	configType := reflect.TypeOf((*xrayDispatcher.Config)(nil))
	origDispatcherFactory = typeCreatorRegistry[configType]
	typeCreatorRegistry[configType] = limitDispatcherFactory
}

func limitDispatcherFactory(ctx context.Context, config interface{}) (interface{}, error) {
	orig, err := origDispatcherFactory(ctx, config)
	if err != nil {
		return nil, err
	}
	inner, ok := orig.(routing.Dispatcher)
	if !ok {
		return orig, nil
	}
	ld := &LimitDispatcher{
		inner:      orig,
		innerDisp:  inner,
		limitedIPs: make(map[string]map[string]int),
	}
	globalLimitDispatcher.Store(ld)
	nlog.Core().Debug("xray: limit dispatcher installed")
	return ld, nil
}

// LimitDispatcher wraps xray's DefaultDispatcher to enforce per-user
// admission checks before a request is dispatched into xray-core.
//
// It preserves transport.Link.Reader. Xray's
// mux/XUDP close path requires the original concrete *pipe.Reader to remain
// intact. Writer lifecycle tracking and the inbound socket close handle allow
// explicit revocation, including paths that splice around the pipes.
type LimitDispatcher struct {
	sessions     *admission.Manager
	ownsSessions bool
	active       map[*admission.Session]bool
	inner        interface{}        // original DefaultDispatcher (Feature + Dispatcher)
	innerDisp    routing.Dispatcher // same object, typed as Dispatcher

	// limitedUsers: users with device limit > 0, protected by mu.
	// First-admitted sources retain local slots until released.
	mu           sync.RWMutex
	limitedIPs   map[string]map[string]int // email → sourceIP → refcount
	deviceLimits map[string]int            // email → max devices
	emailToUID   map[string]int            // email → panel user ID

	connCount atomic.Int64 // total active connections tracked by dispatcher
}

// ─── routing.Dispatcher ──────────────────────────────────────────────────────

func (d *LimitDispatcher) Dispatch(ctx context.Context, dest net.Destination) (*transport.Link, error) {
	email, sourceIP, isTCP, reservation, err := d.identifyAndCheck(ctx, dest)
	if err != nil {
		return nil, err
	}

	link, err := d.innerDisp.Dispatch(ctx, dest)
	if err != nil {
		if email != "" {
			d.delConn(email, sourceIP)
		}
		if reservation != nil {
			reservation.Release()
		}
		return nil, err
	}

	if email != "" {
		d.trackSessionLink(link, email, sourceIP, isTCP, reservation, session.InboundFromContext(ctx).Conn)
	}
	return link, nil
}

func (d *LimitDispatcher) DispatchLink(ctx context.Context, dest net.Destination, link *transport.Link) error {
	email, sourceIP, isTCP, reservation, err := d.identifyAndCheck(ctx, dest)
	if err != nil {
		return err
	}

	if email != "" {
		d.trackSessionLink(link, email, sourceIP, isTCP, reservation, session.InboundFromContext(ctx).Conn)
	}
	err = d.innerDisp.DispatchLink(ctx, dest, link)
	if err != nil && reservation != nil {
		reservation.Close()
	}
	return err
}

// identifyAndCheck extracts user identity from the session context, enforces
// device limits, and returns the user's email, source IP, and TCP flag.
// Returns a non-nil error only when the connection should be rejected.
func (d *LimitDispatcher) identifyAndCheck(ctx context.Context, dest net.Destination) (email, sourceIP string, isTCP bool, reservation *admission.Session, err error) {
	si := session.InboundFromContext(ctx)
	if si == nil || si.User == nil || si.User.Email == "" {
		return "", "", false, nil, admission.ErrDenied
	}
	email = si.User.Email
	if si.Source.Address == nil || !si.Source.Address.Family().IsIP() {
		return "", "", false, nil, admission.ErrDenied
	}
	if addr, ok := netip.AddrFromSlice(si.Source.Address.IP()); ok {
		sourceIP = addr.Unmap().String()
	} else {
		sourceIP = si.Source.Address.IP().String()
	}
	isTCP = dest.Network == net.Network_TCP
	if d.checkDeviceLimit(email, sourceIP, isTCP) {
		return "", "", false, nil, admission.ErrDenied
	}
	d.mu.RLock()
	m := d.sessions
	uid := d.emailToUID[email]
	d.mu.RUnlock()
	if m == nil {
		d.delConn(email, sourceIP)
		return "", "", false, nil, admission.ErrDenied
	}
	reservation, err = m.Acquire(ctx, uid, sourceIP)
	if err != nil {
		d.delConn(email, sourceIP)
		return "", "", false, nil, err
	}
	return email, sourceIP, isTCP, reservation, nil
}

// trackLink records connection lifecycle without mutating xray-core owned
// transport primitives. This keeps mux/XUDP compatible while still allowing
// the dispatcher to release device-limit state when the link closes.
func (d *LimitDispatcher) trackLink(link *transport.Link, email, sourceIP string, isTCP bool) {
	d.trackSessionLink(link, email, sourceIP, isTCP, nil)
}
func (d *LimitDispatcher) trackSessionLink(link *transport.Link, email, sourceIP string, isTCP bool, reservation *admission.Session, inbound ...io.Closer) {
	d.connCount.Add(1)
	if reservation != nil {
		d.mu.Lock()
		if d.active == nil {
			d.active = make(map[*admission.Session]bool)
		}
		d.active[reservation] = true
		d.mu.Unlock()
	}
	writer := &closeTrackingWriter{Writer: link.Writer, onClose: func() {
		d.delConn(email, sourceIP)
		for {
			count := d.connCount.Load()
			if count <= 0 || d.connCount.CompareAndSwap(count, count-1) {
				break
			}
		}
		if reservation != nil {
			d.mu.Lock()
			delete(d.active, reservation)
			d.mu.Unlock()
			reservation.Release()
		}
	}}
	link.Writer = writer
	// Preserve the original concrete Reader for mux/XUDP; only retain its close handle.
	if reservation != nil {
		var conn io.Closer
		if len(inbound) > 0 {
			conn = inbound[0]
		}
		reservation.Attach(linkCloser{reader: link.Reader, writer: writer, inbound: conn})
	}
}

type linkCloser struct {
	inbound io.Closer
	reader  any
	writer  *closeTrackingWriter
}

func (c linkCloser) Close() error {
	if c.inbound != nil {
		_ = c.inbound.Close()
	}
	common.Interrupt(c.reader)
	c.writer.Interrupt()
	return nil
}
func (d *LimitDispatcher) SetSessionManager(m *admission.Manager) {
	d.mu.Lock()
	d.sessions = m
	d.ownsSessions = false
	d.mu.Unlock()
}

// ─── features.Feature (delegated) ───────────────────────────────────────────

func (d *LimitDispatcher) Type() interface{} { return routing.DispatcherType() }

func (d *LimitDispatcher) Start() error {
	if s, ok := d.inner.(interface{ Start() error }); ok {
		return s.Start()
	}
	return nil
}

func (d *LimitDispatcher) Close() error {
	if c, ok := d.inner.(interface{ Close() error }); ok {
		return c.Close()
	}
	return nil
}

// ─── Limit management (called by Xray kernel) ──────────────────────────────

func (d *LimitDispatcher) UpdateLimits(emailToUID map[string]int, deviceLimits, _ map[string]int) {
	d.mu.Lock()
	if d.sessions == nil {
		d.sessions = admission.New(nil)
		d.ownsSessions = true
	}
	d.emailToUID = emailToUID
	d.deviceLimits = deviceLimits
	if d.limitedIPs == nil {
		d.limitedIPs = make(map[string]map[string]int)
	}
	m, owns := d.sessions, d.ownsSessions
	d.mu.Unlock()
	if owns {
		specs := make([]admission.User, 0, len(emailToUID))
		for email, id := range emailToUID {
			specs = append(specs, admission.User{ID: id, UUID: email, DeviceLimit: deviceLimits[email]})
		}
		m.SetUsers(specs)
	}
}
func (d *LimitDispatcher) ResetConns() {
	d.mu.RLock()
	var sessions []*admission.Session
	for session := range d.active {
		sessions = append(sessions, session)
	}
	d.mu.RUnlock()
	for _, session := range sessions {
		session.Close()
	}
	d.mu.Lock()
	d.limitedIPs = make(map[string]map[string]int)
	d.mu.Unlock()
	d.connCount.Store(0)
}
func (d *LimitDispatcher) GetConnectionState() (map[int]map[string]bool, int) {
	d.mu.RLock()
	defer d.mu.RUnlock()
	result := make(map[int]map[string]bool)
	for email, ips := range d.limitedIPs {
		uid := d.emailToUID[email]
		if uid == 0 {
			continue
		}
		if result[uid] == nil {
			result[uid] = make(map[string]bool)
		}
		for ip, n := range ips {
			if n > 0 {
				result[uid][ip] = true
			}
		}
	}
	return result, int(d.connCount.Load())
}

// ─── Internal helpers ───────────────────────────────────────────────────────

// checkDeviceLimit enforces per-user device limits.
// Fast path: unlimited users use lock-free sync.Map.
// Slow path: limited users use RWMutex with deterministic IP ordering.
func (d *LimitDispatcher) checkDeviceLimit(email, sourceIP string, _ bool) bool {
	d.mu.Lock()
	defer d.mu.Unlock()
	if d.emailToUID[email] == 0 {
		return true
	}
	ips := d.limitedIPs[email]
	if ips == nil {
		ips = make(map[string]int)
		d.limitedIPs[email] = ips
	}
	limit := d.deviceLimits[email]
	if ips[sourceIP] == 0 && limit > 0 && len(ips) >= limit {
		return true
	}
	ips[sourceIP]++ // Reserve TCP and UDP under the same lock; no check/insert gap.
	return false
}
func (d *LimitDispatcher) delConn(email, sourceIP string) {
	d.mu.Lock()
	defer d.mu.Unlock()
	if ips := d.limitedIPs[email]; ips != nil {
		if ips[sourceIP] <= 1 {
			delete(ips, sourceIP)
		} else {
			ips[sourceIP]--
		}
		if len(ips) == 0 {
			delete(d.limitedIPs, email)
		}
	}
}

type closeTrackingWriter struct {
	buf.Writer
	onClose func()
	closed  atomic.Bool
}

func (w *closeTrackingWriter) Close() error {
	if w.closed.CompareAndSwap(false, true) {
		err := common.Close(w.Writer)
		w.onClose()
		return err
	}
	return nil
}

func (w *closeTrackingWriter) Interrupt() {
	if w.closed.CompareAndSwap(false, true) {
		common.Interrupt(w.Writer)
		w.onClose()
	}
}
