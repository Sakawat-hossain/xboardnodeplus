package singbox

import (
	"context"
	"io"
	"net"

	"sync"
	"sync/atomic"
	"time"

	"github.com/sagernet/sing-box/adapter"
	"github.com/sagernet/sing/common/buf"
	singM "github.com/sagernet/sing/common/metadata"
	N "github.com/sagernet/sing/common/network"
	"golang.org/x/time/rate"

	"xboardplus.local/node/internal/admission"

	"xboardplus.local/node/internal/nlog"
)

// ipPool caches ipSnapshot maps to reduce allocations.
var ipPool = sync.Pool{
	New: func() interface{} {
		return make(map[string]struct{}, 16)
	},
}

// ─── Per-user statistics ────────────────────────────────────────────────────

// userStats holds per-user traffic counters and alive IP tracking.
// Traffic counters are lock-free atomics (read on every packet).
// IP tracking uses a lightweight mutex (only touched at connect/disconnect).
type userStats struct {
	upload   atomic.Int64
	download atomic.Int64

	mu        sync.RWMutex   // RWMutex for concurrent reads
	ips       map[string]int // sourceIP → refcount (number of active conns from that IP)
	connCount int            // total active connections
}

// addConn registers a new connection from sourceIP.
func (u *userStats) addConn(sourceIP string) {
	u.mu.Lock()
	u.connCount++
	u.ips[sourceIP]++
	u.mu.Unlock()
}

// removeConn unregisters a connection from sourceIP.
func (u *userStats) removeConn(sourceIP string) {
	u.mu.Lock()
	u.connCount--
	u.ips[sourceIP]--
	if u.ips[sourceIP] <= 0 {
		delete(u.ips, sourceIP)
	}
	u.mu.Unlock()
}

// distinctIPs returns the number of distinct IPs currently connected.
func (u *userStats) distinctIPs() int {
	u.mu.Lock()
	n := len(u.ips)
	u.mu.Unlock()
	return n
}

// ipSnapshot returns a pooled copy of the current IP set.
func (u *userStats) ipSnapshot() map[string]struct{} {
	cp := ipPool.Get().(map[string]struct{})
	for k := range cp {
		delete(cp, k)
	}
	u.mu.Lock()
	for ip := range u.ips {
		cp[ip] = struct{}{}
	}
	u.mu.Unlock()
	return cp
}

// releaseIPSnapshot returns the snapshot to pool.
// Large maps are discarded to prevent memory bloat.
func releaseIPSnapshot(m map[string]struct{}) {
	// Discard large maps to prevent pool memory bloat
	if len(m) > 64 {
		return
	}
	ipPool.Put(m)
}

// aliveIPList returns the set of alive IPs as a boolean map (for reporting).
func (u *userStats) aliveIPList() map[string]bool {
	u.mu.Lock()
	defer u.mu.Unlock()
	if len(u.ips) == 0 {
		return nil
	}
	result := make(map[string]bool, len(u.ips))
	for ip := range u.ips {
		result[ip] = true
	}
	return result
}

// ─── ConnTracker ────────────────────────────────────────────────────────────

// ConnTracker provides per-user traffic counting, alive IP tracking, device
// limit gate-keeping, and per-user speed limiting for the sing-box kernel.
//
// Architecture: instead of maintaining a per-connection map (O(connections)),
// it maintains per-user atomic counters and IP refcount sets (O(users)).
// This means:
//   - GetUserTraffic is O(users), not O(connections)
//   - No Snapshot/pending buffer needed
//   - No per-connection map lock contention
//   - Bytes are counted directly into per-user atomics via CountFunc callbacks
//
// The per-connection wrapper (trackedConn) is still needed for:
//   - Hooking into sing's ReadCounter/WriteCounter for zero-copy byte counting
//   - Close callback to decrement IP refcounts
//   - Per-connection rate limit token accumulation (amortized WaitN)
type ConnTracker struct {
	sessions     *admission.Manager
	ownsSessions bool
	usersMu      sync.RWMutex
	users        map[int]*userStats   // userID → stats
	uuidMap      map[string]int       // credential/user key (UUID or naive numeric ID) → userID
	uidToUUID    map[int]string       // userID → canonical UUID (for limit callbacks)
	connMap      map[string]io.Closer // TCP and UDP closers (only for force-close support)

	idCounter atomic.Int64

	// speedLimitFunc resolves a user UUID to a *rate.Limiter.
	speedLimitFunc atomic.Pointer[func(uuid string) *rate.Limiter]

	// deviceLimitFunc resolves a user UUID to their device limit.
	deviceLimitFunc atomic.Pointer[func(uuid string) (int, bool)]

	// Multi-node device state from panel
	globalDevices    map[int]map[string]bool // userID → IP → exists
	globalMu         sync.RWMutex
	globalLastUpdate time.Time
}

// NewConnTracker creates a tracker.
func NewConnTracker(_ int) *ConnTracker {
	return &ConnTracker{
		users:     make(map[int]*userStats),
		uuidMap:   make(map[string]int),
		uidToUUID: make(map[int]string),
		connMap:   make(map[string]io.Closer),
		sessions:  admission.New(nil), ownsSessions: true,
		globalDevices: make(map[int]map[string]bool),
	}
}

// SetSpeedLimitFunc configures the per-user speed limit lookup.
func (t *ConnTracker) SetSpeedLimitFunc(fn func(uuid string) *rate.Limiter) {
	t.speedLimitFunc.Store(&fn)
}

// SetDeviceLimitFunc configures the per-user device limit lookup for gate-keeping.
func (t *ConnTracker) SetDeviceLimitFunc(fn func(uuid string) (int, bool)) {
	t.deviceLimitFunc.Store(&fn)
}

// SetUserMap replaces the UUID→userID mapping and ensures per-user stats
// structs exist for all users. Old users that are no longer present keep
// their stats until their connections drain.
func (t *ConnTracker) UseSessionManager(m *admission.Manager) { t.sessions = m; t.ownsSessions = false }
func (t *ConnTracker) SetUserMap(m map[string]int) {
	t.usersMu.Lock()
	uidToUUID := t.uidToUUID
	t.uuidMap = m
	for _, uid := range m {
		if _, ok := t.users[uid]; !ok {
			t.users[uid] = &userStats{ips: make(map[string]int)}
		}
	}
	t.usersMu.Unlock()

	if t.ownsSessions {
		seen := make(map[int]string, len(m))
		for key, uid := range m {
			if canonical := uidToUUID[uid]; canonical != "" {
				seen[uid] = canonical
			} else if _, exists := seen[uid]; !exists {
				seen[uid] = key
			}
		}
		specs := make([]admission.User, 0, len(seen))
		for uid, limitKey := range seen {
			limit := 0
			if f := t.deviceLimitFunc.Load(); f != nil {
				limit, _ = (*f)(limitKey)
			}
			specs = append(specs, admission.User{ID: uid, UUID: limitKey, DeviceLimit: limit})
		}
		t.sessions.SetUsers(specs)
	}
}

// SetUIDToUUID updates the canonical userID → UUID lookup used to resolve
// speed/device limit callbacks for protocols whose inbound metadata.User
// uses a numeric user ID (e.g., Naive).
func (t *ConnTracker) SetUIDToUUID(m map[int]string) {
	t.usersMu.Lock()
	t.uidToUUID = m
	t.usersMu.Unlock()
}

// UpdateGlobalDevices syncs global device state from panel.
func (t *ConnTracker) UpdateGlobalDevices(users map[int][]string) {
	t.globalMu.Lock()
	t.globalDevices = make(map[int]map[string]bool, len(users))
	for uid, ips := range users {
		m := make(map[string]bool, len(ips))
		for _, ip := range ips {
			m[ip] = true
		}
		t.globalDevices[uid] = m
	}
	t.globalLastUpdate = time.Now()
	t.sessions.UpdateGlobal(users)
	t.globalMu.Unlock()
	nlog.Core().Debug("global device state updated", "users", len(users))
}

// ClearGlobalDevices resets global device state (on WS disconnect).
func (t *ConnTracker) ClearGlobalDevices() {
	t.globalMu.Lock()
	t.globalDevices = make(map[int]map[string]bool)
	t.globalLastUpdate = time.Time{}
	t.sessions.UpdateGlobal(nil)
	t.globalMu.Unlock()
	nlog.Core().Debug("global device state cleared")
}

// ─── adapter.ConnectionTracker ──────────────────────────────────────────────

// RoutedConnection wraps a TCP conn to count bytes per-user, track IPs,
// and optionally rate-limit. Gate-keeps device limits at connection time.
func (t *ConnTracker) RoutedConnection(
	ctx context.Context, conn net.Conn,
	metadata adapter.InboundContext,
	_ adapter.Rule, _ adapter.Outbound,
) net.Conn {
	uuid := metadata.User
	sourceIP := metadata.Source.Addr.String()

	t.usersMu.RLock()
	uid := t.uuidMap[uuid]
	us := t.users[uid]
	limitKey := uuid
	if canonical := t.uidToUUID[uid]; canonical != "" {
		limitKey = canonical
	}
	t.usersMu.RUnlock()

	if t.ownsSessions {
		limit := 0
		if f := t.deviceLimitFunc.Load(); f != nil {
			limit, _ = (*f)(limitKey)
		}
		t.sessions.SetLimit(uid, limit)
	}
	reservation, err := t.sessions.Acquire(ctx, uid, sourceIP)
	if err != nil {
		conn.Close()
		return conn
	}
	if us != nil {
		us.addConn(sourceIP)
	}

	connID := t.nextID()

	var lim *rate.Limiter
	if slf := t.speedLimitFunc.Load(); slf != nil {
		lim = (*slf)(limitKey)
	}

	wrapped := &trackedConn{
		Conn:        conn,
		reservation: reservation,
		tracker:     t,
		us:          us,
		userID:      uid,
		connID:      connID,
		sourceIP:    sourceIP,
		limiter:     lim,
		ctx:         ctx,
	}
	t.usersMu.Lock()
	t.connMap[connID] = wrapped
	t.usersMu.Unlock()
	reservation.Attach(wrapped)
	return wrapped

}

// RoutedPacketConnection wraps UDP with per-user counting (UDP not in connMap).
// Note: UDP connections are NOT stored in connMap because connMap is typed as
// map[string]net.Conn, but PacketConn is a different interface. Force-close
// for UDP connections is handled directly via trackedPacketConn.Close().
func (t *ConnTracker) RoutedPacketConnection(
	ctx context.Context, conn N.PacketConn,
	metadata adapter.InboundContext,
	_ adapter.Rule, _ adapter.Outbound,
) N.PacketConn {
	uuid := metadata.User
	sourceIP := metadata.Source.Addr.String()

	t.usersMu.RLock()
	uid := t.uuidMap[uuid]
	us := t.users[uid]
	limitKey := uuid
	if canonical := t.uidToUUID[uid]; canonical != "" {
		limitKey = canonical
	}
	t.usersMu.RUnlock()

	if t.ownsSessions {
		limit := 0
		if f := t.deviceLimitFunc.Load(); f != nil {
			limit, _ = (*f)(limitKey)
		}
		t.sessions.SetLimit(uid, limit)
	}
	reservation, err := t.sessions.Acquire(ctx, uid, sourceIP)
	if err != nil {
		conn.Close()
		return conn
	}
	if us != nil {
		us.addConn(sourceIP)
	}

	connID := t.nextID()

	var lim *rate.Limiter
	if slf := t.speedLimitFunc.Load(); slf != nil {
		lim = (*slf)(limitKey)
	}

	wrapped := &trackedPacketConn{
		PacketConn:  conn,
		tracker:     t,
		reservation: reservation,
		us:          us,
		userID:      uid,
		connID:      connID,
		sourceIP:    sourceIP,
		limiter:     lim,
		ctx:         ctx,
	}
	t.usersMu.Lock()
	t.connMap[connID] = wrapped
	t.usersMu.Unlock()
	reservation.Attach(wrapped)
	return wrapped

}

// Global snapshots are informational for panel-managed nodes: the authority decides admission.
func (t *ConnTracker) checkDeviceGate(us *userStats, userID int, sourceIP string, limit int) bool {
	if us == nil || limit <= 0 {
		return false
	}
	us.mu.RLock()
	defer us.mu.RUnlock()
	if us.ips[sourceIP] > 0 {
		return false
	}
	t.globalMu.RLock()
	defer t.globalMu.RUnlock()
	ips := make(map[string]bool)
	for ip := range us.ips {
		ips[ip] = true
	}
	for ip := range t.globalDevices[userID] {
		ips[ip] = true
	}
	return !ips[sourceIP] && len(ips) >= limit
}

func (t *ConnTracker) nextID() string {
	return "sb-" + formatInt36(t.idCounter.Add(1))
}

func formatInt36(n int64) string {
	const digits = "0123456789abcdefghijklmnopqrstuvwxyz"
	if n == 0 {
		return "0"
	}
	var buf [13]byte
	i := len(buf)
	for n > 0 {
		i--
		buf[i] = digits[n%36]
		n /= 36
	}
	return string(buf[i:])
}

// ─── Public API ─────────────────────────────────────────────────────────────

// GetUserTraffic returns per-user cumulative traffic and alive IPs.
// This is O(users), not O(connections).
func (t *ConnTracker) GetUserTraffic() (traffic map[int][2]int64, aliveIPs map[int]map[string]bool, connCount int) {
	t.usersMu.RLock()
	traffic = make(map[int][2]int64, len(t.users))
	aliveIPs = make(map[int]map[string]bool, len(t.users))
	for uid, us := range t.users {
		up := us.upload.Load()
		down := us.download.Load()
		if up > 0 || down > 0 {
			traffic[uid] = [2]int64{up, down}
		}

		ips := us.aliveIPList()
		if ips != nil {
			aliveIPs[uid] = ips
		}

		us.mu.Lock()
		connCount += us.connCount
		us.mu.Unlock()
	}
	t.usersMu.RUnlock()
	return
}

// CloseByID force-closes a connection by its ID.
func (t *ConnTracker) CloseByID(id string) bool {
	t.usersMu.RLock()
	conn, ok := t.connMap[id]
	t.usersMu.RUnlock()
	if !ok {
		return false
	}
	if conn != nil {
		conn.Close()
	}
	return true
}

// CloseByUUID force-closes ALL connections for a given user UUID.
func (t *ConnTracker) CloseByUUID(uuid string) int { t.sessions.CloseUUID(uuid); return 0 }

// ActiveCount returns the total number of active connections.
func (t *ConnTracker) ActiveCount() int {
	t.usersMu.RLock()
	total := 0
	for _, us := range t.users {
		us.mu.Lock()
		total += us.connCount
		us.mu.Unlock()
	}
	t.usersMu.RUnlock()
	return total
}

// removeConnRef removes the connection reference from connMap on close.
func (t *ConnTracker) removeConnRef(connID string) {
	t.usersMu.Lock()
	delete(t.connMap, connID)
	t.usersMu.Unlock()
}

// ─── trackedConn (TCP) ──────────────────────────────────────────────────────

// waitRateLimit consumes n tokens from lim in burst-sized chunks without
// violating ReserveN bounds or hanging with rate.InfDuration when n > lim.Burst().
func waitRateLimit(ctx context.Context, lim *rate.Limiter, n int) error {
	if lim == nil || n <= 0 || lim.Limit() == rate.Inf {
		return nil
	}
	if ctx == nil {
		ctx = context.Background()
	}

	remaining := n
	for remaining > 0 {
		burst := lim.Burst()
		if burst <= 0 {
			limit := lim.Limit()
			if limit <= 0 {
				<-ctx.Done()
				return ctx.Err()
			}
			delay := time.Duration(float64(remaining) / float64(limit) * float64(time.Second))
			if delay > 0 {
				timer := time.NewTimer(delay)
				select {
				case <-timer.C:
					timer.Stop()
				case <-ctx.Done():
					timer.Stop()
					return ctx.Err()
				}
			}
			return nil
		}

		chunk := remaining
		if chunk > burst {
			chunk = burst
		}
		if !lim.AllowN(time.Now(), chunk) {
			resv := lim.ReserveN(time.Now(), chunk)
			if !resv.OK() {
				continue
			}
			if delay := resv.Delay(); delay > 0 {
				timer := time.NewTimer(delay)
				select {
				case <-timer.C:
					timer.Stop()
				case <-ctx.Done():
					timer.Stop()
					resv.Cancel()
					return ctx.Err()
				}
			}
		}
		remaining -= chunk
	}
	return nil
}

func writeRateLimited(ctx context.Context, w io.Writer, lim *rate.Limiter, b []byte, onWritten func(int)) (int, error) {
	if lim == nil || len(b) == 0 {
		n, err := w.Write(b)
		if n > 0 && onWritten != nil {
			onWritten(n)
		}
		return n, err
	}

	written := 0
	for written < len(b) {
		end := len(b)
		if burst := lim.Burst(); burst > 0 && end-written > burst {
			end = written + burst
		}
		chunk := b[written:end]
		if err := waitRateLimit(ctx, lim, len(chunk)); err != nil {
			return written, err
		}
		n, err := w.Write(chunk)
		if n > 0 {
			written += n
			if onWritten != nil {
				onWritten(n)
			}
		}
		if err != nil {
			return written, err
		}
		if n == 0 {
			return written, io.ErrShortWrite
		}
	}
	return written, nil
}

func readRateLimited(ctx context.Context, r io.Reader, lim *rate.Limiter, b []byte, onRead func(int)) (int, error) {
	if lim != nil {
		if burst := lim.Burst(); burst > 0 && len(b) > burst {
			b = b[:burst]
		}
	}
	n, err := r.Read(b)
	if n > 0 && onRead != nil {
		onRead(n)
	}
	if n > 0 && lim != nil {
		if werr := waitRateLimit(ctx, lim, n); werr != nil {
			return n, werr
		}
	}
	return n, err
}

// RateLimitedWriter wraps a Writer with non-blocking rate limiting.
type RateLimitedWriter struct {
	writer  io.Writer
	limiter *rate.Limiter
	ctx     context.Context
}

// Write implements io.Writer with chunked rate limiting, preserving full writes.
func (w *RateLimitedWriter) Write(b []byte) (int, error) {
	return writeRateLimited(w.ctx, w.writer, w.limiter, b, nil)
}

// RateLimitedReadCloser wraps a Reader with non-blocking rate limiting.
type RateLimitedReadCloser struct {
	reader  io.Reader
	limiter *rate.Limiter
	ctx     context.Context
}

// Read implements io.Reader with rate limiting.
func (r *RateLimitedReadCloser) Read(b []byte) (int, error) {
	return readRateLimited(r.ctx, r.reader, r.limiter, b, nil)
}

type trackedConn struct {
	reservation *admission.Session
	net.Conn
	tracker  *ConnTracker
	us       *userStats // per-user stats (upload/download atomics + IP tracking)
	userID   int        // user ID for device tracking
	connID   string
	sourceIP string
	limiter  *rate.Limiter
	ctx      context.Context
	closed   atomic.Bool
}

func (c *trackedConn) Read(b []byte) (int, error) {
	return readRateLimited(c.ctx, c.Conn, c.limiter, b, func(n int) {
		if c.us != nil {
			c.us.upload.Add(int64(n)) // 从入站读取 = 用户上传
		}
	})
}

func (c *trackedConn) Write(b []byte) (int, error) {
	return writeRateLimited(c.ctx, c.Conn, c.limiter, b, func(n int) {
		if c.us != nil {
			c.us.download.Add(int64(n)) // 向入站写入 = 用户下载
		}
	})
}

func (c *trackedConn) Close() error {
	if !c.closed.CompareAndSwap(false, true) {
		return nil
	}
	err := c.Conn.Close()
	if c.us != nil {
		c.us.removeConn(c.sourceIP)
	}
	c.tracker.removeConnRef(c.connID)
	if c.reservation != nil {
		c.reservation.Release()
	}
	return err
}

// makeCountFunc builds a CountFunc for zero-copy byte counting via sing's
// ReadCounter/WriteCounter unwrap interfaces.
func (c *trackedConn) makeCountFunc(counter *atomic.Int64) N.CountFunc {
	if c.limiter == nil {
		return func(n int64) { counter.Add(n) }
	}
	return func(n int64) {
		counter.Add(n)
		_ = waitRateLimit(c.ctx, c.limiter, int(n))
	}
}

func (c *trackedConn) UnwrapReader() (io.Reader, []N.CountFunc) {
	if c.us == nil {
		return c.Conn, nil
	}
	return c.Conn, []N.CountFunc{c.makeCountFunc(&c.us.upload)} // 从入站读取 = 用户上传
}

func (c *trackedConn) UnwrapWriter() (io.Writer, []N.CountFunc) {
	if c.us == nil {
		return c.Conn, nil
	}
	return c.Conn, []N.CountFunc{c.makeCountFunc(&c.us.download)} // 向入站写入 = 用户下载
}

func (c *trackedConn) Upstream() any           { return c.Conn }
func (c *trackedConn) ReaderReplaceable() bool { return true }
func (c *trackedConn) WriterReplaceable() bool { return true }

// ─── trackedPacketConn (UDP / QUIC) ─────────────────────────────────────────

type trackedPacketConn struct {
	reservation *admission.Session
	N.PacketConn
	tracker  *ConnTracker
	us       *userStats
	userID   int
	connID   string
	sourceIP string
	limiter  *rate.Limiter
	ctx      context.Context
	closed   atomic.Bool
}

func (c *trackedPacketConn) ReadPacket(buffer *buf.Buffer) (singM.Socksaddr, error) {
	dest, err := c.PacketConn.ReadPacket(buffer)
	if err == nil {
		n := int64(buffer.Len())
		if c.us != nil {
			c.us.upload.Add(n) // 从入站读取 = 用户上传
		}
		if c.limiter != nil {
			if werr := waitRateLimit(c.ctx, c.limiter, int(n)); werr != nil {
				return dest, werr
			}
		}
	}
	return dest, err
}

func (c *trackedPacketConn) WritePacket(buffer *buf.Buffer, dest singM.Socksaddr) error {
	n := int64(buffer.Len())

	if c.limiter != nil {
		if werr := waitRateLimit(c.ctx, c.limiter, int(n)); werr != nil {
			return werr
		}
	}

	err := c.PacketConn.WritePacket(buffer, dest)
	if err == nil && c.us != nil {
		c.us.download.Add(n) // 向入站写入 = 用户下载
	}
	return err
}

func (c *trackedPacketConn) Close() error {
	if !c.closed.CompareAndSwap(false, true) {
		return nil
	}
	err := c.PacketConn.Close()
	if c.us != nil {
		c.us.removeConn(c.sourceIP)
	}
	c.tracker.removeConnRef(c.connID)
	if c.reservation != nil {
		c.reservation.Release()
	}
	return err
}

func (c *trackedPacketConn) makeCountFunc(counter *atomic.Int64) N.CountFunc {
	if c.limiter == nil {
		return func(n int64) { counter.Add(n) }
	}
	return func(n int64) {
		counter.Add(n)
		_ = waitRateLimit(c.ctx, c.limiter, int(n))
	}
}

func (c *trackedPacketConn) UnwrapPacketReader() (N.PacketReader, []N.CountFunc) {
	if c.us == nil {
		return c.PacketConn, nil
	}
	return c.PacketConn, []N.CountFunc{c.makeCountFunc(&c.us.upload)}
}

func (c *trackedPacketConn) UnwrapPacketWriter() (N.PacketWriter, []N.CountFunc) {
	if c.us == nil {
		return c.PacketConn, nil
	}
	return c.PacketConn, []N.CountFunc{c.makeCountFunc(&c.us.download)}
}

func (c *trackedPacketConn) Upstream() any           { return c.PacketConn }
func (c *trackedPacketConn) ReaderReplaceable() bool { return true }
func (c *trackedPacketConn) WriterReplaceable() bool { return true }
