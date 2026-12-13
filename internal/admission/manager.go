// Package admission owns atomic source-IP reservations and active session revocation.
package admission

import (
	"context"
	"crypto/rand"
	"encoding/hex"
	"errors"
	"io"
	"net/netip"
	"sync"
	"sync/atomic"
	"time"
)

var ErrDenied = errors.New("source-IP admission denied")

type User struct {
	ID          int
	UUID        string
	DeviceLimit int
}

type Lease struct {
	UserID int    `json:"user_id"`
	IP     string `json:"ip"`
	ID     string `json:"lease_id"`
}
type BatchAuthority interface {
	RenewMany(context.Context, []Lease) (time.Duration, map[string]bool, error)
}

type Authority interface {
	Claim(context.Context, Lease) (time.Duration, bool, error)
	Renew(context.Context, Lease) (time.Duration, bool, error)
	Release(context.Context, Lease) error
}
type user struct {
	mu      sync.Mutex
	spec    User
	enabled bool
	leases  map[string]*localLease
}
type localLease struct {
	remote    Lease
	deadline  time.Time
	timer     *time.Timer
	sessions  map[*Session]struct{}
	unclaimed bool
}
type Manager struct {
	releases  chan Lease
	mu        sync.RWMutex
	users     map[int]*user
	authority Authority
	opaque    bool
	global    map[int]map[string]bool
}
type Session struct {
	manager *Manager
	user    *user
	lease   *localLease
	done    atomic.Bool
	mu      sync.Mutex
	closer  io.Closer
}

func New(authority Authority) *Manager {
	return &Manager{users: make(map[int]*user), releases: make(chan Lease, 256), authority: authority, global: make(map[int]map[string]bool)}
}
func (m *Manager) SetOpaque(opaque bool) { m.mu.Lock(); m.opaque = opaque; m.mu.Unlock() }
func (m *Manager) UpdateGlobal(devices map[int][]string) {
	snapshot := make(map[int]map[string]bool, len(devices))
	for uid, ips := range devices {
		snapshot[uid] = make(map[string]bool)
		for _, ip := range ips {
			if a, e := netip.ParseAddr(ip); e == nil {
				snapshot[uid][a.Unmap().String()] = true
			}
		}
	}
	m.mu.Lock()
	m.global = snapshot
	m.mu.Unlock()
}
func (m *Manager) SetUsers(specs []User) {
	next := make(map[int]User, len(specs))
	for _, s := range specs {
		next[s.ID] = s
	}
	m.mu.Lock()
	opaque := m.opaque
	states := make(map[int]*user, len(m.users)+len(next))
	for uid, u := range m.users {
		states[uid] = u
	}
	for uid, spec := range next {
		if states[uid] == nil {
			u := &user{spec: spec, enabled: true, leases: make(map[string]*localLease)}
			m.users[uid] = u
			states[uid] = u
		}
	}
	m.mu.Unlock()
	var closeList []*Session
	for uid, u := range states {
		u.mu.Lock()
		spec, ok := next[uid]
		changed := !ok || spec.UUID != u.spec.UUID || (spec.DeviceLimit != u.spec.DeviceLimit && (m.authority == nil || opaque))
		u.enabled = ok
		if ok {
			u.spec = spec
		}
		if changed {
			for _, l := range u.leases {
				for s := range l.sessions {
					closeList = append(closeList, s)
				}
			}
		}
		u.mu.Unlock()
	}
	for _, s := range closeList {
		s.Close()
	}
}

// SetLimit supports trackers configured directly by tests/standalone callers.
func (m *Manager) SetLimit(uid, limit int) {
	m.mu.RLock()
	u := m.users[uid]
	m.mu.RUnlock()
	if u != nil {
		u.mu.Lock()
		u.spec.DeviceLimit = limit
		u.mu.Unlock()
	}
}
func (m *Manager) Acquire(ctx context.Context, uid int, ip string) (*Session, error) {
	address, err := netip.ParseAddr(ip)
	if err != nil || address.IsUnspecified() {
		return nil, ErrDenied
	}
	ip = address.Unmap().String()
	m.mu.RLock()
	u := m.users[uid]
	opaque := m.opaque
	global := m.global[uid]
	m.mu.RUnlock()
	if u == nil {
		return nil, ErrDenied
	}
	u.mu.Lock()
	defer u.mu.Unlock()
	if !u.enabled || (opaque && u.spec.DeviceLimit > 0) {
		return nil, ErrDenied
	}
	l := u.leases[ip]
	if l != nil && !l.deadline.IsZero() && !time.Now().Before(l.deadline) {
		var expired []*Session
		for s := range l.sessions {
			expired = append(expired, s)
		}
		if l.timer != nil {
			l.timer.Stop()
		}
		delete(u.leases, ip)
		l = nil
		if len(expired) > 0 {
			go func(sessions []*Session) {
				for _, s := range sessions {
					s.Close()
				}
			}(expired)
		}
	}
	if l == nil {
		if m.authority == nil && u.spec.DeviceLimit > 0 {
			ips := make(map[string]bool)
			for key := range u.leases {
				ips[key] = true
			}
			for key := range global {
				ips[key] = true
			}
			if !ips[ip] && len(ips) >= u.spec.DeviceLimit {
				return nil, ErrDenied
			}
		}
		token := make([]byte, 16)
		if _, err = rand.Read(token); err != nil {
			return nil, err
		}
		l = &localLease{remote: Lease{uid, ip, hex.EncodeToString(token)}, sessions: make(map[*Session]struct{})}
		if m.authority != nil {
			start := time.Now()
			call, cancel := context.WithTimeout(ctx, 2*time.Second)
			ttl, allowed, e := m.authority.Claim(call, l.remote)
			cancel()
			if u.spec.DeviceLimit > 0 {
				if e != nil {
					return nil, e
				}
				if !allowed || ttl <= 5*time.Second {
					return nil, ErrDenied
				}
				l.deadline = start.Add(min(ttl, 30*time.Second) - 5*time.Second)
				if !time.Now().Before(l.deadline) {
					return nil, ErrDenied
				}
			} else {
				if e == nil && !allowed {
					return nil, ErrDenied
				}
				if e != nil {
					l.unclaimed = true
				}
			}
		}
		u.leases[ip] = l
		if !l.deadline.IsZero() {
			m.arm(u, l)
		}
	}
	s := &Session{manager: m, user: u, lease: l}
	l.sessions[s] = struct{}{}
	return s, nil
}
func (m *Manager) arm(u *user, l *localLease) {
	if l.timer != nil {
		l.timer.Stop()
	}
	l.timer = time.AfterFunc(time.Until(l.deadline), func() {
		u.mu.Lock()
		var sessions []*Session
		if u.leases[l.remote.IP] == l && !time.Now().Before(l.deadline) {
			for s := range l.sessions {
				sessions = append(sessions, s)
			}
		}
		u.mu.Unlock()
		for _, s := range sessions {
			s.Close()
		}
	})
}
func (s *Session) Attach(c io.Closer) {
	s.mu.Lock()
	s.closer = c
	done := s.done.Load()
	s.mu.Unlock()
	if done {
		c.Close()
	}
}
func (s *Session) Close() {
	s.mu.Lock()
	c := s.closer
	s.mu.Unlock()
	if c != nil {
		c.Close()
	}
	s.Release()
}
func (s *Session) Release() {
	if !s.done.CompareAndSwap(false, true) {
		return
	}
	u, l, m := s.user, s.lease, s.manager
	u.mu.Lock()
	delete(l.sessions, s)
	last := len(l.sessions) == 0 && u.leases[l.remote.IP] == l
	if last {
		delete(u.leases, l.remote.IP)
		if l.timer != nil {
			l.timer.Stop()
		}
	}
	u.mu.Unlock()
	if last && m.authority != nil && !l.unclaimed {
		select {
		case m.releases <- l.remote:
		default: /* Redis TTL safely reclaims an overflowed release. */
		}
	}

}
func (m *Manager) CloseUser(uid int) {
	m.mu.RLock()
	u := m.users[uid]
	m.mu.RUnlock()
	if u == nil {
		return
	}
	u.mu.Lock()
	var sessions []*Session
	for _, l := range u.leases {
		for s := range l.sessions {
			sessions = append(sessions, s)
		}
	}
	u.mu.Unlock()
	for _, s := range sessions {
		s.Close()
	}
}
func (m *Manager) CloseUUID(uuid string) {
	m.mu.RLock()
	var states []*user
	for _, u := range m.users {
		states = append(states, u)
	}
	m.mu.RUnlock()
	for _, u := range states {
		u.mu.Lock()
		match := u.spec.UUID == uuid
		uid := u.spec.ID
		u.mu.Unlock()
		if match {
			m.CloseUser(uid)
		}
	}
}
func (m *Manager) Run(ctx context.Context) {
	if m.authority != nil {
		for i := 0; i < 4; i++ {
			go func() {
				for {
					select {
					case <-ctx.Done():
						return
					case l := <-m.releases:
						call, cancel := context.WithTimeout(ctx, 2*time.Second)
						_ = m.authority.Release(call, l)
						cancel()
					}
				}
			}()
		}
	}
	ticker := time.NewTicker(5 * time.Second)
	defer ticker.Stop()
	for {
		select {
		case <-ctx.Done():
			m.mu.RLock()
			ids := make([]int, 0, len(m.users))
			for id := range m.users {
				ids = append(ids, id)
			}
			m.mu.RUnlock()
			for _, id := range ids {
				m.CloseUser(id)
			}
			return
		case <-ticker.C:
			if m.authority == nil {
				continue
			}
			m.mu.RLock()
			states := make([]*user, 0, len(m.users))
			for _, u := range m.users {
				states = append(states, u)
			}
			m.mu.RUnlock()
			if batch, ok := m.authority.(BatchAuthority); ok {
				m.renewMany(ctx, batch, states)
				continue
			}
			// Bounded parallelism; the expiry timers continue independently of renewals.
			slots := make(chan struct{}, 8)
			var wg sync.WaitGroup
			for _, u := range states {
				slots <- struct{}{}
				wg.Add(1)
				go func(u *user) { defer wg.Done(); defer func() { <-slots }(); m.renew(ctx, u) }(u)
			}
			wg.Wait()
		}
	}
}
func (m *Manager) renew(ctx context.Context, u *user) {
	u.mu.Lock()
	leases := make([]*localLease, 0, len(u.leases))
	for _, l := range u.leases {
		leases = append(leases, l)
	}
	u.mu.Unlock()
	for _, l := range leases {
		u.mu.Lock()
		if u.leases[l.remote.IP] != l {
			u.mu.Unlock()
			continue
		}
		unclaimed := l.unclaimed
		u.mu.Unlock()

		if unclaimed {
			m.reclaimUnclaimed(ctx, u, l)
			continue
		}

		start := time.Now()
		call, cancel := context.WithTimeout(ctx, 2*time.Second)
		ttl, allowed, err := m.authority.Renew(call, l.remote)
		cancel()
		u.mu.Lock()
		if u.leases[l.remote.IP] != l {
			u.mu.Unlock()
			continue
		}
		if err == nil && !allowed {
			var sessions []*Session
			for s := range l.sessions {
				sessions = append(sessions, s)
			}
			u.mu.Unlock()
			for _, s := range sessions {
				s.Close()
			}
			continue
		}
		if u.spec.DeviceLimit <= 0 {
			if err == nil && allowed && !l.deadline.IsZero() {
				l.deadline = time.Time{}
				if l.timer != nil {
					l.timer.Stop()
					l.timer = nil
				}
			}
			u.mu.Unlock()
			continue
		}
		if err == nil && allowed && ttl > 5*time.Second && time.Now().Before(l.deadline) {
			l.deadline = start.Add(min(ttl, 30*time.Second) - 5*time.Second)
			m.arm(u, l)
		}
		u.mu.Unlock()
	}
}

func (m *Manager) reclaimUnclaimed(ctx context.Context, u *user, l *localLease) {
	start := time.Now()
	call, cancel := context.WithTimeout(ctx, 2*time.Second)
	ttl, allowed, err := m.authority.Claim(call, l.remote)
	cancel()
	if err != nil {
		return
	}
	u.mu.Lock()
	if u.leases[l.remote.IP] != l {
		u.mu.Unlock()
		return
	}
	if !allowed {
		var sessions []*Session
		for s := range l.sessions {
			sessions = append(sessions, s)
		}
		u.mu.Unlock()
		for _, s := range sessions {
			s.Close()
		}
		return
	}
	l.unclaimed = false
	if u.spec.DeviceLimit > 0 && ttl > 5*time.Second {
		l.deadline = start.Add(min(ttl, 30*time.Second) - 5*time.Second)
		m.arm(u, l)
	}
	u.mu.Unlock()
}

// Batch the normal panel path, bounding work to four HTTP requests at a time.
func (m *Manager) renewMany(ctx context.Context, authority BatchAuthority, states []*user) {
	type pending struct {
		user  *user
		lease *localLease
	}
	var jobs []pending
	var unclaimed []pending
	for _, u := range states {
		u.mu.Lock()
		for _, l := range u.leases {
			if l.unclaimed {
				unclaimed = append(unclaimed, pending{u, l})
			} else {
				jobs = append(jobs, pending{u, l})
			}
		}
		u.mu.Unlock()
	}
	for _, item := range unclaimed {
		m.reclaimUnclaimed(ctx, item.user, item.lease)
	}
	slots := make(chan struct{}, 4)
	var wg sync.WaitGroup
	for offset := 0; offset < len(jobs); offset += 128 {
		end := offset + 128
		if end > len(jobs) {
			end = len(jobs)
		}
		part := jobs[offset:end]
		slots <- struct{}{}
		wg.Add(1)
		go func(part []pending) {
			defer wg.Done()
			defer func() { <-slots }()
			leases := make([]Lease, 0, len(part))
			for _, job := range part {
				leases = append(leases, job.lease.remote)
			}
			start := time.Now()
			call, cancel := context.WithTimeout(ctx, 2*time.Second)
			ttl, result, err := authority.RenewMany(call, leases)
			cancel()
			for _, job := range part {
				u, l := job.user, job.lease
				u.mu.Lock()
				if u.leases[l.remote.IP] != l {
					u.mu.Unlock()
					continue
				}
				if err == nil && !result[l.remote.ID] {
					var closeList []*Session
					for session := range l.sessions {
						closeList = append(closeList, session)
					}
					u.mu.Unlock()
					for _, session := range closeList {
						session.Close()
					}
					continue
				}
				if u.spec.DeviceLimit <= 0 {
					if err == nil && result[l.remote.ID] && !l.deadline.IsZero() {
						l.deadline = time.Time{}
						if l.timer != nil {
							l.timer.Stop()
							l.timer = nil
						}
					}
					u.mu.Unlock()
					continue
				}
				if err == nil && result[l.remote.ID] && ttl > 5*time.Second && time.Now().Before(l.deadline) {
					l.deadline = start.Add(min(ttl, 30*time.Second) - 5*time.Second)
					m.arm(u, l)
					u.mu.Unlock()
					continue
				}
				var closeList []*Session
				if err == nil {
					for session := range l.sessions {
						closeList = append(closeList, session)
					}
				}
				u.mu.Unlock()
				for _, session := range closeList {
					session.Close()
				}
			}
		}(part)
	}
	wg.Wait()
}
