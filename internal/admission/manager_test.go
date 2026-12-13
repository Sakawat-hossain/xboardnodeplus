package admission

import (
	"context"
	"errors"
	"fmt"
	"sync"
	"sync/atomic"
	"testing"
	"time"
)

type flagCloser struct{ closed atomic.Bool }

func (c *flagCloser) Close() error { c.closed.Store(true); return nil }
func testManager(limit int) *Manager {
	m := New(nil)
	m.SetUsers([]User{{ID: 1, UUID: "user", DeviceLimit: limit}})
	return m
}
func TestDescendingIPsCannotReplaceAnOccupiedSlot(t *testing.T) {
	m := testManager(1)
	a, e := m.Acquire(context.Background(), 1, "9.9.9.9")
	if e != nil {
		t.Fatal(e)
	}
	defer a.Release()
	if b, e := m.Acquire(context.Background(), 1, "1.1.1.1"); e == nil {
		b.Release()
		t.Fatal("second IP admitted at limit one")
	}
}
func TestConcurrentAdmissionsAreAtomic(t *testing.T) {
	m := testManager(1)
	var wg sync.WaitGroup
	var admitted atomic.Int32
	start := make(chan struct{})
	sessions := make(chan *Session, 64)
	for i := 1; i <= 64; i++ {
		wg.Add(1)
		go func(i int) {
			defer wg.Done()
			<-start
			s, e := m.Acquire(context.Background(), 1, fmt.Sprintf("10.0.0.%d", i))
			if e == nil {
				admitted.Add(1)
				sessions <- s
			}
		}(i)
	}
	close(start)
	wg.Wait()
	close(sessions)
	for s := range sessions {
		s.Release()
	}
	if admitted.Load() != 1 {
		t.Fatalf("admitted %d sources", admitted.Load())
	}
}
func TestSameIPRefcountsAndSlotRelease(t *testing.T) {
	m := testManager(1)
	a, _ := m.Acquire(context.Background(), 1, "::ffff:192.0.2.1")
	b, e := m.Acquire(context.Background(), 1, "192.0.2.1")
	if e != nil {
		t.Fatal(e)
	}
	a.Release()
	if _, e = m.Acquire(context.Background(), 1, "192.0.2.2"); e == nil {
		t.Fatal("slot released while same-IP session remained")
	}
	b.Release()
	c, e := m.Acquire(context.Background(), 1, "192.0.2.2")
	if e != nil {
		t.Fatal(e)
	}
	c.Release()
}
func TestRemovedUserClosesAttachedAndPendingSessions(t *testing.T) {
	m := testManager(1)
	a, _ := m.Acquire(context.Background(), 1, "192.0.2.1")
	b, _ := m.Acquire(context.Background(), 1, "192.0.2.1")
	first, late := &flagCloser{}, &flagCloser{}
	a.Attach(first)
	m.SetUsers(nil)
	b.Attach(late)
	if !first.closed.Load() || !late.closed.Load() {
		t.Fatal("revocation did not close attached/pending sessions")
	}
	if _, e := m.Acquire(context.Background(), 1, "192.0.2.1"); e == nil {
		t.Fatal("removed user admitted")
	}
}
func TestOpaqueRelayRejectsLimitedIdentities(t *testing.T) {
	m := testManager(1)
	m.SetOpaque(true)
	if _, e := m.Acquire(context.Background(), 1, "192.0.2.1"); e == nil {
		t.Fatal("hidden source identity bypassed device policy")
	}
}

type sharedAuthority struct {
	mu      sync.Mutex
	leases  map[string]Lease
	ttl     time.Duration
	deny    bool
	offline bool
}

func (a *sharedAuthority) Claim(_ context.Context, l Lease) (time.Duration, bool, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.offline {
		return 0, false, errors.New("offline")
	}
	for _, v := range a.leases {
		if v.UserID == l.UserID && v.IP != l.IP {
			return a.ttl, false, nil
		}
	}
	a.leases[l.ID] = l
	return a.ttl, true, nil
}
func (a *sharedAuthority) Renew(_ context.Context, l Lease) (time.Duration, bool, error) {
	a.mu.Lock()
	defer a.mu.Unlock()
	if a.offline {
		return 0, false, errors.New("offline")
	}
	_, ok := a.leases[l.ID]
	return a.ttl, ok && !a.deny, nil
}
func (a *sharedAuthority) Release(_ context.Context, l Lease) error {
	a.mu.Lock()
	delete(a.leases, l.ID)
	a.mu.Unlock()
	return nil
}
func TestSharedAuthorityStopsCrossNodeRace(t *testing.T) {
	a := &sharedAuthority{leases: make(map[string]Lease), ttl: 30 * time.Second}
	left, right := New(a), New(a)
	for _, m := range []*Manager{left, right} {
		m.SetUsers([]User{{ID: 1, UUID: "u", DeviceLimit: 1}})
	}
	var accepted atomic.Int32
	var wg sync.WaitGroup
	start := make(chan struct{})
	for i, m := range []*Manager{left, right} {
		wg.Add(1)
		go func(i int, m *Manager) {
			defer wg.Done()
			<-start
			if _, e := m.Acquire(context.Background(), 1, fmt.Sprintf("192.0.2.%d", i+1)); e == nil {
				accepted.Add(1)
			}
		}(i, m)
	}
	close(start)
	wg.Wait()
	if accepted.Load() != 1 {
		t.Fatalf("accepted %d nodes", accepted.Load())
	}
	left.CloseUser(1)
	right.CloseUser(1)
}
func TestLeaseExpiryClosesWithoutRenewalLoop(t *testing.T) {
	a := &sharedAuthority{leases: make(map[string]Lease), ttl: 6 * time.Second}
	m := New(a)
	m.SetUsers([]User{{ID: 1, UUID: "u", DeviceLimit: 1}})
	s, e := m.Acquire(context.Background(), 1, "192.0.2.1")
	if e != nil {
		t.Fatal(e)
	}
	c := &flagCloser{}
	s.Attach(c)
	end := time.Now().Add(3 * time.Second)
	for !c.closed.Load() && time.Now().Before(end) {
		time.Sleep(10 * time.Millisecond)
	}
	if !c.closed.Load() {
		t.Fatal("expired lease did not close data plane")
	}
}
func TestRenewalDenialClosesExistingSession(t *testing.T) {
	a := &sharedAuthority{leases: make(map[string]Lease), ttl: 30 * time.Second}
	m := New(a)
	m.SetUsers([]User{{ID: 1, UUID: "u", DeviceLimit: 1}})
	s, _ := m.Acquire(context.Background(), 1, "192.0.2.1")
	c := &flagCloser{}
	s.Attach(c)
	a.mu.Lock()
	a.deny = true
	a.mu.Unlock()
	m.renew(context.Background(), m.users[1])
	if !c.closed.Load() {
		t.Fatal("revoked central lease remained active")
	}
}
func TestAuthorityOutageDoesNotFallBackToLocal(t *testing.T) {
	a := &sharedAuthority{leases: make(map[string]Lease), ttl: 30 * time.Second, offline: true}
	m := New(a)
	m.SetUsers([]User{{ID: 1, UUID: "u", DeviceLimit: 1}})
	if _, e := m.Acquire(context.Background(), 1, "192.0.2.1"); e == nil {
		t.Fatal("authority outage failed open")
	}
}
func TestAuthoritativeLimitChangePreservesSessionUntilAuthorityDecision(t *testing.T) {
	a := &sharedAuthority{leases: make(map[string]Lease), ttl: 30 * time.Second}
	m := New(a)
	m.SetUsers([]User{{ID: 1, UUID: "u", DeviceLimit: 2}})
	s, err := m.Acquire(context.Background(), 1, "9.9.9.9")
	if err != nil {
		t.Fatal(err)
	}
	c := &flagCloser{}
	s.Attach(c)
	defer s.Close()
	m.SetUsers([]User{{ID: 1, UUID: "u", DeviceLimit: 1}})
	if c.closed.Load() {
		t.Fatal("limit-only update closed an otherwise valid lease")
	}
	a.deny = true
	m.mu.RLock()
	u := m.users[1]
	m.mu.RUnlock()
	m.renew(context.Background(), u)
	if !c.closed.Load() {
		t.Fatal("authoritative rejection did not close session")
	}
}

func TestAuthorityOutageFailsOpenForUnlimitedUsers(t *testing.T) {
	a := &sharedAuthority{leases: make(map[string]Lease), ttl: 30 * time.Second, offline: true}
	m := New(a)
	m.SetUsers([]User{{ID: 1, UUID: "u", DeviceLimit: 0}})

	s, err := m.Acquire(context.Background(), 1, "192.0.2.1")
	if err != nil {
		t.Fatalf("unlimited user failed closed during outage: %v", err)
	}
	c := &flagCloser{}
	s.Attach(c)

	// Authority recovers and accepts user -> renew keeps session alive.
	a.mu.Lock()
	a.offline = false
	a.mu.Unlock()
	m.mu.RLock()
	u := m.users[1]
	m.mu.RUnlock()
	m.renew(context.Background(), u)
	if c.closed.Load() {
		t.Fatal("unlimited user closed after authority recovery")
	}

	// Explicit denial when authority is online still revokes session.
	a.mu.Lock()
	a.deny = true
	a.mu.Unlock()
	m.renew(context.Background(), u)
	if !c.closed.Load() {
		t.Fatal("explicit authority denial did not close unlimited user session")
	}
}

func TestExpiredLeaseIsReplacedOnNextAcquire(t *testing.T) {
	a := &sharedAuthority{leases: make(map[string]Lease), ttl: 30 * time.Second}
	m := New(a)
	m.SetUsers([]User{{ID: 1, UUID: "u", DeviceLimit: 1}})

	s, err := m.Acquire(context.Background(), 1, "192.0.2.1")
	if err != nil {
		t.Fatal(err)
	}
	// Force lease deadline into the past before timer callback deletes it.
	u := m.users[1]
	u.mu.Lock()
	l := u.leases["192.0.2.1"]
	l.deadline = time.Now().Add(-time.Second)
	u.mu.Unlock()
	_ = s

	s2, err := m.Acquire(context.Background(), 1, "192.0.2.1")
	if err != nil {
		t.Fatalf("expected expired lease to be re-claimed cleanly, got %v", err)
	}
	s2.Release()
}
