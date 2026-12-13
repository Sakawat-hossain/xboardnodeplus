package xray

import (
	"context"
	"github.com/xtls/xray-core/common/buf"
	"github.com/xtls/xray-core/transport"
	"testing"
	"xboardplus.local/node/internal/admission"
)

func TestTCPAndUDPGatesRejectDescendingIP(t *testing.T) {
	for _, tcp := range []bool{true, false} {
		d := newTestDispatcher()
		email := userEmail(1)
		d.UpdateLimits(map[string]int{email: 1}, map[string]int{email: 1}, nil)
		if d.checkDeviceLimit(email, "9.9.9.9", tcp) {
			t.Fatal("first source rejected")
		}
		if !d.checkDeviceLimit(email, "1.1.1.1", tcp) {
			t.Fatalf("second source admitted; TCP=%v", tcp)
		}
		d.delConn(email, "9.9.9.9")
		if d.checkDeviceLimit(email, "1.1.1.1", tcp) {
			t.Fatal("source slot was not released")
		}
	}
}
func TestRecyclingOldDispatcherDoesNotKillNewInstance(t *testing.T) {
	m := admission.New(nil)
	m.SetUsers([]admission.User{{ID: 1, UUID: "u", DeviceLimit: 1}})
	old, newer := newTestDispatcher(), newTestDispatcher()
	email := userEmail(1)
	for _, d := range []*LimitDispatcher{old, newer} {
		d.SetSessionManager(m)
		d.UpdateLimits(map[string]int{email: 1}, map[string]int{email: 1}, nil)
	}
	a, _ := m.Acquire(context.Background(), 1, "192.0.2.1")
	b, _ := m.Acquire(context.Background(), 1, "192.0.2.1")
	old.checkDeviceLimit(email, "192.0.2.1", true)
	newer.checkDeviceLimit(email, "192.0.2.1", true)
	old.trackSessionLink(&transport.Link{Reader: nopReader{}, Writer: buf.Discard}, email, "192.0.2.1", true, a)
	newer.trackSessionLink(&transport.Link{Reader: nopReader{}, Writer: buf.Discard}, email, "192.0.2.1", true, b)
	old.ResetConns()
	if newer.connCount.Load() != 1 {
		t.Fatal("recycling old dispatcher closed new session")
	}
	m.CloseUUID("u")
	if newer.connCount.Load() != 0 {
		t.Fatal("active session revocation failed")
	}
}

type inboundCloser struct{ closed bool }

func (c *inboundCloser) Close() error { c.closed = true; return nil }
func TestRevocationClosesInboundSocketAndPreservesConcreteReader(t *testing.T) {
	m := admission.New(nil)
	m.SetUsers([]admission.User{{ID: 1, UUID: "u", DeviceLimit: 1}})
	d := newTestDispatcher()
	email := userEmail(1)
	d.SetSessionManager(m)
	d.UpdateLimits(map[string]int{email: 1}, map[string]int{email: 1}, nil)
	s, err := m.Acquire(context.Background(), 1, "192.0.2.1")
	if err != nil {
		t.Fatal(err)
	}
	conn := &inboundCloser{}
	link := &transport.Link{Reader: nopReader{}, Writer: buf.Discard}
	d.trackSessionLink(link, email, "192.0.2.1", true, s, conn)
	if _, ok := link.Reader.(nopReader); !ok {
		t.Fatal("reader concrete type changed")
	}
	m.CloseUUID("u")
	if !conn.closed {
		t.Fatal("inbound socket still open after revocation")
	}
}
