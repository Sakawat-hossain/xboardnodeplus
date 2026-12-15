package singbox

import (
	"bytes"
	"context"
	"io"
	"sync/atomic"
	"testing"
	"time"

	"golang.org/x/time/rate"

	"xboardplus.local/node/internal/model"
)

func TestTrackedConnWriteLargerThanBurstNoShortWrite(t *testing.T) {
	tr := NewConnTracker(0)
	tr.SetUserMap(map[string]int{"u": 1})
	tr.SetSpeedLimitFunc(func(string) *rate.Limiter {
		return rate.NewLimiter(rate.Limit(1<<20), 64)
	})

	base := &testConn{}
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	wrapped := tr.RoutedConnection(ctx, base, testInboundContext("u", "192.0.2.1"), nil, nil)
	defer wrapped.Close()

	payload := bytes.Repeat([]byte("a"), 256)
	n, err := wrapped.Write(payload)
	if err != nil {
		t.Fatalf("Write() error = %v", err)
	}
	if n != len(payload) {
		t.Fatalf("Write() = %d, want %d (short write)", n, len(payload))
	}
	var total int
	for _, w := range base.writes {
		total += len(w)
	}
	if total != len(payload) {
		t.Fatalf("underlying conn received %d bytes, want %d", total, len(payload))
	}
}

func TestRateLimitedWriterLargerThanBurstNoShortWrite(t *testing.T) {
	var buf bytes.Buffer
	ctx, cancel := context.WithTimeout(context.Background(), 2*time.Second)
	defer cancel()

	w := &RateLimitedWriter{
		writer:  &buf,
		limiter: rate.NewLimiter(rate.Limit(1<<20), 32),
		ctx:     ctx,
	}
	payload := bytes.Repeat([]byte("b"), 150)
	n, err := w.Write(payload)
	if err != nil {
		t.Fatalf("Write() error = %v", err)
	}
	if n != len(payload) || buf.Len() != len(payload) {
		t.Fatalf("got n=%d buf=%d, want %d", n, buf.Len(), len(payload))
	}
}

func TestMakeCountFuncLargerThanBurstDoesNotHang(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
	defer cancel()

	tc := &trackedConn{
		limiter: rate.NewLimiter(rate.Limit(1<<20), 64),
		ctx:     ctx,
	}
	var counter atomic.Int64
	fn := tc.makeCountFunc(&counter)

	done := make(chan struct{})
	go func() {
		fn(512)
		close(done)
	}()

	select {
	case <-done:
	case <-ctx.Done():
		t.Fatal("makeCountFunc hung when n > burst")
	}
	if counter.Load() != 512 {
		t.Fatalf("counter = %d, want 512", counter.Load())
	}
}

func TestZeroBurstDoesNotHangOrSpin(t *testing.T) {
	ctx, cancel := context.WithTimeout(context.Background(), 500*time.Millisecond)
	defer cancel()

	lim := rate.NewLimiter(rate.Limit(1<<20), 0)
	var buf bytes.Buffer
	w := &RateLimitedWriter{writer: &buf, limiter: lim, ctx: ctx}
	if n, err := w.Write([]byte("hello")); err != nil || n != 5 {
		t.Fatalf("zero-burst Write() = (%d, %v), want (5, nil)", n, err)
	}

	r := &RateLimitedReadCloser{reader: bytes.NewReader([]byte("world")), limiter: lim, ctx: ctx}
	out, err := io.ReadAll(r)
	if err != nil || string(out) != "world" {
		t.Fatalf("zero-burst ReadAll() = (%q, %v), want (\"world\", nil)", string(out), err)
	}
}

func TestConnTracker_NaiveNumericUsernameMapsToUIDAndUUIDLimits(t *testing.T) {
	const naiveUUID = "naive-uuid-7"
	users := []model.UserSpec{
		{ID: 7, UUID: naiveUUID, DeviceLimit: 1},
	}

	tr := NewConnTracker(0)
	var seenDeviceKeys []string
	var seenSpeedKeys []string
	tr.SetDeviceLimitFunc(func(key string) (int, bool) {
		seenDeviceKeys = append(seenDeviceKeys, key)
		if key == naiveUUID {
			return 1, true
		}
		return 0, false
	})
	tr.SetSpeedLimitFunc(func(key string) *rate.Limiter {
		seenSpeedKeys = append(seenSpeedKeys, key)
		return nil
	})
	tr.SetUIDToUUID(buildUIDToUUID(users))
	tr.SetUserMap(buildUserMap(users))

	c1Base := &testConn{}
	c1 := tr.RoutedConnection(context.Background(), c1Base, testInboundContext("7", "198.51.100.10"), nil, nil)
	if c1 == c1Base && c1Base.closed {
		t.Fatal("expected first connection from Naive numeric username '7' to be admitted")
	}
	defer c1.Close()

	// Verify alive IP is tracked under user ID 7 and canonical UUID key was passed to callbacks.
	_, alive, count := tr.GetUserTraffic()
	if count != 1 || !alive[7]["198.51.100.10"] {
		t.Fatalf("expected user 7 alive IP 198.51.100.10, got count=%d alive=%v", count, alive)
	}
	if len(seenDeviceKeys) == 0 || seenDeviceKeys[len(seenDeviceKeys)-1] != naiveUUID {
		t.Fatalf("expected deviceLimitFunc key %q, got %v", naiveUUID, seenDeviceKeys)
	}
	if len(seenSpeedKeys) == 0 || seenSpeedKeys[len(seenSpeedKeys)-1] != naiveUUID {
		t.Fatalf("expected speedLimitFunc key %q, got %v", naiveUUID, seenSpeedKeys)
	}

	// Second distinct IP under Naive username "7" must hit DeviceLimit=1.
	c2Base := &testConn{}
	tr.RoutedConnection(context.Background(), c2Base, testInboundContext("7", "198.51.100.11"), nil, nil)
	if !c2Base.closed {
		t.Fatal("expected second device IP under Naive numeric username '7' to be closed by DeviceLimit=1")
	}
}
