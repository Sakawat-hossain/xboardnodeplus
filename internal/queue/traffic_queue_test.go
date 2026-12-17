package queue

import (
	"path/filepath"
	"testing"
	"time"
)

func TestTrafficQueuePersistenceAndAck(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "state", "traffic-queue.json")

	q, err := NewTrafficQueue(path)
	if err != nil {
		t.Fatalf("NewTrafficQueue: %v", err)
	}

	b1, err := q.Enqueue(map[int][2]int64{10: {100, 200}, 11: {0, 0}})
	if err != nil {
		t.Fatalf("Enqueue b1: %v", err)
	}
	if b1.ReportID == "" || len(b1.Traffic) != 1 {
		t.Fatalf("unexpected batch b1: %+v", b1)
	}

	b2, err := q.Enqueue(map[int][2]int64{12: {300, 400}})
	if err != nil {
		t.Fatalf("Enqueue b2: %v", err)
	}

	// Simulate process restart by reopening from disk.
	reopened, err := NewTrafficQueue(path)
	if err != nil {
		t.Fatalf("reopen NewTrafficQueue: %v", err)
	}
	if reopened.PendingLen() != 2 {
		t.Fatalf("PendingLen = %d, want 2", reopened.PendingLen())
	}

	head, ok := reopened.Peek()
	if !ok || head.ReportID != b1.ReportID {
		t.Fatalf("Peek = (%+v, %v), want %s", head, ok, b1.ReportID)
	}

	if err := reopened.Quarantine(b1.ReportID, "409 conflict"); err != nil {
		t.Fatalf("Quarantine: %v", err)
	}
	if reopened.PendingLen() != 1 || reopened.QuarantinedLen() != 1 {
		t.Fatalf("unexpected counts after Quarantine: pending=%d quarantined=%d", reopened.PendingLen(), reopened.QuarantinedLen())
	}

	head2, ok := reopened.Peek()
	if !ok || head2.ReportID != b2.ReportID {
		t.Fatalf("Peek after quarantine = (%+v, %v), want %s", head2, ok, b2.ReportID)
	}

	if err := reopened.Ack(b2.ReportID); err != nil {
		t.Fatalf("Ack b2: %v", err)
	}
	if reopened.PendingLen() != 0 {
		t.Fatalf("PendingLen after ack = %d, want 0", reopened.PendingLen())
	}
}

func TestTrafficQueueRetentionPrunesExpired(t *testing.T) {
	dir := t.TempDir()
	path := filepath.Join(dir, "traffic-queue.json")
	now := time.Unix(1700000000, 0)

	q, err := NewTrafficQueue(path)
	if err != nil {
		t.Fatalf("NewTrafficQueue: %v", err)
	}
	q.nowFn = func() time.Time { return now }

	if _, err := q.Enqueue(map[int][2]int64{1: {50, 60}}); err != nil {
		t.Fatalf("Enqueue old: %v", err)
	}

	now = now.Add(8 * 24 * time.Hour)
	q.nowFn = func() time.Time { return now }
	if _, ok := q.Peek(); ok {
		t.Fatalf("expected expired batch to be pruned")
	}
}
