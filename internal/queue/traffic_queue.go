package queue

import (
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"
	"sync"
	"time"
)

const (
	defaultRetention    = 7 * 24 * time.Hour
	maxQuarantineItems  = 64
	defaultQueueDirMode = 0o700
	defaultQueueMode    = 0o600
)

// TrafficBatch represents one durable per-report traffic upload batch with an idempotent ReportID.
type TrafficBatch struct {
	ReportID  string         `json:"report_id"`
	CreatedAt int64          `json:"created_at"`
	Traffic   map[int][2]int64 `json:"traffic"`
	Error     string         `json:"error,omitempty"`
}

type persistedQueue struct {
	Pending     []TrafficBatch `json:"pending,omitempty"`
	Quarantined []TrafficBatch `json:"quarantined,omitempty"`
}

// TrafficQueue durably spools flushed traffic batches before network delivery so lost responses,
// transient network failures, or agent restarts replay the exact ReportID without double counting
// and without rolling new traffic back into live counters.
type TrafficQueue struct {
	mu          sync.Mutex
	path        string
	retention   time.Duration
	nowFn       func() time.Time
	pending     []TrafficBatch
	quarantined []TrafficBatch
}

// NewTrafficQueue opens or initializes a traffic queue stored at path (or memory-only if path is "").
func NewTrafficQueue(path string) (*TrafficQueue, error) {
	q := &TrafficQueue{
		path:      path,
		retention: defaultRetention,
		nowFn:     time.Now,
	}
	if err := q.load(); err != nil {
		return nil, err
	}
	return q, nil
}

// Enqueue filters zero-byte entries, assigns a unique ReportID, appends the batch, and persists to disk.
func (q *TrafficQueue) Enqueue(traffic map[int][2]int64) (TrafficBatch, error) {
	clean := make(map[int][2]int64, len(traffic))
	for uid, counts := range traffic {
		if counts[0] > 0 || counts[1] > 0 {
			clean[uid] = counts
		}
	}
	if len(clean) == 0 {
		return TrafficBatch{}, nil
	}

	q.mu.Lock()
	defer q.mu.Unlock()

	now := q.nowFn()
	q.pruneExpiredLocked(now)

	batch := TrafficBatch{
		ReportID:  newReportID(),
		CreatedAt: now.Unix(),
		Traffic:   clean,
	}
	q.pending = append(q.pending, batch)
	if err := q.saveLocked(); err != nil {
		return TrafficBatch{}, err
	}
	return cloneBatch(batch), nil
}

// Peek returns the oldest pending batch without removing it.
func (q *TrafficQueue) Peek() (TrafficBatch, bool) {
	q.mu.Lock()
	defer q.mu.Unlock()

	q.pruneExpiredLocked(q.nowFn())
	if len(q.pending) == 0 {
		return TrafficBatch{}, false
	}
	return cloneBatch(q.pending[0]), true
}

// Ack removes the matching pending batch (normally the head) after confirmed server persistence.
func (q *TrafficQueue) Ack(reportID string) error {
	q.mu.Lock()
	defer q.mu.Unlock()

	for i := range q.pending {
		if q.pending[i].ReportID == reportID {
			q.pending = append(q.pending[:i], q.pending[i+1:]...)
			return q.saveLocked()
		}
	}
	return nil
}

// Quarantine moves a permanently conflicted batch (HTTP 409 payload mismatch) out of pending so it does
// not block subsequent reports while keeping an audit record on disk.
func (q *TrafficQueue) Quarantine(reportID string, reason string) error {
	q.mu.Lock()
	defer q.mu.Unlock()

	for i := range q.pending {
		if q.pending[i].ReportID == reportID {
			b := q.pending[i]
			b.Error = reason
			q.pending = append(q.pending[:i], q.pending[i+1:]...)
			q.quarantined = append(q.quarantined, b)
			if len(q.quarantined) > maxQuarantineItems {
				q.quarantined = q.quarantined[len(q.quarantined)-maxQuarantineItems:]
			}
			return q.saveLocked()
		}
	}
	return nil
}

// PendingLen returns the number of queued pending batches.
func (q *TrafficQueue) PendingLen() int {
	q.mu.Lock()
	defer q.mu.Unlock()
	return len(q.pending)
}

// QuarantinedLen returns the number of quarantined conflict batches.
func (q *TrafficQueue) QuarantinedLen() int {
	q.mu.Lock()
	defer q.mu.Unlock()
	return len(q.quarantined)
}

func (q *TrafficQueue) load() error {
	if q.path == "" {
		return nil
	}
	raw, err := os.ReadFile(q.path)
	if err != nil {
		if errors.Is(err, os.ErrNotExist) {
			return nil
		}
		return fmt.Errorf("read traffic queue %s: %w", q.path, err)
	}
	if len(raw) == 0 {
		return nil
	}
	var state persistedQueue
	if err := json.Unmarshal(raw, &state); err != nil {
		return fmt.Errorf("decode traffic queue %s: %w", q.path, err)
	}
	q.pending = state.Pending
	q.quarantined = state.Quarantined
	q.pruneExpiredLocked(q.nowFn())
	return nil
}

func (q *TrafficQueue) pruneExpiredLocked(now time.Time) {
	if q.retention <= 0 {
		return
	}
	cutoff := now.Add(-q.retention).Unix()
	filtered := q.pending[:0]
	for _, b := range q.pending {
		if b.CreatedAt == 0 || b.CreatedAt >= cutoff {
			filtered = append(filtered, b)
		}
	}
	q.pending = filtered

	qFiltered := q.quarantined[:0]
	for _, b := range q.quarantined {
		if b.CreatedAt == 0 || b.CreatedAt >= cutoff {
			qFiltered = append(qFiltered, b)
		}
	}
	q.quarantined = qFiltered
}

func (q *TrafficQueue) saveLocked() error {
	if q.path == "" {
		return nil
	}
	dir := filepath.Dir(q.path)
	if err := os.MkdirAll(dir, defaultQueueDirMode); err != nil {
		return fmt.Errorf("mkdir traffic queue dir %s: %w", dir, err)
	}
	data, err := json.MarshalIndent(persistedQueue{
		Pending:     q.pending,
		Quarantined: q.quarantined,
	}, "", "  ")
	if err != nil {
		return fmt.Errorf("marshal traffic queue: %w", err)
	}
	tmp, err := os.CreateTemp(dir, ".traffic-queue-*.tmp")
	if err != nil {
		return fmt.Errorf("create temp queue file: %w", err)
	}
	tmpName := tmp.Name()
	cleanup := true
	defer func() {
		if cleanup {
			_ = os.Remove(tmpName)
		}
	}()
	if _, err := tmp.Write(data); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("write temp queue file: %w", err)
	}
	if err := tmp.Chmod(defaultQueueMode); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("chmod temp queue file: %w", err)
	}
	if err := tmp.Sync(); err != nil {
		_ = tmp.Close()
		return fmt.Errorf("sync temp queue file: %w", err)
	}
	if err := tmp.Close(); err != nil {
		return fmt.Errorf("close temp queue file: %w", err)
	}
	if err := os.Rename(tmpName, q.path); err != nil {
		return fmt.Errorf("rename traffic queue: %w", err)
	}
	cleanup = false
	return nil
}

func cloneBatch(b TrafficBatch) TrafficBatch {
	cp := TrafficBatch{
		ReportID:  b.ReportID,
		CreatedAt: b.CreatedAt,
		Error:     b.Error,
		Traffic:   make(map[int][2]int64, len(b.Traffic)),
	}
	for k, v := range b.Traffic {
		cp.Traffic[k] = v
	}
	return cp
}

func newReportID() string {
	var buf [16]byte
	if _, err := rand.Read(buf[:]); err == nil {
		return hex.EncodeToString(buf[:])
	}
	return fmt.Sprintf("rep-%d", time.Now().UnixNano())
}
