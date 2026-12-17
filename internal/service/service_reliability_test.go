package service

import (
	"context"
	"errors"
	"path/filepath"
	"sync"
	"testing"
	"time"

	"xboardplus.local/node/internal/config"
	"xboardplus.local/node/internal/controlplane"
	"xboardplus.local/node/internal/model"
	"xboardplus.local/node/internal/monitor"
	"xboardplus.local/node/internal/panel"
	"xboardplus.local/node/internal/queue"
	"xboardplus.local/node/internal/tracker"
)

type recordingSink struct {
	mu      sync.Mutex
	calls   []controlplane.ReportPayload
	respond func(callIdx int, payload controlplane.ReportPayload) error
}

func (r *recordingSink) SupportsReporting() bool     { return true }
func (r *recordingSink) SupportsDeviceReports() bool { return false }
func (r *recordingSink) ReportDevices(push controlplane.PushClient, devices map[int][]string) {
	_, _ = push, devices
}
func (r *recordingSink) Report(payload controlplane.ReportPayload) error {
	r.mu.Lock()
	idx := len(r.calls)
	r.calls = append(r.calls, payload)
	fn := r.respond
	r.mu.Unlock()
	if fn != nil {
		return fn(idx, payload)
	}
	return nil
}

type recordingPush struct {
	mu   sync.Mutex
	acks []syncAckCall
}

type syncAckCall struct {
	event      string
	revision   int64
	deliveryID int64
	ok         bool
	errMsg     string
}

func (p *recordingPush) Run(ctx context.Context)                  { <-ctx.Done() }
func (p *recordingPush) IsConnected() bool                        { return true }
func (p *recordingPush) SendDeviceReport(devices map[int][]string) { _ = devices }
func (p *recordingPush) SendSyncAck(event string, revision, deliveryID int64, ok bool, errMsg string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.acks = append(p.acks, syncAckCall{event: event, revision: revision, deliveryID: deliveryID, ok: ok, errMsg: errMsg})
}

func TestTrafficQueueReplayPreservesReportIDAndSeparatesFreshTraffic(t *testing.T) {
	tmpDir := t.TempDir()
	q, err := queue.NewTrafficQueue(filepath.Join(tmpDir, "state", "traffic-queue.json"))
	if err != nil {
		t.Fatal(err)
	}

	sink := &recordingSink{
		respond: func(idx int, payload controlplane.ReportPayload) error {
			if idx == 0 {
				return errors.New("gateway timeout after server committed")
			}
			return nil
		},
	}

	s := newTestService(&fakeKernel{running: true})
	s.cfg = &config.Config{}
	s.tracker = tracker.New()
	s.sink = sink
	s.trafficQueue = q

	// First push flushes user 1 = {100, 200}, persists ReportID, and times out.
	s.tracker.Process(map[int][2]int64{1: {100, 200}}, nil, 1)
	flushed1 := s.tracker.FlushTraffic()
	b1, err := s.trafficQueue.Enqueue(flushed1)
	if err != nil {
		t.Fatal(err)
	}
	s.sendQueuedReports(nil, nil, monitor.Status{}, map[string]interface{}{}, true)

	// New traffic accrues while batch 1 is pending in queue; tracker must NOT receive batch 1 back via RestoreTraffic.
	s.tracker.Process(map[int][2]int64{1: {150, 250}}, nil, 1)
	if live := s.tracker.FlushTraffic(); live[1][0] != 50 || live[1][1] != 50 {
		t.Fatalf("unexpected live delta after failed push: got %+v, want [50 50]", live[1])
	} else {
		_, err := s.trafficQueue.Enqueue(live)
		if err != nil {
			t.Fatal(err)
		}
	}

	// Second push drains both FIFO: batch 1 replays identical ReportID, then batch 2 uses a new ReportID.
	s.pushBackoff.onSuccess()
	s.sendQueuedReports(nil, nil, monitor.Status{}, map[string]interface{}{}, true)

	if len(sink.calls) != 3 {
		t.Fatalf("expected 3 Report calls (1 failed + 2 drained), got %d", len(sink.calls))
	}
	if sink.calls[0].ReportID != b1.ReportID || sink.calls[1].ReportID != b1.ReportID {
		t.Fatalf("replayed report_id changed: call0=%s call1=%s want=%s", sink.calls[0].ReportID, sink.calls[1].ReportID, b1.ReportID)
	}
	if sink.calls[1].Traffic[1] != [2]int64{100, 200} {
		t.Fatalf("replayed traffic mutated: got %+v", sink.calls[1].Traffic)
	}
	if sink.calls[2].ReportID == b1.ReportID || sink.calls[2].Traffic[1] != [2]int64{50, 50} {
		t.Fatalf("expected fresh batch2 with distinct report_id and [50 50], got %+v", sink.calls[2])
	}
	if q.PendingLen() != 0 {
		t.Fatalf("expected empty pending queue after drain, got %d", q.PendingLen())
	}
}

func TestPushReportQuarantinesHTTP409ConflictWithoutBlockingQueue(t *testing.T) {
	tmpDir := t.TempDir()
	q, err := queue.NewTrafficQueue(filepath.Join(tmpDir, "state", "traffic-queue.json"))
	if err != nil {
		t.Fatal(err)
	}
	b1, _ := q.Enqueue(map[int][2]int64{1: {100, 100}})
	b2, _ := q.Enqueue(map[int][2]int64{2: {200, 200}})

	sink := &recordingSink{
		respond: func(idx int, payload controlplane.ReportPayload) error {
			if payload.ReportID == b1.ReportID {
				return errors.Join(panel.ErrReportConflict, errors.New("status 409"))
			}
			return nil
		},
	}

	s := newTestService(&fakeKernel{running: true})
	s.cfg = &config.Config{}
	s.tracker = tracker.New()
	s.sink = sink
	s.trafficQueue = q

	s.sendQueuedReports(nil, nil, monitor.Status{}, map[string]interface{}{}, true)

	if q.QuarantinedLen() != 1 || q.PendingLen() != 0 {
		t.Fatalf("expected b1 quarantined and b2 acked; quarantined=%d pending=%d", q.QuarantinedLen(), q.PendingLen())
	}
	if len(sink.calls) != 2 || sink.calls[1].ReportID != b2.ReportID {
		t.Fatalf("expected b2 to be sent after b1 409 quarantine, calls=%+v", sink.calls)
	}
}

func TestSyncAckEmittedAfterConfirmedOrFailedApply(t *testing.T) {
	fk := &fakeKernel{running: true}
	push := &recordingPush{}
	s := newTestService(fk)
	s.cfg = &config.Config{}
	s.tracker = tracker.New()
	s.wsClient = push
	s.lastConfig = &model.NodeSpec{Protocol: "vless", ServerPort: 443}
	s.lastUsers = []model.UserSpec{{ID: 1, UUID: "u-1"}}

	// 1. Successful user update emits status applied.
	s.handleWSEvent(context.Background(), controlplane.Event{
		Type:       controlplane.EventSyncUsers,
		Users:      []model.UserSpec{{ID: 1, UUID: "u-1"}, {ID: 2, UUID: "u-2"}},
		Revision:   10,
		DeliveryID: 100,
	})

	// 2. Failing kernel UpdateUsers + Start fallback emits status failed (ok=false).
	fk.updateErr = errors.New("xray add failed")
	fk.startErr = errors.New("kernel start failed")
	s.handleWSEvent(context.Background(), controlplane.Event{
		Type:       controlplane.EventSyncUsers,
		Users:      []model.UserSpec{{ID: 3, UUID: "u-3"}},
		Revision:   11,
		DeliveryID: 101,
	})

	push.mu.Lock()
	defer push.mu.Unlock()
	if len(push.acks) != 2 {
		t.Fatalf("expected 2 sync.ack calls, got %d", len(push.acks))
	}
	if !push.acks[0].ok || push.acks[0].revision != 10 || push.acks[0].deliveryID != 100 {
		t.Fatalf("unexpected first ack: %+v", push.acks[0])
	}
	if push.acks[1].ok || push.acks[1].revision != 11 || push.acks[1].deliveryID != 101 || push.acks[1].errMsg == "" {
		t.Fatalf("expected failed second ack with error message, got %+v", push.acks[1])
	}
	_ = time.Second
	_ = config.Config{}
}
