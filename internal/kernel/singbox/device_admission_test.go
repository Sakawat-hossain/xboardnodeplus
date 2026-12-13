package singbox

import (
	"context"
	"github.com/sagernet/sing/common/buf"
	metadata "github.com/sagernet/sing/common/metadata"
	"io"
	"net"
	"testing"
	"time"
)

type auditPacket struct{ closed bool }

func (p *auditPacket) ReadPacket(*buf.Buffer) (metadata.Socksaddr, error) {
	return metadata.Socksaddr{}, io.EOF
}
func (p *auditPacket) WritePacket(*buf.Buffer, metadata.Socksaddr) error { return nil }
func (p *auditPacket) Close() error                                      { p.closed = true; return nil }
func (p *auditPacket) LocalAddr() net.Addr                               { return &net.UDPAddr{} }
func (p *auditPacket) SetDeadline(time.Time) error                       { return nil }
func (p *auditPacket) SetReadDeadline(time.Time) error                   { return nil }
func (p *auditPacket) SetWriteDeadline(time.Time) error                  { return nil }
func TestDeviceAdmissionRejectsDescendingIPAndReleasesOnClose(t *testing.T) {
	tr := NewConnTracker(0)
	tr.SetUserMap(map[string]int{"u": 1})
	tr.SetDeviceLimitFunc(func(string) (int, bool) { return 1, true })
	first := tr.RoutedConnection(context.Background(), &testConn{}, testInboundContext("u", "9.9.9.9"), nil, nil)
	other := &testConn{}
	tr.RoutedConnection(context.Background(), other, testInboundContext("u", "1.1.1.1"), nil, nil)
	if !other.closed {
		t.Fatal("descending IP bypass")
	}
	first.Close()
	next := &testConn{}
	wrapped := tr.RoutedConnection(context.Background(), next, testInboundContext("u", "1.1.1.1"), nil, nil)
	if next.closed {
		t.Fatal("closed connection did not release source slot")
	}
	wrapped.Close()
}
func TestUDPAndTCPShareDeviceSlotAndForceClose(t *testing.T) {
	tr := NewConnTracker(0)
	tr.SetUserMap(map[string]int{"u": 1})
	tr.SetDeviceLimitFunc(func(string) (int, bool) { return 1, true })
	packet := &auditPacket{}
	wrapped := tr.RoutedPacketConnection(context.Background(), packet, testInboundContext("u", "9.9.9.9"), nil, nil)
	tcp := &testConn{}
	tr.RoutedConnection(context.Background(), tcp, testInboundContext("u", "1.1.1.1"), nil, nil)
	if !tcp.closed {
		t.Fatal("TCP bypassed UDP source slot")
	}
	tr.CloseByUUID("u")
	if !packet.closed {
		t.Fatal("active UDP not closed")
	}
	wrapped.Close()
	_, _, count := tr.GetUserTraffic()
	if count != 0 {
		t.Fatalf("connection count after revocation = %d", count)
	}
}
func TestUDPZeroCopyCountersHaveCorrectDirection(t *testing.T) {
	tr := NewConnTracker(0)
	tr.SetUserMap(map[string]int{"u": 1})
	p := tr.RoutedPacketConnection(context.Background(), &auditPacket{}, testInboundContext("u", "192.0.2.1"), nil, nil).(*trackedPacketConn)
	defer p.Close()
	_, read := p.UnwrapPacketReader()
	_, write := p.UnwrapPacketWriter()
	read[0](123)
	write[0](456)
	traffic, _, _ := tr.GetUserTraffic()
	if traffic[1] != [2]int64{123, 456} {
		t.Fatalf("upload/download = %v", traffic[1])
	}
}
