package ackhandler

import (
	"slices"
	"testing"
	"time"

	"github.com/sagernet/quic-go/congestion"
	"github.com/sagernet/quic-go/internal/monotime"
	"github.com/sagernet/quic-go/internal/protocol"
	"github.com/sagernet/quic-go/internal/utils"
	"github.com/sagernet/quic-go/internal/wire"
)

// hTestMemory allows most bytes, and notes what it is told.
type hTestMemory struct {
	most   int64
	rounds []HSendRound
	calls  []string
}

func (m *hTestMemory) Allows(taken int64) bool { return taken < m.most }
func (m *hTestMemory) Round(r HSendRound) {
	m.rounds, m.calls = append(m.rounds, r), append(m.calls, "round")
}
func (m *hTestMemory) Rest()  { m.calls = append(m.calls, "rest") }
func (m *hTestMemory) Close() {}

type hNoFrameHandler struct{ lost int }

func (*hNoFrameHandler) OnAcked(wire.Frame)  {}
func (h *hNoFrameHandler) OnLost(wire.Frame) { h.lost++ }

// hSendingHandler is the handler of a client whose handshake is done, with a congestion window that is never full.
func hSendingHandler(memory HSendMemory) *sentPacketHandler {
	rtt := utils.NewRTTStats()
	h := NewSentPacketHandler(0, 1250, rtt, &utils.ConnectionStats{}, false, false, nil, protocol.PerspectiveClient, false, nil, utils.DefaultLogger).(*sentPacketHandler)
	h.HLimitSends(memory)
	now := monotime.Now()
	h.DropPackets(protocol.EncryptionInitial, now)
	h.DropPackets(protocol.EncryptionHandshake, now)
	h.SetCongestionControl(&hFastSender{})
	return h
}

// send sends a packet with data bytes of a stream, in the buffer every frame has.
func (h *sentPacketHandler) hTestSend(now monotime.Time, handler FrameHandler, data int) protocol.PacketNumber {
	frame := wire.GetStreamFrame()
	frame.Data = frame.Data[:data]
	pn := h.PopPacketNumber(protocol.PacketNumberSpaceAppData)
	h.SentPacket(now, pn, protocol.InvalidPacketNumber, []StreamFrame{{Frame: frame, Handler: handler}}, nil, protocol.Encryption1RTT, protocol.ECNNon, protocol.ByteCount(data+30), false, false)
	return pn
}

func hTestAck(from, to protocol.PacketNumber) *wire.AckFrame {
	return &wire.AckFrame{AckRanges: []wire.AckRange{{Smallest: from, Largest: to}}}
}

// What is on its way is kept until it is acknowledged, so new data waits when that takes all the memory there is
// for it. The congestion window of Hysteria never said so: it is twice what its fixed speed sends in a round trip.
func TestH_SendMemoryHoldsNewDataBack(t *testing.T) {
	memory := &hTestMemory{most: 100_000}
	h := hSendingHandler(memory)
	handler := &hNoFrameHandler{}
	now := monotime.Now()
	var sent []protocol.PacketNumber
	for h.SendMode(now) == SendAny {
		sent = append(sent, h.hTestSend(now, handler, 1200))
		if len(sent) > 1000 {
			t.Fatal("nothing held it back")
		}
	}
	if mode := h.SendMode(now); mode != SendAck {
		t.Fatal("acknowledgements must go out still, but it says ", mode)
	}
	if want := 100_000/(int(protocol.MaxPacketBufferSize)+hFrameMemory+hPacketMemory) + 1; len(sent) != want {
		t.Fatal("sent ", len(sent), " packets, not ", want)
	}
	now = now.Add(100 * time.Millisecond)
	if _, err := h.ReceivedAck(hTestAck(sent[0], sent[1]), protocol.Encryption1RTT, now); err != nil {
		t.Fatal(err)
	}
	if mode := h.SendMode(now); mode != SendAny {
		t.Fatal("there is memory again, but it says ", mode)
	}
	// probes go out whatever the memory says: without them a connection that hears nothing would not recover
	h.hTestSend(now, handler, 1200)
	h.hTestSend(now, handler, 1200)
	now = now.Add(10 * time.Second)
	if err := h.OnLossDetectionTimeout(now); err != nil {
		t.Fatal(err)
	}
	if mode := h.SendMode(now); mode != SendPTOAppData {
		t.Fatal("no probe goes out: ", mode)
	}
}

// A frame has the buffer of a whole packet, however little it carries: many small ones count for that.
func TestH_SendMemoryCountsWholeBuffers(t *testing.T) {
	h := hSendingHandler(&hTestMemory{most: 1 << 30})
	for range 10 {
		h.hTestSend(monotime.Now(), &hNoFrameHandler{}, 1)
	}
	if h.hSends.taken < 10*int64(protocol.MaxPacketBufferSize) {
		t.Fatal("ten buffers count for ", h.hSends.taken, " bytes")
	}
}

// All of it comes back, acknowledged or lost, and the memory hears of the round trip before it hears that nothing
// is on its way: on LTE one acknowledgement often is for all there is.
func TestH_SendMemoryComesBack(t *testing.T) {
	memory := &hTestMemory{most: 1 << 30}
	h := hSendingHandler(memory)
	handler := &hNoFrameHandler{}
	now := monotime.Now()
	var last protocol.PacketNumber
	for range 20 {
		last = h.hTestSend(now, handler, 1200)
	}
	most := h.hSends.taken
	now = now.Add(100 * time.Millisecond)
	if _, err := h.ReceivedAck(hTestAck(last, last), protocol.Encryption1RTT, now); err != nil { // the others are lost
		t.Fatal(err)
	}
	if err := h.OnLossDetectionTimeout(now.Add(time.Second)); err != nil {
		t.Fatal(err)
	}
	if handler.lost != 19 || h.hSends.taken != 0 {
		t.Fatal(handler.lost, " packets were lost, and ", h.hSends.taken, " bytes are still counted")
	}
	memory.calls = nil
	last = h.hTestSend(now, handler, 1200)
	if _, err := h.ReceivedAck(hTestAck(last, last), protocol.Encryption1RTT, now.Add(100*time.Millisecond)); err != nil {
		t.Fatal(err)
	}
	if !slices.Equal(memory.calls, []string{"round", "rest"}) {
		t.Fatal("it was told ", memory.calls)
	}
	if first := memory.rounds[0]; first.Most != most || first.Carried != 1230 {
		t.Fatalf("the round trip was told as %+v, with %d bytes at most", first, most)
	}
}

// hFastSender always lets more go out, as Hysteria's congestion control does on a line slower than it was told.
type hFastSender struct{}

func (*hFastSender) SetRTTStatsProvider(congestion.RTTStatsProvider)  {}
func (*hFastSender) TimeUntilSend(congestion.ByteCount) monotime.Time { return 0 }
func (*hFastSender) HasPacingBudget(monotime.Time) bool               { return true }
func (*hFastSender) CanSend(congestion.ByteCount) bool                { return true }
func (*hFastSender) MaybeExitSlowStart()                              {}
func (*hFastSender) OnRetransmissionTimeout(bool)                     {}
func (*hFastSender) SetMaxDatagramSize(congestion.ByteCount)          {}
func (*hFastSender) InSlowStart() bool                                { return false }
func (*hFastSender) InRecovery() bool                                 { return false }
func (*hFastSender) GetCongestionWindow() congestion.ByteCount        { return 1 << 30 }
func (*hFastSender) OnPacketSent(monotime.Time, congestion.ByteCount, congestion.PacketNumber, congestion.ByteCount, bool) {
}
func (*hFastSender) OnPacketAcked(congestion.PacketNumber, congestion.ByteCount, congestion.ByteCount, monotime.Time) {
}
func (*hFastSender) OnCongestionEvent(congestion.PacketNumber, congestion.ByteCount, congestion.ByteCount) {
}
