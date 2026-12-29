package ackhandler

import (
	"time"

	"github.com/sagernet/quic-go/internal/monotime"
	"github.com/sagernet/quic-go/internal/protocol"
	"github.com/sagernet/quic-go/internal/wire"
)

// HSendMemory limits how much memory the packets of one connection take that are on their way. Each is kept
// until the peer acknowledges it, and no congestion window looks at the memory: Hysteria's is twice what its
// fixed speed sends in a round trip, 47 MB a second at 150 Mbit/s, however little the line takes.
// All calls come from the connection's own goroutine.
type HSendMemory interface {
	// Allows says whether a connection whose packets take so many bytes may send new data. It must be true for
	// a few packets at least: a connection with nothing on its way hears nothing, and would wait forever.
	Allows(taken int64) bool
	// Round tells after every round trip how it went.
	Round(HSendRound)
	// Rest tells that nothing is on its way any more.
	Rest()
	// Close ends it, with the connection.
	Close()
}

// HSendRound is what a connection sent within a round trip.
type HSendRound struct {
	Most    int64         // the memory its packets took at most
	Limited bool          // whether Allows said no
	Carried int64         // the bytes that were acknowledged
	Took    time.Duration // since the last one
}

const (
	// hPacketMemory is what a packet takes besides its frames: its record, their list, its place in the history.
	hPacketMemory = 128
	// hFrameMemory is what a frame takes besides its data, with what the allocator rounds up.
	hFrameMemory = 128
)

// hSends is what the packets on their way take.
type hSends struct {
	memory HSendMemory // nil without a limit
	taken  int64
	sent   protocol.ByteCount // in all, on the wire

	round      HSendRound
	roundEnd   protocol.PacketNumber
	roundStart monotime.Time
	carried    int64 // in all, when the round trip began
}

// HLimitSends has memory limit what the connection sends. It is called before the first packet.
func (h *sentPacketHandler) HLimitSends(memory HSendMemory) { h.hSends.memory = memory }

// hTake counts a packet that goes out. A frame has the buffer of a whole packet, however little it carries.
func (h *sentPacketHandler) hTake(p *packet) {
	s := &h.hSends
	if s.memory == nil {
		return
	}
	size := hPacketMemory
	for _, f := range p.StreamFrames {
		size += cap(f.Frame.Data) + hFrameMemory
	}
	for _, f := range p.Frames {
		if datagram, ok := f.Frame.(*wire.DatagramFrame); ok {
			size += len(datagram.Data) + hFrameMemory
		}
	}
	p.hMemory = int32(size)
	s.taken += int64(size)
	s.sent += p.Length
	s.round.Most = max(s.round.Most, s.taken)
}

// hGiveBack counts a packet that arrived or was lost. What a lost one carried is still kept, but it goes out
// again before anything new does (see framer.AppendStreamFrames), so both together stay within what is allowed.
func (h *sentPacketHandler) hGiveBack(p *packet) {
	if h.hSends.memory != nil {
		h.hSends.taken -= int64(p.hMemory)
	}
}

// hHeldBack says whether nothing new may be sent, because of the memory.
func (h *sentPacketHandler) hHeldBack() bool {
	s := &h.hSends
	if s.memory == nil || s.memory.Allows(s.taken) {
		return false
	}
	s.round.Limited = true
	return true
}

// hAcked ends the round trip when a packet that went out after it began was acknowledged.
func (h *sentPacketHandler) hAcked(largest protocol.PacketNumber, now monotime.Time) {
	s := &h.hSends
	if s.memory == nil {
		return
	}
	if largest >= s.roundEnd {
		carried := int64(s.sent-h.bytesInFlight) - h.connStats.BytesLost.Load()
		s.round.Carried, s.round.Took = carried-s.carried, now.Sub(s.roundStart)
		s.memory.Round(s.round)
		s.round = HSendRound{Most: s.taken}
		s.roundEnd, s.roundStart, s.carried = h.largestSentPacketNumber+1, now, carried
	}
	if s.taken == 0 { // after the round: one acknowledgement may be for all of it
		s.memory.Rest()
	}
}
