package quic

import (
	"github.com/sagernet/quic-go/internal/ackhandler"
	"github.com/sagernet/quic-go/internal/protocol"
)

type (
	// HSendMemory limits how much memory the packets of one connection take that are on their way.
	HSendMemory = ackhandler.HSendMemory
	// HSendRound is what a connection sent within a round trip.
	HSendRound = ackhandler.HSendRound
)

// HNewSendMemory is asked at the start of every connection of a client. nil leaves the connection as it is. Set it
// before any connection is made.
var HNewSendMemory func() HSendMemory

// hLimitSends has what a client sends limited by HNewSendMemory. A server's connections belong to many users,
// whose downloads must not wait for each other.
func (c *Conn) hLimitSends() {
	if HNewSendMemory == nil || c.perspective == protocol.PerspectiveServer {
		return
	}
	if c.hSendMemory = HNewSendMemory(); c.hSendMemory != nil {
		c.sentPacketHandler.HLimitSends(c.hSendMemory)
	}
}
