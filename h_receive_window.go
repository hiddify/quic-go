package quic

import (
	"cmp"
	"maps"
	"slices"
	"time"

	"github.com/sagernet/quic-go/internal/monotime"
	"github.com/sagernet/quic-go/internal/protocol"
)

// HReceiveWindows sizes the receive windows of the streams of one connection, in place of the auto-tuning:
// by what is read of each, and by how much memory there is.
type HReceiveWindows interface {
	// Received tells of n bytes more of a stream.
	Received(id StreamID, n int64)
	// Read tells that n bytes more of it were read, and returns by how much more the peer may send now,
	// 0 when that is not worth a frame yet.
	// rtt is the shortest round trip, 0 when it is not known.
	Read(id StreamID, n int64, rtt time.Duration) int64
	// Debt is how much more waits than the windows are, because the peer was allowed more at first, and
	// whether that is more than there is memory for.
	Debt() (debt int64, short bool)
	// Extra takes n bytes of memory for the connection as a whole, or gives them back when negative. It
	// says whether there are so many.
	Extra(n int64) bool
	// Last tells that no more of it comes: it needs no window, but what waits of it is still memory.
	Last(id StreamID)
	// Done tells that nothing of it waits any more, and nothing will.
	Done(id StreamID)
	// Close ends them all, with the connection.
	Close()
}

// HNewReceiveWindows is asked at the start of every connection of a client, before it is used, and returns the first
// window of its streams, of at most most bytes. A nil one leaves the connection as it is. Set it before any
// connection is made.
var HNewReceiveWindows func(most int64) (windows HReceiveWindows, first int64)

// hLimitWindows has the windows of a client's streams sized by HNewReceiveWindows: of those it opens itself,
// which carry the downloads. It runs before the peer is told of the first ones. The connection as a whole
// gets its largest window at once: each stream is held back by its own, and those that nobody reads would
// take the window from the others.
//
// A connection that looks like Chrome's announces Chrome's 6 MB all the same: anyone on the way can read that
// first message. What was allowed can not be taken back, but nothing more is allowed until so much was read
// that the rest fits the stream's own window, see hDebt.
func (c *Conn) hLimitWindows() {
	if HNewReceiveWindows == nil || c.perspective == protocol.PerspectiveServer {
		return
	}
	windows, first := HNewReceiveWindows(int64(c.config.MaxStreamReceiveWindow))
	if windows == nil {
		return
	}
	c.hWindows, c.hFirstWindow = windows, protocol.ByteCount(first)
	if !c.config.ChromeParrot {
		c.config = c.config.Clone()
		c.config.InitialConnectionReceiveWindow = c.config.MaxConnectionReceiveWindow
	}
}

// hOwnStreamWindow is the first receive window of the streams this side opens.
func (c *Conn) hOwnStreamWindow() protocol.ByteCount {
	if c.hWindows != nil && !c.config.ChromeParrot {
		return c.hFirstWindow
	}
	return protocol.ByteCount(c.config.InitialStreamReceiveWindow)
}

// hOwnStream has the window of a new stream sized by hWindows, if this side opens it.
func (c *Conn) hOwnStream(controller *streamFlowController) {
	id := controller.streamID
	if c.hWindows == nil || protocol.StreamTypeOf(id) != protocol.StreamTypeBidi || protocol.StreamInitiator(id) != c.perspective {
		return
	}
	controller.hWindows = c.hWindows
	announced := c.hOwnStreamWindow()
	controller.receiveWindow, controller.receiveWindowSize = announced, announced
	controller.hDebt = max(0, announced-c.hFirstWindow)
}

// hCloseWindows ends the windows, and the memory for what was sent, when the connection does.
func (c *Conn) hCloseWindows() {
	if c.hWindows != nil {
		c.hWindows.Close()
	}
	if c.hSendMemory != nil {
		c.hSendMemory.Close()
	}
}

// How long an app may read nothing while its connection stands still because of it, and while there is no
// memory for what it leaves; and how soon to look again.
var (
	hPausedAfter = 5 * time.Second
	hShortAfter  = time.Second
	hLookAfter   = 250 * time.Millisecond
)

// hExtraStep is by how much the connection's window grows for what nobody reads.
const hExtraStep = 1 << 20

// hArrived looks whether what nobody reads leaves the others too little of the connection's window, or of the
// memory. While there is memory the window grows by as much. If that is not enough, the streams nobody reads
// are ended. It needs the mutex.
func (c *connectionFlowController) hArrived() {
	if !c.hLimited {
		return
	}
	waits := c.highestReceived - c.bytesRead
	// once until the peer is told of it: the window looks as full for every packet that comes before
	if !c.hRenew && c.receiveWindow-c.highestReceived < c.receiveWindowSize/8 && waits >= c.receiveWindowSize/2 && c.hConn.hWindows.Extra(hExtraStep) {
		c.hExtra += hExtraStep
		c.receiveWindowSize += hExtraStep
		c.hRenew = true
	}
	if !c.hWatched && waits >= c.hConn.hFirstWindow {
		c.hWatched = true
		time.AfterFunc(hLookAfter, c.hConn.hRelieve)
	}
}

// hGiveBack ends what hArrived added once the apps read again. It needs the mutex.
func (c *connectionFlowController) hGiveBack() {
	if c.hExtra > 0 && c.highestReceived-c.bytesRead < c.receiveWindowSize/4 {
		c.receiveWindowSize -= c.hExtra
		c.hConn.hWindows.Extra(-int64(c.hExtra))
		c.hExtra = 0
	}
}

// hRelieve runs while much waits for its readers.
func (c *Conn) hRelieve() {
	flow := c.connFlowController
	flow.mutex.Lock()
	waits := flow.highestReceived - flow.bytesRead
	flow.hWatched = c.ctx.Err() == nil && waits >= c.hFirstWindow
	watched, size := flow.hWatched, flow.receiveWindowSize
	// not by what is free of the window alone: a fast download on a long line uses it up too
	full := flow.receiveWindow-flow.highestReceived < size/8 && waits >= size/2
	flow.mutex.Unlock()
	if !watched {
		return
	}
	debt, short := c.hWindows.Debt()
	if short || full {
		for _, stream := range c.hPaused(debt, short, waits, size) {
			stream.CancelRead(0)
		}
	}
	time.AfterFunc(hLookAfter, c.hRelieve)
}

// hPaused are the streams to end: of those with data that their apps could read and do not, the largest.
func (c *Conn) hPaused(debt int64, short bool, waits, size protocol.ByteCount) []*ReceiveStream {
	type pausedStream struct {
		*ReceiveStream
		unread protocol.ByteCount
	}
	after := hPausedAfter
	if short {
		after = hShortAfter
	}
	var (
		paused []pausedStream
		all    protocol.ByteCount
		held   bool // whether another stream needs the connection's window
	)
	now := monotime.Now()
	for _, stream := range c.streamsMap.hOutgoing() {
		unread, since, state := stream.receiveStr.hWaits()
		switch {
		case state == hEnded:
			waits -= unread // comes back with the peer's answer
		case !since.IsZero() && now.Sub(since) > after:
			paused = append(paused, pausedStream{stream.receiveStr, unread})
			all += unread
		case state == hOpen:
			held = true
		}
	}
	enough := protocol.ByteCount(max(1, debt/2))
	if !short {
		// data behind a lost packet fills the window too, and that is nobody's fault
		if !held || all < size/2 {
			return nil
		}
		enough = waits
	}
	slices.SortFunc(paused, func(a, b pausedStream) int { return cmp.Compare(b.unread, a.unread) })
	var streams []*ReceiveStream
	for _, stream := range paused {
		if enough <= 0 {
			break
		}
		enough -= stream.unread
		streams = append(streams, stream.ReceiveStream)
	}
	return streams
}

// hOutgoing are the streams this side opened.
func (m *streamsMap) hOutgoing() []*Stream {
	m.mutex.Lock()
	streams := m.outgoingBidiStreams
	m.mutex.Unlock()
	streams.mutex.RLock()
	defer streams.mutex.RUnlock()
	return slices.Collect(maps.Values(streams.streams))
}

type hStreamState uint8

const (
	hOpen  hStreamState = iota
	hWhole              // the peer sent its end, and needs no more window for it
	hEnded              // nobody is to read it any more
)

// hWaits is how much of the connection's window the stream holds, and since when its app could have read of
// it and did not: zero while there is nothing to read, also when what came is behind a lost packet.
func (s *ReceiveStream) hWaits() (unread protocol.ByteCount, since monotime.Time, state hStreamState) {
	s.mutex.Lock()
	defer s.mutex.Unlock()
	flow := s.flowController
	flow.mutex.Lock()
	unread = flow.highestReceived - flow.bytesRead
	flow.mutex.Unlock()
	switch {
	case s.cancelledLocally || s.isRemoteCancellationEffective() || s.closeForShutdownErr != nil:
		return unread, 0, hEnded
	case flow.receivedFinalOffset:
		state = hWhole
	}
	return unread, s.hReadable, state
}

// hLook notes since when there is something to read. It runs after data came, and with read after some was
// read. It needs the mutex.
func (s *ReceiveStream) hLook(read bool) {
	if !s.frameQueue.hPacked { // not limited
		return
	}
	readable := s.readPosInFrame < len(s.currentFrame)
	if !readable {
		_, readable = s.frameQueue.queue[s.frameQueue.readPos]
	}
	if !readable {
		s.hReadable = 0
	} else if read || s.hReadable.IsZero() {
		s.hReadable = monotime.Now()
	}
}

// hShort says whether the connection's window is to be renewed before a quarter of it was read. When streams
// nobody reads hold more than three quarters, the others never get that far: they stood still for good with
// up to 4 MB still free. It needs the mutex.
func (c *connectionFlowController) hShort() bool {
	if !c.hLimited {
		return false
	}
	if c.hRenew {
		return true
	}
	read := c.receiveWindowSize - (c.receiveWindow - c.bytesRead) // since it was renewed
	free := c.receiveWindow - c.highestReceived
	// the less is left, the less is worth a frame: with nothing left, all that was read
	return read >= max(1, min(32<<10, free), free/4)
}

// hRead tells of n bytes read, and says whether the peer may send more by now. It needs the mutex.
func (c *streamFlowController) hRead(n protocol.ByteCount) bool {
	if c.hDone.Load() {
		return false
	}
	more := protocol.ByteCount(c.hWindows.Read(c.streamID, int64(n), c.rttStats.MinRTT()))
	if c.receivedFinalOffset {
		if c.bytesRead >= c.highestReceived {
			c.hEnd()
		}
		return false
	}
	paid := min(more, c.hDebt)
	c.hDebt -= paid
	c.hOwed += more - paid
	return c.hOwed > 0
}

// hGrant is the new receive window of a stream, 0 when it stays. It needs the mutex.
func (c *streamFlowController) hGrant() protocol.ByteCount {
	if c.hOwed == 0 {
		return 0
	}
	c.receiveWindow += c.hOwed
	c.hOwed = 0
	return c.receiveWindow
}

// hLast runs once all is known to have come that ever will. What waits of it stays counted until it was read
// or dropped: it holds memory and the connection's window as before.
func (c *streamFlowController) hLast() {
	if c.hWindows == nil || c.hDone.Load() {
		return
	}
	c.mutex.Lock()
	defer c.mutex.Unlock()
	if c.bytesRead >= c.highestReceived {
		c.hEnd()
	} else {
		c.hWindows.Last(c.streamID)
	}
}

// hEnd gives the window back: nothing waits, and no more comes or nobody is to read it.
func (c *streamFlowController) hEnd() {
	if c.hWindows != nil && !c.hDone.Swap(true) {
		c.hWindows.Done(c.streamID)
	}
}
