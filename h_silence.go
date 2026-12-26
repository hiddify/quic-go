package quic

import (
	"context"
	"sync/atomic"
	"time"

	"github.com/sagernet/quic-go/internal/monotime"
)

// A connection whose packets a filter drops from some moment on, that a NAT forgot, or whose server
// restarted, says so only after the idle timeout, 30 seconds. A client that opens its streams on it
// meanwhile has them hang. The peer acknowledges within milliseconds, so the client can know much
// sooner, and open the next streams on a new connection.
//
// Nothing here wakes the device up: it is looked at when a stream is wanted.

// hSilence is the part of a connection.
type hSilence struct {
	// asked is when the first packet went out that wants an acknowledgement and that nothing came after;
	// 0: none
	asked   atomic.Int64
	retired atomic.Bool
}

func (c *Conn) hAsked(now monotime.Time) {
	c.firstAckElicitingPacketAfterIdleSentTime = now
	c.hSilence.asked.Store(int64(now))
}

func (c *Conn) hHeard() {
	c.firstAckElicitingPacketAfterIdleSentTime = 0
	c.hSilence.asked.Store(0)
}

// SilentFor is how long the peer has not answered: nothing came since a packet that wants an
// acknowledgement went out. It is 0 on a connection that works or has nothing to ask, and before the
// handshake is complete, which has a timeout of its own.
func (c *Conn) SilentFor() time.Duration {
	asked := c.hSilence.asked.Load()
	if asked == 0 {
		return 0
	}
	select {
	case <-c.handshakeCompleteChan:
		return max(monotime.Since(monotime.Time(asked)), 0)
	default:
		return 0
	}
}

// Retire tells that no new streams will be opened. The streams that are open go on; without any the
// connection is not kept alive any more, and ends with its idle timeout.
func (c *Conn) Retire() {
	c.hSilence.retired.Store(true)
}

// hIsLeft reports whether nothing keeps the connection any more.
func (c *Conn) hIsLeft() bool {
	return c.hSilence.retired.Load() && !c.streamsMap.hHasStreams()
}

func (m *streamsMap) hHasStreams() bool {
	m.mutex.Lock()
	defer m.mutex.Unlock()
	m.outgoingBidiStreams.mutex.RLock()
	defer m.outgoingBidiStreams.mutex.RUnlock()
	return len(m.outgoingBidiStreams.streams) > 0
}

// SilenceWatch follows the connections that are dialed with its context, where the connection itself
// is out of reach, inside a library.
type SilenceWatch struct {
	conn atomic.Pointer[Conn]
}

type silenceWatchKey struct{}

// WithSilenceWatch returns a context for dialing.
func WithSilenceWatch(ctx context.Context, watch *SilenceWatch) context.Context {
	return context.WithValue(ctx, silenceWatchKey{}, watch)
}

func hWatchSilence(ctx context.Context, conn *Conn) {
	if watch, ok := ctx.Value(silenceWatchKey{}).(*SilenceWatch); ok {
		watch.conn.Store(conn)
	}
}

// SilentFor is that of the connection dialed last, 0 without one or when it has ended.
func (w *SilenceWatch) SilentFor() time.Duration {
	conn := w.conn.Load()
	if conn == nil || conn.Context().Err() != nil {
		return 0
	}
	return conn.SilentFor()
}

// Retire retires the connection dialed last.
func (w *SilenceWatch) Retire() {
	if conn := w.conn.Load(); conn != nil {
		conn.Retire()
	}
}

// Ended reports whether the connection dialed last has ended.
func (w *SilenceWatch) Ended() bool {
	conn := w.conn.Load()
	return conn == nil || conn.Context().Err() != nil
}
