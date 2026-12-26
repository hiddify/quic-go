package http3

import (
	"slices"
	"time"
)

// SilenceTimeout is how long the peer may leave a connection without any answer until new requests go
// over a new one, see [quic.Conn.SilentFor]. A variable for tests.
var SilenceTimeout = 5 * time.Second

// hRetireSilent takes the cached connection to hostname away from new requests when the peer does not
// answer on it any more. The requests on it go on. The caller holds the mutex.
func (t *Transport) hRetireSilent(hostname string, cl *roundTripperWithCount) bool {
	select {
	case <-cl.dialing:
	default:
		return false
	}
	if cl.conn == nil || cl.conn.SilentFor() < SilenceTimeout {
		return false
	}
	cl.conn.Retire()
	t.hRetired = append(slices.DeleteFunc(t.hRetired, func(it *roundTripperWithCount) bool {
		return it.conn.Context().Err() != nil
	}), cl)
	delete(t.clients, hostname)
	return true
}

func (t *Transport) hCloseRetired() {
	for _, cl := range t.hRetired {
		cl.Close()
	}
	t.hRetired = nil
}

// hRemoveClient forgets cl, unless another connection has taken its place.
func (t *Transport) hRemoveClient(hostname string, cl *roundTripperWithCount) {
	t.mutex.Lock()
	defer t.mutex.Unlock()
	if t.clients[hostname] == cl {
		delete(t.clients, hostname)
	}
}
