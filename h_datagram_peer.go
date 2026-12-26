package quic

// A client may leave max_datagram_frame_size out of its transport parameters and use datagrams all
// the same, so that its handshake does not tell it from a browser of that kind: Hysteria's own QUIC
// library can, and Xray does. RFC 9221 forbids datagrams to a peer that did not announce them, as it
// would close the connection. But a peer that sent one takes them: with this limit, which is what
// Hysteria assumes. Without it such a client got no answer to its UDP.
const hUnannouncedDatagramFrameSize = 1200

// hPeerTakesDatagrams is called on the run loop when the peer sent a datagram.
func (c *Conn) hPeerTakesDatagrams() {
	if c.hPeerSentDatagram.Swap(true) {
		return
	}
	if params := c.peerParams.Load(); params != nil { // else it is set with them
		c.packer.SetMaxDatagramFrameSize(c.peerMaxDatagramFrameSize(params))
	}
}
