package quic

import "sync/atomic"

// datagramCount counts the large datagrams that arrived, see CountDatagrams.
type datagramCount struct {
	minimum atomic.Uint32 // 0: none are counted
	count   atomic.Uint32
}

func (d *datagramCount) received(size uint32) {
	if minimum := d.minimum.Load(); minimum != 0 && size >= minimum {
		d.count.Add(1)
	}
}

// CountDatagrams counts, from now on and from zero, the UDP datagrams of at least size bytes that
// bring a valid packet of the established connection. They show how wide the path from the peer is,
// which the application cannot see: the peer's path MTU probes carry nothing for it.
func (c *Conn) CountDatagrams(size uint32) {
	c.datagramCount.minimum.Store(size)
	c.datagramCount.count.Store(0)
}

// DatagramsCounted is how many CountDatagrams has counted.
func (c *Conn) DatagramsCounted() uint32 {
	return c.datagramCount.count.Load()
}
