package quic

import "testing"

func TestH_DatagramCount(t *testing.T) {
	conn := &Conn{}
	conn.datagramCount.received(1400)
	if conn.DatagramsCounted() != 0 {
		t.Fatal("counted before CountDatagrams")
	}
	conn.CountDatagrams(1333)
	for _, size := range []uint32{1200, 1332, 1333, 1450} {
		conn.datagramCount.received(size)
	}
	if count := conn.DatagramsCounted(); count != 2 {
		t.Fatal("counted ", count)
	}
	conn.CountDatagrams(1333)
	if conn.DatagramsCounted() != 0 {
		t.Fatal("the count did not start again")
	}
}
