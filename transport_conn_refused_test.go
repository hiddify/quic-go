//go:build unix

package quic

import (
	"context"
	"crypto/tls"
	"errors"
	"net"
	"syscall"
	"testing"
	"time"
)

// A dial to a port where nothing listens ends with the Port Unreachable answer, long before
// the handshake timeout.
func TestDialConnectedRefusedBeforeFirstPacket(t *testing.T) {
	closed, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	remoteAddr := closed.LocalAddr().(*net.UDPAddr)
	err = closed.Close()
	if err != nil {
		t.Fatal(err)
	}
	conn, err := net.DialUDP("udp", nil, remoteAddr)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.Close()
	transport := &Transport{Conn: WrapConnected(conn)}
	defer transport.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	start := time.Now()
	_, err = transport.Dial(ctx, remoteAddr, &tls.Config{ServerName: "example.org", NextProtos: []string{"h3"}}, &Config{HandshakeIdleTimeout: 10 * time.Second})
	if !errors.Is(err, syscall.ECONNREFUSED) {
		t.Fatalf("expected connection refused, got: %v", err)
	}
	if elapsed := time.Since(start); elapsed > 5*time.Second {
		t.Fatalf("the dial took %s", elapsed)
	}
}
