package quic

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"math/big"
	"net"
	"testing"
	"time"
)

// The run loop replaces the connection's socket when it switches to another path, while other
// goroutines (http3's control stream, a caller that logs the address) read it. Run with -race.
func TestPathSwitchWhileStateIsRead(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	template := &x509.Certificate{SerialNumber: big.NewInt(1), NotAfter: time.Now().Add(time.Hour)}
	certificate, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	newTransport := func() *Transport {
		socket, listenErr := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
		if listenErr != nil {
			t.Fatal(listenErr)
		}
		transport := &Transport{Conn: socket}
		t.Cleanup(func() {
			transport.Close()
			socket.Close()
		})
		return transport
	}
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	server := newTransport()
	listener, err := server.Listen(&tls.Config{
		Certificates: []tls.Certificate{{Certificate: [][]byte{certificate}, PrivateKey: key}},
		NextProtos:   []string{"test"},
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer listener.Close()
	go listener.Accept(ctx)
	conn, err := newTransport().Dial(ctx, server.Conn.LocalAddr(), &tls.Config{InsecureSkipVerify: true, NextProtos: []string{"test"}}, nil)
	if err != nil {
		t.Fatal(err)
	}
	defer conn.CloseWithError(0, "")

	stop, stopped := make(chan struct{}), make(chan struct{})
	go func() {
		defer close(stopped)
		for {
			select {
			case <-stop:
				return
			default:
				conn.ConnectionState()
				conn.LocalAddr()
				conn.RemoteAddr()
			}
		}
	}()
	second := newTransport()
	path, err := conn.AddPath(second)
	if err != nil {
		t.Fatal(err)
	}
	if err = path.Probe(ctx); err != nil {
		t.Fatal(err)
	}
	if err = path.Switch(); err != nil {
		t.Fatal(err)
	}
	for conn.LocalAddr().String() != second.Conn.LocalAddr().String() {
		if ctx.Err() != nil {
			t.Fatal("the connection did not switch to the new path")
		}
		time.Sleep(time.Millisecond)
	}
	close(stop)
	<-stopped
}
