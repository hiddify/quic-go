package quic

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"io"
	"math/big"
	"net"
	"sync/atomic"
	"testing"
	"time"

	"github.com/stretchr/testify/require"
)

// hCutConn is a socket whose packets get lost from some moment on, both ways.
type hCutConn struct {
	net.PacketConn
	cut atomic.Bool
}

func (c *hCutConn) ReadFrom(p []byte) (int, net.Addr, error) {
	for {
		n, addr, err := c.PacketConn.ReadFrom(p)
		if err != nil || !c.cut.Load() {
			return n, addr, err
		}
	}
}

func (c *hCutConn) WriteTo(p []byte, addr net.Addr) (int, error) {
	if c.cut.Load() {
		return len(p), nil
	}
	return c.PacketConn.WriteTo(p, addr)
}

func TestH_Silence(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	template := &x509.Certificate{SerialNumber: big.NewInt(1), NotAfter: time.Now().Add(time.Hour)}
	certificate, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	require.NoError(t, err)
	socket := func() net.PacketConn {
		conn, err := net.ListenPacket("udp", "127.0.0.1:0")
		require.NoError(t, err)
		t.Cleanup(func() { conn.Close() })
		return conn
	}
	ctx, cancel := context.WithTimeout(context.Background(), 20*time.Second)
	defer cancel()
	serverSocket := socket()
	listener, err := Listen(serverSocket, &tls.Config{
		Certificates: []tls.Certificate{{Certificate: [][]byte{certificate}, PrivateKey: key}}, NextProtos: []string{"test"},
	}, nil)
	require.NoError(t, err)
	defer listener.Close()
	go func() {
		for {
			conn, err := listener.Accept(ctx)
			if err != nil {
				return
			}
			go func() {
				for {
					stream, err := conn.AcceptStream(ctx)
					if err != nil {
						return
					}
					go func() {
						io.Copy(stream, stream)
						stream.Close()
					}()
				}
			}()
		}
	}()
	dial := func(keepAlive time.Duration) (*Conn, *SilenceWatch, *hCutConn) {
		cut := &hCutConn{PacketConn: socket()}
		watch := new(SilenceWatch)
		conn, err := Dial(WithSilenceWatch(ctx, watch), cut, serverSocket.LocalAddr(), &tls.Config{InsecureSkipVerify: true, NextProtos: []string{"test"}},
			&Config{KeepAlivePeriod: keepAlive, MaxIdleTimeout: time.Second})
		require.NoError(t, err)
		return conn, watch, cut
	}
	conn, watch, cut := dial(100 * time.Millisecond)
	stream, err := conn.OpenStreamSync(ctx)
	require.NoError(t, err)
	ping := func() {
		_, err = stream.Write([]byte("ping"))
		require.NoError(t, err)
	}
	reply := make([]byte, 4)
	for range 3 {
		ping()
		_, err = io.ReadFull(stream, reply)
		require.NoError(t, err)
		time.Sleep(30 * time.Millisecond)
		require.Less(t, conn.SilentFor(), 100*time.Millisecond, "it answers")
	}
	cut.cut.Store(true)
	require.Less(t, conn.SilentFor(), 100*time.Millisecond, "nothing was asked")
	ping()
	time.Sleep(300 * time.Millisecond)
	require.Greater(t, conn.SilentFor(), 200*time.Millisecond)
	require.Greater(t, watch.SilentFor(), 200*time.Millisecond)
	cut.cut.Store(false)
	require.Eventually(t, func() bool { return conn.SilentFor() == 0 }, 5*time.Second, time.Millisecond, "it answers again")
	_, err = io.ReadFull(stream, reply)
	require.NoError(t, err)

	// a retired connection stays for its streams, and is not kept alive without any
	watch.Retire()
	time.Sleep(1500 * time.Millisecond)
	require.NoError(t, conn.Context().Err(), "it has a stream")
	stream.Close()
	_, err = io.ReadAll(stream)
	require.NoError(t, err)
	select {
	case <-conn.Context().Done():
	case <-time.After(5 * time.Second):
		t.Fatal("it is still kept alive")
	}
	require.Zero(t, watch.SilentFor())
}
