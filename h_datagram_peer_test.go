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

	"github.com/stretchr/testify/require"
)

// A client that uses datagrams without having announced them gets some back, and not before.
func TestH_DatagramsToAPeerThatSentOne(t *testing.T) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	template := &x509.Certificate{SerialNumber: big.NewInt(1), NotAfter: time.Now().Add(time.Hour)}
	certificate, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	require.NoError(t, err)
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	listener, err := ListenAddr("127.0.0.1:0", &tls.Config{
		Certificates: []tls.Certificate{{Certificate: [][]byte{certificate}, PrivateKey: key}}, NextProtos: []string{"test"},
	}, &Config{EnableDatagrams: true})
	require.NoError(t, err)
	defer listener.Close()
	socket, err := net.ListenPacket("udp", "127.0.0.1:0")
	require.NoError(t, err)
	defer socket.Close()
	client, err := Dial(ctx, socket, listener.Addr(), &tls.Config{InsecureSkipVerify: true, NextProtos: []string{"test"}},
		&Config{EnableDatagrams: true, OmitMaxDatagramFrameSize: true})
	require.NoError(t, err)
	defer client.CloseWithError(0, "")
	server, err := listener.Accept(ctx)
	require.NoError(t, err)
	require.Error(t, server.SendDatagram([]byte("too early")))
	require.NoError(t, client.SendDatagram([]byte("ping")))
	received, err := server.ReceiveDatagram(ctx)
	require.NoError(t, err)
	require.Equal(t, "ping", string(received))
	require.NoError(t, server.SendDatagram([]byte("pong")))
	received, err = client.ReceiveDatagram(ctx)
	require.NoError(t, err)
	require.Equal(t, "pong", string(received))
	require.ErrorAs(t, server.SendDatagram(make([]byte, 1400)), new(*DatagramTooLargeError))
}
