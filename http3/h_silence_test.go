package http3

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
	"net/http"
	"sync/atomic"
	"testing"
	"time"

	"github.com/sagernet/quic-go"

	"github.com/stretchr/testify/require"
)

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

// When the connection dies without a word, requests go over a new one after SilenceTimeout. They
// failed until the idle timeout was over, 30 seconds.
func TestH_TransportLeavesASilentConnection(t *testing.T) {
	timeout := SilenceTimeout
	defer func() { SilenceTimeout = timeout }()
	SilenceTimeout = 500 * time.Millisecond
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	template := &x509.Certificate{SerialNumber: big.NewInt(1), NotAfter: time.Now().Add(time.Hour)}
	certificate, err := x509.CreateCertificate(rand.Reader, template, template, &key.PublicKey, key)
	require.NoError(t, err)
	socket, err := net.ListenPacket("udp", "127.0.0.1:0")
	require.NoError(t, err)
	defer socket.Close()
	server := &Server{
		TLSConfig: ConfigureTLSConfig(&tls.Config{Certificates: []tls.Certificate{{Certificate: [][]byte{certificate}, PrivateKey: key}}}),
		Handler:   http.HandlerFunc(func(writer http.ResponseWriter, _ *http.Request) { io.WriteString(writer, "hello") }),
	}
	defer server.Close()
	go server.Serve(socket)
	var dialed []*hCutConn
	transport := &Transport{Dial: func(ctx context.Context, _ string, tlsConfig *tls.Config, config *quic.Config) (*quic.Conn, error) {
		local, err := net.ListenPacket("udp", "127.0.0.1:0")
		if err != nil {
			return nil, err
		}
		t.Cleanup(func() { local.Close() })
		dialed = append(dialed, &hCutConn{PacketConn: local})
		return quic.DialEarly(ctx, dialed[len(dialed)-1], socket.LocalAddr(), tlsConfig, config)
	}, TLSClientConfig: &tls.Config{InsecureSkipVerify: true}}
	defer transport.Close()
	get := func() error {
		ctx, cancel := context.WithTimeout(context.Background(), 200*time.Millisecond)
		defer cancel()
		request, _ := http.NewRequestWithContext(ctx, http.MethodGet, "https://example.com/", nil)
		response, err := transport.RoundTrip(request)
		if err != nil {
			return err
		}
		defer response.Body.Close()
		_, err = io.Copy(io.Discard, response.Body)
		return err
	}
	for range 3 {
		require.NoError(t, get())
	}
	require.Len(t, dialed, 1)
	dialed[0].cut.Store(true)
	started := time.Now()
	require.Eventually(t, func() bool { return get() == nil }, 3*time.Second, time.Millisecond)
	require.Greater(t, time.Since(started), SilenceTimeout/2)
	require.Len(t, dialed, 2)
	// the end of the old connection does not take the new one away
	require.Len(t, transport.hRetired, 1)
	old := transport.hRetired[0]
	old.conn.CloseWithError(0, "")
	transport.hRemoveClient("example.com:443", old)
	require.NoError(t, get())
	require.Len(t, dialed, 2)
}
