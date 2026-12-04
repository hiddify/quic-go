package quic

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/tls"
	"crypto/x509"
	"crypto/x509/pkix"
	"errors"
	"fmt"
	"math/big"
	"net"
	"strings"
	"testing"
	"time"
)

// newCertWithManyNames returns a self-signed certificate valid for many DNS
// names, like a CDN certificate. A hostname verification failure against it
// produces an error message over a thousand bytes long.
func newCertWithManyNames(t *testing.T, names int) (tls.Certificate, *x509.CertPool) {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		t.Fatal(err)
	}
	var dnsNames []string
	for i := range names {
		dnsNames = append(dnsNames, fmt.Sprintf("*.cdn-customer-%03d.example.com", i))
	}
	tmpl := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "cdn"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().Add(time.Hour),
		DNSNames:              dnsNames,
		KeyUsage:              x509.KeyUsageDigitalSignature | x509.KeyUsageCertSign,
		ExtKeyUsage:           []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, &key.PublicKey, key)
	if err != nil {
		t.Fatal(err)
	}
	leaf, err := x509.ParseCertificate(der)
	if err != nil {
		t.Fatal(err)
	}
	pool := x509.NewCertPool()
	pool.AddCert(leaf)
	return tls.Certificate{Certificate: [][]byte{der}, PrivateKey: key, Leaf: leaf}, pool
}

func listenTestServer(t *testing.T, cert tls.Certificate) *Listener {
	t.Helper()
	ln, err := ListenAddr("127.0.0.1:0", &tls.Config{
		Certificates: []tls.Certificate{cert},
		NextProtos:   []string{"test"},
	}, &Config{EnableDatagrams: true})
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { ln.Close() })
	return ln
}

// A Chrome-parroting client whose certificate check fails must close the
// connection with a CRYPTO_ERROR carrying the TLS alert, as crypto/tls does,
// and must not crash while sending it.
func TestChromeParrotCertificateErrorIsCryptoError(t *testing.T) {
	cert, pool := newCertWithManyNames(t, 40)
	ln := listenTestServer(t, cert)

	udpConn, err := net.ListenUDP("udp", &net.UDPAddr{IP: net.IPv4(127, 0, 0, 1)})
	if err != nil {
		t.Fatal(err)
	}
	tr := &Transport{Conn: udpConn, ConnectionIDGenerator: ZeroLengthConnectionIDGenerator{}}
	defer tr.Close()

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	_, err = tr.Dial(ctx, ln.Addr(), &tls.Config{
		ServerName: "other.example.org",
		RootCAs:    pool,
		NextProtos: []string{"test"},
	}, &Config{ChromeParrot: true})
	if err == nil {
		t.Fatal("dial succeeded, want a certificate error")
	}
	var transportErr *TransportError
	if !errors.As(err, &transportErr) {
		t.Fatalf("got %T %v, want a *TransportError", err, err)
	}
	if !transportErr.ErrorCode.IsCryptoError() {
		t.Fatalf("got error code %s, want a CRYPTO_ERROR", transportErr.ErrorCode)
	}
	if len(err.Error()) < 1000 {
		t.Fatalf("the certificate error should be long for this test, got %d bytes", len(err.Error()))
	}
}

// A local close whose reason does not fit in one packet must not crash: the
// reason phrase is cut so that the CONNECTION_CLOSE packet fits.
func TestCloseWithLongReason(t *testing.T) {
	cert, pool := newCertWithManyNames(t, 1)
	ln := listenTestServer(t, cert)

	ctx, cancel := context.WithTimeout(context.Background(), 5*time.Second)
	defer cancel()
	conn, err := DialAddr(ctx, ln.Addr().String(), &tls.Config{
		ServerName: "x.cdn-customer-000.example.com",
		RootCAs:    pool,
		NextProtos: []string{"test"},
	}, nil)
	if err != nil {
		t.Fatal(err)
	}
	serverConn, err := ln.Accept(ctx)
	if err != nil {
		t.Fatal(err)
	}

	reason := strings.Repeat("é", 2000) // 4000 bytes, multi-byte runes
	if err := conn.CloseWithError(42, reason); err != nil {
		t.Fatal(err)
	}

	select {
	case <-serverConn.Context().Done():
	case <-ctx.Done():
		t.Fatal("the server never saw the CONNECTION_CLOSE")
	}
	var appErr *ApplicationError
	if !errors.As(context.Cause(serverConn.Context()), &appErr) {
		t.Fatalf("got %v, want an *ApplicationError", context.Cause(serverConn.Context()))
	}
	if appErr.ErrorCode != 42 {
		t.Fatalf("got error code %d, want 42", appErr.ErrorCode)
	}
	if len(appErr.ErrorMessage) == 0 || len(appErr.ErrorMessage) >= len(reason) {
		t.Fatalf("got a %d byte reason, want it cut below %d bytes", len(appErr.ErrorMessage), len(reason))
	}
	if !strings.HasPrefix(reason, appErr.ErrorMessage) || strings.ContainsRune(appErr.ErrorMessage, '�') {
		t.Fatal("the reason was not cut at a rune boundary")
	}
}
