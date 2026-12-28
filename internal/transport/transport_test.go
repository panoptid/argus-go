package transport

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"errors"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"net/http/httptrace"
	"sync/atomic"
	"testing"
	"time"
)

func newTLSServer(t *testing.T, configure func(*httptest.Server)) (*httptest.Server, *tls.Config) {
	t.Helper()
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		_, _ = io.WriteString(w, r.Proto)
	}))
	server.EnableHTTP2 = true
	if configure != nil {
		configure(server)
	}
	server.StartTLS()
	t.Cleanup(server.Close)
	roots := x509.NewCertPool()
	roots.AddCert(server.Certificate())
	return server, &tls.Config{RootCAs: roots}
}

func get(t *testing.T, client *http.Client, ctx context.Context, url string) (proto string, reused bool, err error) {
	t.Helper()
	ctx = httptrace.WithClientTrace(ctx, &httptrace.ClientTrace{
		GotConn: func(info httptrace.GotConnInfo) { reused = info.Reused },
	})
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, url, nil)
	if err != nil {
		t.Fatal(err)
	}
	resp, err := client.Do(req)
	if err != nil {
		return "", reused, err
	}
	defer func() { _ = resp.Body.Close() }()
	body, err := io.ReadAll(resp.Body)
	return string(body), reused, err
}

func TestHTTP2KeepAlive(t *testing.T) {
	server, tlsConfig := newTLSServer(t, nil)
	client := &http.Client{Transport: New(5*time.Second, tlsConfig)}
	for i := range 3 {
		proto, reused, err := get(t, client, context.Background(), server.URL)
		if err != nil {
			t.Fatal(err)
		}
		if proto != "HTTP/2.0" || reused != (i > 0) {
			t.Errorf("request %d: %s, reused = %v", i, proto, reused)
		}
	}
	if tlsConfig.MinVersion != 0 || tlsConfig.NextProtos != nil {
		t.Error("New must not modify its argument")
	}
}

func TestTLSIsVerifiedAndModern(t *testing.T) {
	server, _ := newTLSServer(t, nil)
	var unknownAuthority x509.UnknownAuthorityError
	if _, _, err := get(t, &http.Client{Transport: New(5*time.Second, nil)}, context.Background(), server.URL); !errors.As(err, &unknownAuthority) {
		t.Errorf("an untrusted certificate must be refused, got %v", err)
	}

	old, tlsConfig := newTLSServer(t, func(s *httptest.Server) { s.TLS = &tls.Config{MaxVersion: tls.VersionTLS11} }) //nolint:gosec // the point of the test
	if proto, _, err := get(t, &http.Client{Transport: New(5*time.Second, tlsConfig)}, context.Background(), old.URL); err == nil {
		t.Errorf("TLS 1.1 must be refused, got %s", proto)
	}
}

// slowListener makes every TLS handshake as slow as one with a distant server.
type slowListener struct {
	net.Listener
	delay    time.Duration
	accepted atomic.Int64
}

func (l *slowListener) Accept() (net.Conn, error) {
	conn, err := l.Listener.Accept()
	if err == nil {
		l.accepted.Add(1)
		conn = &slowConn{Conn: conn, until: time.Now().Add(l.delay)}
	}
	return conn, err
}

type slowConn struct {
	net.Conn
	until time.Time
}

func (c *slowConn) Read(p []byte) (int, error) {
	time.Sleep(time.Until(c.until))
	return c.Conn.Read(p)
}

// TestAbandonedHandshakeWarmsThePool checks that a first request that gives up while
// the connection is being established leaves it behind for the next one.
func TestAbandonedHandshakeWarmsThePool(t *testing.T) {
	var listener *slowListener
	server, tlsConfig := newTLSServer(t, func(s *httptest.Server) {
		listener = &slowListener{Listener: s.Listener, delay: 300 * time.Millisecond}
		s.Listener = listener
	})
	client := &http.Client{Transport: New(10*time.Second, tlsConfig)}

	ctx, cancel := context.WithTimeout(context.Background(), 50*time.Millisecond)
	defer cancel()
	if _, _, err := get(t, client, ctx, server.URL); !errors.Is(err, context.DeadlineExceeded) {
		t.Fatalf("first request: %v", err)
	}
	time.Sleep(600 * time.Millisecond)
	if _, _, err := get(t, client, context.Background(), server.URL); err != nil {
		t.Errorf("second request: %v", err)
	}
	if n := listener.accepted.Load(); n != 1 {
		t.Errorf("%d connections were opened, want the first one to be used", n)
	}
}

func TestConnectTimeoutCoversTheTLSHandshake(t *testing.T) {
	server, tlsConfig := newTLSServer(t, func(s *httptest.Server) {
		s.Listener = &slowListener{Listener: s.Listener, delay: 2 * time.Second}
	})
	started := time.Now()
	_, _, err := get(t, &http.Client{Transport: New(60*time.Millisecond, tlsConfig)}, context.Background(), server.URL)
	if err == nil || time.Since(started) > time.Second {
		t.Errorf("err = %v after %s", err, time.Since(started))
	}
}
