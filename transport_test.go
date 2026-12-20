package argus

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/panoptid/argus-go/internal/transport"
)

// blackHoleProxy forwards TCP connections. After freeze, the connections it has
// already accepted silently swallow all data, as behind a NAT that forgot them; new
// connections work.
type blackHoleProxy struct {
	net.Listener
	mu     sync.Mutex
	frozen []*atomic.Bool
}

func newBlackHoleProxy(t *testing.T, target string) *blackHoleProxy {
	t.Helper()
	listener, err := net.Listen("tcp", "127.0.0.1:0")
	if err != nil {
		t.Fatal(err)
	}
	p := &blackHoleProxy{Listener: listener}
	t.Cleanup(func() { _ = listener.Close() })
	go func() {
		for {
			client, err := listener.Accept()
			if err != nil {
				return
			}
			server, err := net.Dial("tcp", target)
			if err != nil {
				_ = client.Close()
				continue
			}
			frozen := &atomic.Bool{}
			p.mu.Lock()
			p.frozen = append(p.frozen, frozen)
			p.mu.Unlock()
			go p.pipe(client, server, frozen)
			go p.pipe(server, client, frozen)
		}
	}()
	return p
}

func (p *blackHoleProxy) pipe(to, from net.Conn, frozen *atomic.Bool) {
	defer to.Close()
	buffer := make([]byte, 32<<10)
	for {
		n, err := from.Read(buffer)
		if err != nil {
			return
		}
		if !frozen.Load() {
			if _, err := to.Write(buffer[:n]); err != nil {
				return
			}
		}
	}
}

func (p *blackHoleProxy) freeze() {
	p.mu.Lock()
	defer p.mu.Unlock()
	for _, f := range p.frozen {
		f.Store(true)
	}
}

// TestRecoveryFromADeadHTTP2Connection: without special care an HTTP/2 client keeps
// using a connection that a NAT has dropped, and every request times out until the
// kernel gives up on it some fifteen minutes later.
func TestRecoveryFromADeadHTTP2Connection(t *testing.T) {
	var protocol atomic.Value
	server := httptest.NewUnstartedServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		protocol.Store(r.Proto)
		_, _ = io.Copy(io.Discard, r.Body)
		allow(w, r)
	}))
	server.EnableHTTP2 = true
	server.StartTLS()
	defer server.Close()
	proxy := newBlackHoleProxy(t, server.Listener.Addr().String())

	cfg := testConfig("https://" + proxy.Addr().String())
	cfg.EvalTimeout = 400 * time.Millisecond
	cfg.BreakerFailureThreshold = 1000
	logs := &logBuffer{}
	c, err := New(cfg, WithLogger(logs.logger()))
	if err != nil {
		t.Fatal(err)
	}
	roots := x509.NewCertPool()
	roots.AddCert(server.Certificate())
	c.http.Transport = transport.New(5*time.Second, &tls.Config{RootCAs: roots})

	evaluate := func() Decision { return c.EvaluateOTPSend(context.Background(), EvaluateInput{IP: testIP}) }
	// The very first call may lose against a slow CI machine; warm up.
	for range 10 {
		if !evaluate().FailOpen {
			break
		}
	}
	if d := evaluate(); d.FailOpen || protocol.Load() != "HTTP/2.0" {
		t.Fatalf("warm-up: %v over %v", d.Err, protocol.Load())
	}

	proxy.freeze()
	if d := evaluate(); d.FailOpenReason != ReasonTransportError {
		t.Fatalf("the dead connection should have swallowed this request: %+v", d)
	}
	recovered := 0
	for range 5 {
		if !evaluate().FailOpen {
			recovered++
		}
	}
	if recovered < 3 {
		t.Errorf("only %d of 5 calls succeeded after the connection died: %s", recovered, logs)
	}
}

func TestConnectionsAreReused(t *testing.T) {
	var connections atomic.Int64
	server := httptest.NewUnstartedServer(allow)
	server.Config.ConnState = func(_ net.Conn, state http.ConnState) {
		if state == http.StateNew {
			connections.Add(1)
		}
	}
	server.Start()
	defer server.Close()
	cfg := testConfig(server.URL)
	cfg.EvalTimeout = 5 * time.Second
	c, err := New(cfg, WithLogger((&logBuffer{}).logger()))
	if err != nil {
		t.Fatal(err)
	}
	for range 20 {
		if d := c.EvaluateOTPSend(context.Background(), EvaluateInput{IP: testIP}); d.FailOpen {
			t.Fatal(d.Err)
		}
	}
	if n := connections.Load(); n != 1 {
		t.Errorf("20 sequential calls used %d connections", n)
	}
}

func TestOversizedResponseIsRefused(t *testing.T) {
	f := newFixture(t, reply(200, `{"decision":"block","padding":"`+strings.Repeat("x", maxResponseBytes)+`"}`), nil)
	if d := f.evaluate(); d.FailOpenReason != ReasonInvalidResponse {
		t.Errorf("decision = %+v", d)
	}
}
