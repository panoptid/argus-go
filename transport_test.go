package argus

import (
	"context"
	"crypto/tls"
	"crypto/x509"
	"io"
	"net"
	"net/http"
	"net/http/httptest"
	"strconv"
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
	defer func() { _ = to.Close() }()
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
	cfg.EvalTimeout = 2 * time.Second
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
	t.Run("truncated JSON string", func(t *testing.T) {
		f := newFixture(t, reply(200, `{"decision":"block","padding":"`+strings.Repeat("x", maxResponseBytes)+`"}`), nil)
		if d := f.evaluate(); !d.FailOpen || !d.Allowed() || d.FailOpenReason != ReasonInvalidResponse {
			t.Errorf("decision = %+v", d)
		}
	})

	t.Run("known Content-Length whitespace-padded valid JSON", func(t *testing.T) {
		prefix := `{"decision":"block"}`
		padded := prefix + strings.Repeat(" ", maxResponseBytes-len(prefix)+1)
		f := newFixture(t, func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/json; charset=utf-8")
			w.Header().Set("Content-Length", strconv.Itoa(len(padded)))
			w.WriteHeader(http.StatusOK)
			_, _ = io.WriteString(w, padded)
		}, nil)
		if d := f.evaluate(); !d.FailOpen || !d.Allowed() || d.FailOpenReason != ReasonInvalidResponse {
			t.Errorf("decision = %+v, want fail-open invalid_response", d)
		}
	})

	t.Run("chunked whitespace-padded valid JSON", func(t *testing.T) {
		prefix := `{"decision":"block"}`
		// Whitespace-only padding past 1 MiB ensures JSON decoding would succeed
		// unless the >maxResponseBytes sentinel rejects the oversized body.
		trailing := strings.Repeat(" ", maxResponseBytes-len(prefix)+1)
		f := newFixture(t, func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/json; charset=utf-8")
			w.WriteHeader(http.StatusOK)
			_, _ = io.WriteString(w, prefix)
			if flusher, ok := w.(http.Flusher); ok {
				flusher.Flush() // forces Transfer-Encoding: chunked (ContentLength == -1)
			}
			_, _ = io.WriteString(w, trailing)
		}, nil)
		if d := f.evaluate(); !d.FailOpen || !d.Allowed() || d.FailOpenReason != ReasonInvalidResponse {
			t.Errorf("decision = %+v, want fail-open invalid_response", d)
		}
	})

	t.Run("exact 1 MiB whitespace-padded valid JSON is accepted", func(t *testing.T) {
		prefix := `{"decision":"block"}`
		exact := prefix + strings.Repeat(" ", maxResponseBytes-len(prefix))
		f := newFixture(t, func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Type", "application/json; charset=utf-8")
			w.Header().Set("Content-Length", strconv.Itoa(len(exact)))
			w.WriteHeader(http.StatusOK)
			_, _ = io.WriteString(w, exact)
		}, nil)
		if d := f.evaluate(); d.FailOpen || !d.Blocked() {
			t.Errorf("decision = %+v, want enforced block", d)
		}
	})

	for _, chunked := range []bool{false, true} {
		name := "oversized 429 known Content-Length preserves Retry-After"
		if chunked {
			name = "oversized 429 chunked preserves Retry-After"
		}
		t.Run(name, func(t *testing.T) {
			body := `{"title":"Too Many Requests"}` + strings.Repeat(" ", maxResponseBytes)
			f := newFixture(t, func(w http.ResponseWriter, _ *http.Request) {
				w.Header().Set("Content-Type", "application/json; charset=utf-8")
				w.Header().Set("Retry-After", "20")
				if !chunked {
					w.Header().Set("Content-Length", strconv.Itoa(len(body)))
				}
				w.WriteHeader(http.StatusTooManyRequests)
				if chunked {
					_, _ = io.WriteString(w, body[:32])
					if flusher, ok := w.(http.Flusher); ok {
						flusher.Flush()
					}
					_, _ = io.WriteString(w, body[32:])
					return
				}
				_, _ = io.WriteString(w, body)
			}, nil)
			f.expect(t, ReasonRateLimited, true)
			f.server.respond(allow)
			f.clock.Advance(20*time.Second - time.Millisecond)
			f.expect(t, ReasonBreakerOpen, false)
			f.clock.Advance(time.Millisecond)
			f.expect(t, "", true)
		})
	}

	t.Run("oversized 3xx preserves redirect diagnostic", func(t *testing.T) {
		body := strings.Repeat("x", maxResponseBytes+16)
		f := newFixture(t, func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Location", "/elsewhere")
			w.Header().Set("Content-Length", strconv.Itoa(len(body)))
			w.WriteHeader(http.StatusTemporaryRedirect)
			_, _ = io.WriteString(w, body)
		}, nil)
		d := f.evaluate()
		if !d.FailOpen || d.FailOpenReason != "http_307" || !strings.Contains(d.Err.Error(), "redirect refused") {
			t.Errorf("decision = %+v, err = %v", d, d.Err)
		}
	})
}

// countingTransport counts how often the idle connections are retired.
type countingTransport struct {
	*http.Transport
	flushes atomic.Int64
}

func (t *countingTransport) CloseIdleConnections() {
	t.flushes.Add(1)
	t.Transport.CloseIdleConnections()
}

// TestStaleConnectionsAreFlushedSparingly: the pool is flushed after a pooled
// connection swallowed a request within the SDK's own timeout, at most once per
// interval, and never because the caller's deadline was short.
func TestStaleConnectionsAreFlushedSparingly(t *testing.T) {
	var hang atomic.Bool
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		// Only a request read to the end notices that the client went away.
		_, _ = io.Copy(io.Discard, r.Body)
		if hang.Load() {
			<-r.Context().Done()
			return
		}
		allow(w, r)
	}))
	defer server.Close()
	newClient := func() (*Client, *countingTransport) {
		cfg := testConfig(server.URL)
		cfg.EvalTimeout, cfg.BreakerFailureThreshold = 100*time.Millisecond, 1000
		c, err := New(cfg, WithLogger((&logBuffer{}).logger()))
		if err != nil {
			t.Fatal(err)
		}
		counting := &countingTransport{Transport: transport.New(5*time.Second, nil)}
		c.http.Transport = counting
		return c, counting
	}
	evaluate := func(c *Client, ctx context.Context, hung bool, want Reason) {
		t.Helper()
		hang.Store(hung)
		if d := c.EvaluateOTPSend(ctx, EvaluateInput{IP: testIP}); d.FailOpenReason != want {
			t.Fatalf("reason = %q, want %q (%v)", d.FailOpenReason, want, d.Err)
		}
	}

	t.Run("own timeout", func(t *testing.T) {
		c, counting := newClient()
		evaluate(c, context.Background(), false, "")
		evaluate(c, context.Background(), true, ReasonTransportError) // on the pooled connection
		evaluate(c, context.Background(), false, "")                  // flushes first
		evaluate(c, context.Background(), false, "")                  // a pooled connection answers
		evaluate(c, context.Background(), true, ReasonTransportError) // again, too soon for a flush
		evaluate(c, context.Background(), false, "")
		if n := counting.flushes.Load(); n != 1 {
			t.Errorf("%d flushes, want 1", n)
		}
	})
	t.Run("no answer since the last flush", func(t *testing.T) {
		c, counting := newClient()
		evaluate(c, context.Background(), false, "")
		evaluate(c, context.Background(), true, ReasonTransportError)
		evaluate(c, context.Background(), false, "") // flushes, on a new connection
		evaluate(c, context.Background(), true, ReasonTransportError)
		evaluate(c, context.Background(), false, "") // flushes again
		if n := counting.flushes.Load(); n != 2 {
			t.Errorf("%d flushes, want 2", n)
		}
	})
	t.Run("caller deadline", func(t *testing.T) {
		c, counting := newClient()
		evaluate(c, context.Background(), false, "")
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Millisecond)
		defer cancel()
		evaluate(c, ctx, true, ReasonCanceled)
		evaluate(c, context.Background(), false, "")
		if n := counting.flushes.Load(); n != 0 {
			t.Errorf("%d flushes, want none", n)
		}
	})
}
