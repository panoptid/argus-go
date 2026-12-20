// Package transport builds the HTTP transport shared by the SDK and argus-doctor.
package transport

import (
	"context"
	"crypto/tls"
	"net"
	"net/http"
	"time"
)

// New returns a keep-alive transport that prefers HTTP/2, requires TLS 1.2 and
// spends at most connectTimeout on DNS, TCP and TLS of a new connection together.
//
// tlsConfig may be nil; it is cloned, not modified.
func New(connectTimeout time.Duration, tlsConfig *tls.Config) *http.Transport {
	if tlsConfig == nil {
		tlsConfig = &tls.Config{}
	}
	tlsConfig = tlsConfig.Clone()
	tlsConfig.MinVersion = max(tlsConfig.MinVersion, tls.VersionTLS12)
	tlsConfig.NextProtos = []string{"h2", "http/1.1"}

	dialer := &net.Dialer{Timeout: connectTimeout, KeepAlive: 15 * time.Second}
	tlsDialer := &tls.Dialer{NetDialer: dialer, Config: tlsConfig}

	t := &http.Transport{
		Proxy:       http.ProxyFromEnvironment,
		DialContext: dialer.DialContext,
		DialTLSContext: func(ctx context.Context, network, addr string) (net.Conn, error) {
			// The handshake outlives a request that gives up while waiting for it, on
			// Go 1.22 too. The finished connection joins the pool, so the next request
			// finds a warm one instead of starting over and timing out again.
			ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), connectTimeout)
			defer cancel()
			return tlsDialer.DialContext(ctx, network, addr)
		},
		// TLSClientConfig and TLSHandshakeTimeout apply behind an HTTP proxy, where
		// DialTLSContext is not used.
		TLSClientConfig:        tlsConfig,
		TLSHandshakeTimeout:    connectTimeout,
		ForceAttemptHTTP2:      true,
		MaxIdleConns:           100,
		MaxIdleConnsPerHost:    32,
		IdleConnTimeout:        90 * time.Second,
		MaxResponseHeaderBytes: 64 << 10,
	}
	enableHealthChecks(t)
	return t
}

// RefuseRedirects is the CheckRedirect policy of every client in this module: a
// redirect is returned as is, so credentials never follow it to another host.
func RefuseRedirects(*http.Request, []*http.Request) error {
	return http.ErrUseLastResponse
}
