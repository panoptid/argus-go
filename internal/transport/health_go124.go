//go:build go1.24

package transport

import (
	"net/http"
	"time"
)

// enableHealthChecks makes HTTP/2 connections ping the server when nothing has
// been received for a while. Without it a connection dropped silently by a NAT or
// a load balancer keeps swallowing requests until the kernel gives up on it.
func enableHealthChecks(t *http.Transport) {
	t.HTTP2 = &http.HTTP2Config{
		SendPingTimeout: 10 * time.Second,
		PingTimeout:     3 * time.Second,
	}
}
