//go:build !go1.24

package transport

import "net/http"

// enableHealthChecks needs http.HTTP2Config, which appeared in Go 1.24. On older
// versions the client still drops a dead connection after a request on it times
// out; see staleConns in the argus package.
func enableHealthChecks(*http.Transport) {}
