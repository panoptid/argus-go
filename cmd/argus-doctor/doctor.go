package main

import (
	"cmp"
	"context"
	"crypto/tls"
	"errors"
	"fmt"
	"io"
	"log/slog"
	"math"
	"net/http"
	"net/http/httptrace"
	"net/url"
	"regexp"
	"runtime"
	"slices"
	"strings"
	"sync"
	"time"
	"unicode"
	"unicode/utf8"

	"github.com/panoptid/argus-go"
	"github.com/panoptid/argus-go/internal/transport"
)

const (
	probeIP        = "8.8.8.8"
	probePath      = "/v1/netintel/" + probeIP
	connectTimeout = 5 * time.Second
	requestTimeout = argus.MaxTimeout
	pause          = 100 * time.Millisecond

	// maxClockSkew is the limit beyond which Argus rejects evaluations.
	maxClockSkew  = 5 * time.Minute
	warnClockSkew = 2 * time.Minute
)

type status string

const (
	statusOK   status = "ok"
	statusInfo status = "info"
	statusWarn status = "warn"
	statusFail status = "fail"
)

type check struct {
	ID      string `json:"id"`
	Status  status `json:"status"`
	Message string `json:"message"`
}

type report struct {
	SchemaVersion  int             `json:"schema_version"`
	SDK            string          `json:"sdk"`
	Version        string          `json:"version"`
	BaseURL        string          `json:"base_url"`
	OK             bool            `json:"ok"`
	Checks         []check         `json:"checks"`
	Latency        *latency        `json:"latency_ms,omitempty"`
	Recommendation *recommendation `json:"recommended_timeouts_ms,omitempty"`
}

// latency holds p95 values in milliseconds.
type latency struct {
	ColdConnectP95 int64 `json:"cold_connect_p95"`
	ColdTotalP95   int64 `json:"cold_total_p95"`
	KeepAliveP95   int64 `json:"keep_alive_p95"`
}

// recommendation holds timeouts in milliseconds.
type recommendation struct {
	Connect int64 `json:"connect_timeout"`
	Eval    int64 `json:"eval_timeout"`
	Events  int64 `json:"events_timeout"`
}

func (r *report) add(id string, s status, format string, args ...any) {
	r.Checks = append(r.Checks, check{id, s, fmt.Sprintf(format, args...)})
}

func (r *report) print(w io.Writer) {
	_, _ = fmt.Fprintf(w, "PanoptID Argus doctor (argus-go %s)\nEndpoint: %s\n\n", r.Version, r.BaseURL)
	labels := map[status]string{statusOK: "[ OK ]", statusInfo: "[INFO]", statusWarn: "[WARN]", statusFail: "[FAIL]"}
	count := map[status]int{}
	for _, c := range r.Checks {
		count[c.Status]++
		_, _ = fmt.Fprintf(w, "%s %-12s %s\n", labels[c.Status], c.ID, c.Message)
	}
	if t := r.Recommendation; t != nil {
		_, _ = fmt.Fprintf(w, "\nRecommended timeouts for this host:\n\n"+
			"\targus.Config{\n"+
			"\t\tConnectTimeout: %d * time.Millisecond,\n"+
			"\t\tEvalTimeout:    %d * time.Millisecond,\n"+
			"\t\tEventsTimeout:  %d * time.Millisecond,\n"+
			"\t}\n", t.Connect, t.Eval, t.Events)
	}
	result := "OK"
	if !r.OK {
		result = "FAILED"
	}
	_, _ = fmt.Fprintf(w, "\nResult: %s (%d failed, %d warnings)\n", result, count[statusFail], count[statusWarn])
}

type doctor struct {
	baseURL    string
	apiKey     string
	hmacSecret string
	samples    int
	noNetwork  bool

	tlsConfig *tls.Config // for tests
}

func (d *doctor) run(ctx context.Context) *report {
	r := &report{
		SchemaVersion: 2,
		SDK:           "argus-go",
		Version:       argus.Version,
		BaseURL:       d.baseURL,
	}
	r.add("runtime", statusOK, "%s %s/%s", runtime.Version(), runtime.GOOS, runtime.GOARCH)
	checkHashing(r)
	d.checkSecret(r)

	var endpoint string
	client, err := d.sdkClient()
	if err != nil {
		// A rejected URL may contain credentials: do not repeat it.
		r.BaseURL = "(invalid)"
		r.add("config", statusFail, "%v", err)
	} else {
		endpoint = client.Config().BaseURL
		r.BaseURL = d.redactText(endpoint, 0)
		r.add("config", statusOK, "The endpoint URL is acceptable.")
	}
	switch {
	case d.noNetwork:
		r.add("network", statusInfo, "Network checks skipped (--no-network).")
	case err == nil:
		d.checkNetwork(ctx, r, endpoint, client)
	}

	r.OK = !slices.ContainsFunc(r.Checks, func(c check) bool { return c.Status == statusFail })
	return r
}

// sdkClient builds a client the way an application does, with patient timeouts.
func (d *doctor) sdkClient() (*argus.Client, error) {
	cfg := argus.Config{
		BaseURL:         d.baseURL,
		APIKey:          d.apiKey,
		HMACSecret:      "not-used-by-read-only-calls",
		ConnectTimeout:  connectTimeout,
		EvalTimeout:     requestTimeout,
		NetIntelTimeout: requestTimeout,
	}
	if cfg.APIKey == "" {
		cfg.APIKey = "none"
	}
	return argus.New(cfg,
		argus.WithLogger(slog.New(slog.NewTextHandler(io.Discard, nil))),
		argus.WithHTTPClient(&http.Client{Transport: transport.New(connectTimeout, d.tlsConfig)}),
	)
}

// checkHashing verifies the golden vectors of the integration guide.
func checkHashing(r *report) {
	hasher, err := argus.NewEntityHasher("argus-example-hmac-secret-change-me", "v1")
	if err != nil {
		r.add("hmac", statusFail, "%v", err)
		return
	}
	for _, v := range []struct{ kind, got, want string }{
		{"phone", hasher.HashPhone("+12025550100"), "v1:06bf8ce17689765d9dde5877a7900c0b3206b4eec711bcad1ed93447e68e0ac5"},
		{"account", hasher.HashAccount("user_42@example.com"), "v1:cd271772dee1fafb508a3abb967eae72dd6d4171d15cb573327a8a9849e5280a"},
		{"device", hasher.HashDevice("dev-9f8e7d6c"), "v1:7dec0f52d9b95fb4ad69a735d617dea3776e6d5cb8b82d688014668d2cc80649"},
	} {
		if v.got != v.want {
			r.add("hmac", statusFail, "The %s test vector does not match the specification: hashing is broken on this host.", v.kind)
			return
		}
	}
	r.add("hmac", statusOK, "All three HMAC-SHA256 test vectors match the specification.")
}

func (d *doctor) checkSecret(r *report) {
	switch n := len(d.hmacSecret); {
	case n == 0:
		r.add("hmac-secret", statusInfo, "ARGUS_HMAC_SECRET is not set: secret not checked.")
	case strings.TrimSpace(d.hmacSecret) != d.hmacSecret:
		r.add("hmac-secret", statusWarn, "ARGUS_HMAC_SECRET starts or ends with whitespace, which is part of the secret and easily lost when copying it.")
	case n < 32:
		r.add("hmac-secret", statusWarn, "ARGUS_HMAC_SECRET has only %d bytes. Use at least 32 random bytes: openssl rand -hex 32", n)
	default:
		r.add("hmac-secret", statusOK, "ARGUS_HMAC_SECRET is set (%d bytes).", n)
	}
}

func (d *doctor) checkNetwork(ctx context.Context, r *report, endpoint string, client *argus.Client) {
	cold, lastErr := d.measure(ctx, endpoint, true)
	var warm []sample
	if len(cold) > 0 {
		var err error
		if warm, err = d.measure(ctx, endpoint, false); err != nil {
			lastErr = err
		}
	}
	answered, sent := len(cold)+len(warm), 2*d.samples
	if len(cold) == 0 || len(warm) == 0 {
		r.add("network", statusFail, "No usable answer from %s: %s", r.BaseURL, d.redact(lastErr))
		return
	}
	if answered < sent {
		r.add("network", statusWarn, "%d of %d requests were answered; last error: %s", answered, sent, d.redact(lastErr))
	} else {
		r.add("network", statusOK, "%d of %d requests were answered over %s.", answered, sent, warm[0].protocol)
	}

	connects := durations(cold, func(s sample) time.Duration { return s.connect })
	totals := durations(cold, func(s sample) time.Duration { return s.total })
	reused := durations(warm, func(s sample) time.Duration { return s.total })
	r.Latency = &latency{
		ColdConnectP95: ms(percentile(connects, 95)),
		ColdTotalP95:   ms(percentile(totals, 95)),
		KeepAliveP95:   ms(percentile(reused, 95)),
	}
	r.add("cold", statusInfo, "New connection: DNS+TCP+TLS p50 %d ms, p95 %d ms; whole request p50 %d ms, p95 %d ms.",
		ms(percentile(connects, 50)), r.Latency.ColdConnectP95, ms(percentile(totals, 50)), r.Latency.ColdTotalP95)
	r.add("keep-alive", statusInfo, "Pooled connection: whole request p50 %d ms, p95 %d ms. This is what most calls of a running service cost.",
		ms(percentile(reused, 50)), r.Latency.KeepAliveP95)
	r.Recommendation = recommend(*r.Latency)

	d.checkAPIKey(ctx, r, client)
	checkClock(r, warm)
}

// checkAPIKey calls the read-only intelligence route through the SDK itself.
func (d *doctor) checkAPIKey(ctx context.Context, r *report, client *argus.Client) {
	intel, err := client.NetIntel(ctx, probeIP)
	var failure *argus.Error
	errors.As(err, &failure)
	switch {
	case failure == nil:
		if d.apiKey == "" {
			r.add("api-key", statusWarn, "No API key was given, yet %s answered 200. Is this an Argus endpoint?", probePath)
			return
		}
		details := ""
		if intel.Network != nil {
			details = fmt.Sprintf(" (AS%d %s)", intel.Network.ASN, printable(intel.Network.Organization, 80))
		}
		r.add("api-key", statusOK, "API key accepted; %s answered%s.", probePath, details)
	case failure.StatusCode == http.StatusNotFound:
		r.add("api-key", statusFail, "%s answered 404: the base URL does not point at an Argus API.", probePath)
	case failure.StatusCode/100 == 3:
		r.add("api-key", statusFail, "The endpoint answers with a redirect, which the SDK refuses to follow. Use the final URL as base URL.")
	case d.apiKey == "" && failure.StatusCode == http.StatusUnauthorized:
		r.add("api-key", statusInfo, "No API key was given (ARGUS_API_KEY): key not checked. The endpoint asks for one, as expected.")
	case failure.StatusCode == http.StatusUnauthorized, failure.StatusCode == http.StatusForbidden:
		r.add("api-key", statusFail, "API key rejected with HTTP %d.", failure.StatusCode)
	case failure.StatusCode == http.StatusTooManyRequests:
		r.add("api-key", statusWarn, "Rate limited: key not verified. Try again with fewer --samples.")
	default:
		r.add("api-key", statusFail, "Key not verified: %s", d.redact(failure))
	}
}

const maxDoctorScanBytes = 8 << 10

var (
	ansiEscapePattern = regexp.MustCompile(
		`\x1b(?:\[[0-?]*[ -/]*[@-~]|\][^\x07\x1b]*(?:\x07|\x1b\\)|[PX^_][^\x1b]*\x1b\\|[@-Z\\-_])` +
			`|\x9b[0-?]*[ -/]*[@-~]` +
			`|\x9d[^\x07\x1b\x9c\x9d]*(?:\x07|\x1b\\|\x9c)`,
	)
	bearerPattern   = regexp.MustCompile(`(?i)bearer\s+\S+`)
	argTokenPattern = regexp.MustCompile(`arg_[A-Za-z0-9_-]{8,}`)
)

// redact makes the text of an error fit for a report that may be shared: the
// credentials, bearer tokens, arg_* keys and phone-like digit runs are masked
// and the text is made printable.
func (d *doctor) redact(err error) string {
	if err == nil {
		return "no error"
	}
	return d.redactText(err.Error(), 300)
}

func (d *doctor) redactText(text string, limit int) string {
	if text == "" {
		return ""
	}
	secrets := make([]string, 0, 3)
	for _, s := range []string{strings.TrimSpace(d.apiKey), d.apiKey, d.hmacSecret} {
		if s != "" && !slices.Contains(secrets, s) {
			secrets = append(secrets, s)
		}
	}
	slices.SortFunc(secrets, func(a, b string) int {
		if c := cmp.Compare(len(b), len(a)); c != 0 {
			return c
		}
		return cmp.Compare(a, b)
	})
	var replacer *strings.Replacer
	if len(secrets) > 0 {
		pairs := make([]string, 0, 2*len(secrets))
		for _, s := range secrets {
			pairs = append(pairs, s, argus.Redacted)
		}
		replacer = strings.NewReplacer(pairs...)
	}
	exactMask := func(s string) string {
		if replacer != nil {
			s = replacer.Replace(s)
		}
		return s
	}
	patternMask := func(s string) string {
		s = bearerPattern.ReplaceAllString(s, "Bearer "+argus.Redacted)
		s = argTokenPattern.ReplaceAllString(s, argus.Redacted)
		return redactPhoneLike(s)
	}
	if limit > 0 && len(text) > maxDoctorScanBytes {
		sanitized, truncated := sanitizeDoctorTextLimit(exactMask(text), maxDoctorScanBytes)
		text = patternMask(exactMask(sanitized))
		if len(text) > limit {
			return strings.ToValidUTF8(text[:limit], "") + "..."
		}
		if truncated {
			return text + "..."
		}
		return text
	}
	text = patternMask(exactMask(text))
	if sanitized, _ := sanitizeDoctorTextLimit(text, 0); sanitized != text {
		text = patternMask(exactMask(sanitized))
	}
	if limit > 0 && len(text) > limit {
		text = strings.ToValidUTF8(text[:limit], "") + "..."
	}
	return text
}

func sanitizeDoctorTextLimit(text string, maxOut int) (string, bool) {
	if strings.ContainsAny(text, "\x1b\u009b\u009d") {
		text = ansiEscapePattern.ReplaceAllString(text, "")
	}
	var b strings.Builder
	dirty := false
	capHint := len(text)
	if maxOut > 0 && capHint > maxOut {
		capHint = maxOut
	}
	initBuilder := func(i int) {
		if !dirty {
			b.Grow(capHint)
			b.WriteString(text[:i])
			dirty = true
		}
	}
	for i := 0; i < len(text); {
		if maxOut > 0 {
			written := i
			if dirty {
				written = b.Len()
			}
			if written >= maxOut {
				if !dirty {
					return text[:i], true
				}
				return b.String(), true
			}
		}
		c := text[i]
		if c < utf8.RuneSelf {
			switch {
			case c >= 0x20 && c != 0x7f:
				if dirty {
					b.WriteByte(c)
				}
			case c == '\r' || c == '\n' || c == '\t' || c == '\v' || c == '\f':
				initBuilder(i)
				b.WriteByte(' ')
			default:
				initBuilder(i)
			}
			i++
			continue
		}
		r, size := utf8.DecodeRuneInString(text[i:])
		if r == utf8.RuneError && size == 1 {
			initBuilder(i)
			i++
			continue
		}
		switch {
		case r == '\u0085':
			initBuilder(i)
			b.WriteByte(' ')
		case unicode.IsControl(r), unicode.Is(unicode.Cf, r):
			initBuilder(i)
		default:
			if dirty {
				b.WriteString(text[i : i+size])
			}
		}
		i += size
	}
	if !dirty {
		return text, false
	}
	return b.String(), false
}

func redactPhoneLike(text string) string {
	var b strings.Builder
	lastWrite := 0
	changed := false
	emitRedacted := func(start, end int) {
		if !changed {
			b.Grow(len(text))
			changed = true
		}
		b.WriteString(text[lastWrite:start])
		b.WriteString(argus.Redacted)
		lastWrite = end
	}

	for i := 0; i < len(text); {
		c := text[i]
		if i == 0 || !isASCIIAlnumByte(text[i-1]) {
			if c == 'v' {
				if end := matchEntityHash(text, i); end > 0 {
					i = end
					continue
				}
			}
			if isHexByte(c) {
				if end := matchUUID(text, i); end > 0 {
					i = end
					continue
				}
			}
			if isASCIIDigitByte(c) {
				if end := matchISODateTime(text, i); end > 0 {
					i = end
					continue
				}
			}
		}
		if c == '+' {
			if i+1 < len(text) && isASCIIDigitByte(text[i+1]) {
				if end, digits := scanPhoneRun(text, i+2, true); 1+digits >= 7 {
					emitRedacted(i, end)
					i = end
					continue
				}
			}
			i++
			continue
		}
		if c == '(' {
			if i+1 < len(text) && isASCIIDigitByte(text[i+1]) {
				if matchUUID(text, i+1) > 0 || matchISODateTime(text, i+1) > 0 {
					i++
					continue
				}
				if !hasForbiddenPhoneLeft(text, i) {
					if end, digits := scanPhoneRun(text, i+2, false); 1+digits >= 8 {
						emitRedacted(i, end)
						i = end
						continue
					}
				}
			}
			i++
			continue
		}
		if isASCIIDigitByte(c) {
			if hasForbiddenPhoneLeft(text, i) {
				j := i + 1
				for j < len(text) && isASCIIDigitByte(text[j]) {
					j++
				}
				if j-i >= 8 {
					emitRedacted(i, j)
				}
				i = j
				continue
			}
			if end, digits := scanPhoneRun(text, i+1, false); 1+digits >= 8 {
				emitRedacted(i, end)
				i = end
				continue
			}
			j := i + 1
			for j < len(text) && isASCIIDigitByte(text[j]) {
				j++
			}
			i = j
			continue
		}
		i++
	}
	if !changed {
		return text
	}
	b.WriteString(text[lastWrite:])
	return b.String()
}

func scanPhoneRun(text string, pos int, dots bool) (end int, digits int) {
	end = pos
	for {
		next := end
		for range 3 {
			if next >= len(text) {
				break
			}
			r, size := utf8.DecodeRuneInString(text[next:])
			if !isPhoneSeparator(r, dots) {
				break
			}
			next += size
		}
		if next >= len(text) || !isASCIIDigitByte(text[next]) {
			return end, digits
		}
		end = next + 1
		digits++
	}
}

func matchUUID(text string, i int) int {
	const uuidLen = 36
	if i+uuidLen > len(text) {
		return 0
	}
	if text[i+8] != '-' || text[i+13] != '-' || text[i+18] != '-' || text[i+23] != '-' {
		return 0
	}
	for k := 0; k < uuidLen; k++ {
		if k == 8 || k == 13 || k == 18 || k == 23 {
			continue
		}
		if !isHexByte(text[i+k]) {
			return 0
		}
	}
	end := i + uuidLen
	if end < len(text) && isASCIIAlnumByte(text[end]) {
		return 0
	}
	return end
}

func matchEntityHash(text string, i int) int {
	if i+67 > len(text) || text[i] != 'v' || text[i+1] < '1' || text[i+1] > '9' {
		return 0
	}
	j := i + 2
	for j < len(text) && isASCIIDigitByte(text[j]) {
		j++
	}
	if j >= len(text) || text[j] != ':' || j+1+64 > len(text) {
		return 0
	}
	for k := j + 1; k < j+1+64; k++ {
		c := text[k]
		if (c < '0' || c > '9') && (c < 'a' || c > 'f') {
			return 0
		}
	}
	end := j + 1 + 64
	if end < len(text) && isASCIIAlnumByte(text[end]) {
		return 0
	}
	return end
}

func matchISODateTime(text string, i int) int {
	if i+10 > len(text) {
		return 0
	}
	if !isASCIIDigitByte(text[i]) || !isASCIIDigitByte(text[i+1]) ||
		!isASCIIDigitByte(text[i+2]) || !isASCIIDigitByte(text[i+3]) ||
		text[i+4] != '-' ||
		!isASCIIDigitByte(text[i+5]) || !isASCIIDigitByte(text[i+6]) ||
		text[i+7] != '-' ||
		!isASCIIDigitByte(text[i+8]) || !isASCIIDigitByte(text[i+9]) {
		return 0
	}
	dateEnd := i + 10
	if dateEnd < len(text) && isASCIIDigitByte(text[dateEnd]) {
		return 0
	}
	if dateEnd+6 <= len(text) &&
		(text[dateEnd] == 'T' || text[dateEnd] == 't' || text[dateEnd] == ' ') &&
		isASCIIDigitByte(text[dateEnd+1]) && isASCIIDigitByte(text[dateEnd+2]) &&
		text[dateEnd+3] == ':' &&
		isASCIIDigitByte(text[dateEnd+4]) && isASCIIDigitByte(text[dateEnd+5]) {
		tEnd := dateEnd + 6
		if tEnd+3 <= len(text) && text[tEnd] == ':' && isASCIIDigitByte(text[tEnd+1]) && isASCIIDigitByte(text[tEnd+2]) {
			tEnd += 3
			if tEnd+2 <= len(text) && text[tEnd] == '.' && isASCIIDigitByte(text[tEnd+1]) {
				fEnd := tEnd + 2
				for fEnd < len(text) && fEnd-(tEnd+1) < 9 && isASCIIDigitByte(text[fEnd]) {
					fEnd++
				}
				tEnd = fEnd
			}
		}
		tzEnd := tEnd
		if tEnd < len(text) && (text[tEnd] == 'Z' || text[tEnd] == 'z') {
			tzEnd = tEnd + 1
		} else if tEnd+5 <= len(text) && (text[tEnd] == '+' || text[tEnd] == '-') &&
			isASCIIDigitByte(text[tEnd+1]) && isASCIIDigitByte(text[tEnd+2]) {
			if tEnd+6 <= len(text) && text[tEnd+3] == ':' && isASCIIDigitByte(text[tEnd+4]) && isASCIIDigitByte(text[tEnd+5]) {
				tzEnd = tEnd + 6
			} else if isASCIIDigitByte(text[tEnd+3]) && isASCIIDigitByte(text[tEnd+4]) {
				tzEnd = tEnd + 5
			}
		}
		if tzEnd > tEnd && (tzEnd == len(text) || !isASCIIWordByte(text[tzEnd])) {
			return tzEnd
		}
		if tEnd == len(text) || !isASCIIWordByte(text[tEnd]) {
			return tEnd
		}
	}
	return dateEnd
}

func hasForbiddenPhoneLeft(text string, i int) bool {
	if i == 0 {
		return false
	}
	c := text[i-1]
	if c < utf8.RuneSelf {
		return isASCIIAlnumByte(c) || c == '-'
	}
	r, _ := utf8.DecodeLastRuneInString(text[:i])
	return r >= '\u2010' && r <= '\u2015'
}

func isASCIIDigitByte(b byte) bool {
	return b >= '0' && b <= '9'
}

func isASCIIAlnumByte(b byte) bool {
	return (b >= '0' && b <= '9') || (b >= 'A' && b <= 'Z') || (b >= 'a' && b <= 'z')
}

func isASCIIWordByte(b byte) bool {
	return isASCIIAlnumByte(b) || b == '_'
}

func isHexByte(b byte) bool {
	return (b >= '0' && b <= '9') || (b >= 'a' && b <= 'f') || (b >= 'A' && b <= 'F')
}

func isPhoneSeparator(r rune, dots bool) bool {
	return r == ' ' || r == '\u00a0' || r == '-' || r == '(' || r == ')' ||
		(r >= '\u2010' && r <= '\u2015') || (dots && r == '.')
}

// printable removes control and formatting characters, which could rewrite the
// terminal or reorder the text, from text sent by a server, and bounds its length
// to limit bytes.
func printable(text string, limit int) string {
	text = strings.Map(func(r rune) rune {
		switch {
		case unicode.IsSpace(r):
			return ' '
		case r == utf8.RuneError, unicode.IsControl(r), unicode.Is(unicode.Cf, r):
			return -1
		}
		return r
	}, strings.ToValidUTF8(text, ""))
	if len(text) > limit {
		text = strings.ToValidUTF8(text[:limit], "") + "..."
	}
	return text
}

func checkClock(r *report, samples []sample) {
	// The fastest exchange bounds the error of the estimate best.
	best := slices.MinFunc(samples, func(a, b sample) int { return cmp.Compare(a.total, b.total) })
	if best.serverTime.IsZero() {
		r.add("clock", statusWarn, "The server sent no Date header: clock skew not checked.")
		return
	}
	s, message := assessClock(best.skew())
	r.add("clock", s, "%s", message)
}

func assessClock(skew time.Duration) (status, string) {
	direction := "ahead of"
	if skew < 0 {
		direction = "behind"
	}
	text := fmt.Sprintf("This host is %s %s the Argus clock; the limit is 5 minutes.", skew.Abs().Round(time.Second), direction)
	switch {
	case skew.Abs() > maxClockSkew:
		return statusFail, text + " Every evaluation will be rejected (422) and fail open. Synchronize the clock (NTP)."
	case skew.Abs() > warnClockSkew:
		return statusWarn, text + " Synchronize the clock (NTP) before it drifts further."
	}
	return statusOK, text
}

// sample is one measured request.
type sample struct {
	started    time.Time
	connect    time.Duration // until the connection was usable: DNS, TCP and TLS
	total      time.Duration
	protocol   string
	serverTime time.Time
}

// skew estimates how far the local clock is ahead of the server's. The Date header
// has a resolution of one second, hence the half second.
func (s sample) skew() time.Duration {
	return s.started.Add(s.total / 2).Sub(s.serverTime.Add(500 * time.Millisecond))
}

// measure sends d.samples requests, each on a new connection when cold, all on one
// connection otherwise. It returns the answered ones and the last error.
func (d *doctor) measure(ctx context.Context, baseURL string, cold bool) (samples []sample, lastErr error) {
	var client *http.Client
	renew := func() {
		if client != nil {
			client.CloseIdleConnections()
		}
		client = &http.Client{
			Transport:     transport.New(connectTimeout, d.tlsConfig),
			CheckRedirect: transport.RefuseRedirects,
			Timeout:       requestTimeout,
		}
	}
	renew()
	defer func() { client.CloseIdleConnections() }()

	if !cold {
		if _, err := d.probe(ctx, client, baseURL); err != nil { // opens the connection
			lastErr = err
		}
	}
	for i := range d.samples {
		if cold && i > 0 {
			renew()
		}
		s, err := d.probe(ctx, client, baseURL)
		if err != nil {
			lastErr = err
			if len(samples) == 0 && i == 2 {
				return nil, lastErr // unreachable: do not wait for every timeout
			}
		} else {
			samples = append(samples, s)
		}
		select {
		case <-ctx.Done():
			return samples, ctx.Err()
		case <-time.After(pause):
		}
	}
	return samples, lastErr
}

func (d *doctor) probe(ctx context.Context, client *http.Client, baseURL string) (sample, error) {
	s := sample{started: time.Now()}
	var mu sync.Mutex
	ctx = httptrace.WithClientTrace(ctx, &httptrace.ClientTrace{GotConn: func(httptrace.GotConnInfo) {
		mu.Lock()
		defer mu.Unlock()
		s.connect = time.Since(s.started)
	}})
	req, err := http.NewRequestWithContext(ctx, http.MethodGet, baseURL+probePath, nil)
	if err != nil {
		return sample{}, errors.New("the request could not be built")
	}
	if d.apiKey != "" {
		req.Header.Set("Authorization", "Bearer "+strings.TrimSpace(d.apiKey))
	}
	req.Header.Set("User-Agent", "argus-doctor/"+argus.Version)
	resp, err := client.Do(req)
	if err != nil {
		var urlErr *url.Error
		if errors.As(err, &urlErr) {
			err = urlErr.Err
		}
		return sample{}, err
	}
	defer func() { _ = resp.Body.Close() }()
	if _, err := io.Copy(io.Discard, io.LimitReader(resp.Body, 1<<20)); err != nil {
		return sample{}, err
	}

	mu.Lock()
	defer mu.Unlock()
	s.total = time.Since(s.started)
	s.protocol = resp.Proto
	if resp.TLS != nil {
		s.protocol += " and " + tls.VersionName(resp.TLS.Version)
	}
	s.serverTime, _ = http.ParseTime(resp.Header.Get("Date"))
	return s, nil
}

func durations(samples []sample, value func(sample) time.Duration) []time.Duration {
	out := make([]time.Duration, len(samples))
	for i, s := range samples {
		out[i] = value(s)
	}
	return out
}

// percentile returns the nearest-rank percentile of values.
func percentile(values []time.Duration, percent float64) time.Duration {
	if len(values) == 0 {
		return 0
	}
	sorted := slices.Clone(values)
	slices.Sort(sorted)
	rank := int(math.Ceil(percent / 100 * float64(len(sorted))))
	return sorted[min(max(rank, 1), len(sorted))-1]
}

func ms(d time.Duration) int64 { return int64(math.Ceil(float64(d) / float64(time.Millisecond))) }

// recommend derives timeouts from p95 latencies: half as much again for a connection
// set-up and for a pooled request, and enough for a whole cold request, so that
// the calls that replace a pooled connection do not fail open. Values are rounded up
// to 50 ms and never fall below the SDK defaults.
func recommend(l latency) *recommendation {
	bounded := func(candidates ...float64) int64 {
		rounded := math.Ceil(slices.Max(candidates)/50) * 50
		return int64(min(rounded, float64(argus.MaxTimeout.Milliseconds())))
	}
	connect := bounded(float64(argus.DefaultConnectTimeout.Milliseconds()), 1.5*float64(l.ColdConnectP95))
	eval := bounded(float64(argus.DefaultEvalTimeout.Milliseconds()), float64(connect),
		1.5*float64(l.KeepAliveP95), 1.2*float64(l.ColdTotalP95))
	events := bounded(float64(argus.DefaultEventsTimeout.Milliseconds()), 2*float64(eval))
	return &recommendation{Connect: connect, Eval: eval, Events: events}
}
