package argus

import (
	"context"
	"crypto/rand"
	"crypto/sha256"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"log/slog"
	"net/http"
	"regexp"
	"strconv"
	"strings"
	"time"
	"unicode"
	"unicode/utf8"
)

// EventType identifies what is being evaluated.
type EventType string

// Event types accepted by [Client.Evaluate].
const (
	EventOTPSend      EventType = "otp.send"
	EventLoginAttempt EventType = "auth.login_attempt"
)

// Action is a verdict.
type Action string

// Verdicts.
const (
	DecisionAllow     Action = "allow"
	DecisionChallenge Action = "challenge"
	DecisionBlock     Action = "block"
)

// Channel is the optional delivery channel of an event. Any lowercase ASCII
// slug matching ^[a-z][a-z0-9_-]{1,31}$ is accepted, including custom channels
// such as Channel("vk") or Channel("telegram-gateway"). Non-legacy channels
// (other than sms, whatsapp, voice, email) require Argus engine >= v3.1.1;
// older engines reject them with HTTP 422 and fail open with http_422.
type Channel string

// Well-known OTP delivery channels. Any custom channel slug matching
// ^[a-z][a-z0-9_-]{1,31}$ is also accepted.
const (
	ChannelSMS       Channel = "sms"
	ChannelWhatsApp  Channel = "whatsapp"
	ChannelTelegram  Channel = "telegram"
	ChannelViber     Channel = "viber"
	ChannelVoice     Channel = "voice"
	ChannelFlashCall Channel = "flashcall"
	ChannelPush      Channel = "push"
	ChannelRCS       Channel = "rcs"
	ChannelEmail     Channel = "email"
	ChannelLine      Channel = "line"
	ChannelZalo      Channel = "zalo"
	ChannelWeChat    Channel = "wechat"
	ChannelKakaoTalk Channel = "kakaotalk"

	// Deprecated: Surface channels are no longer used; omit Channel for login attempts or pass an OTP delivery channel.
	ChannelWeb Channel = "web"
	// Deprecated: Surface channels are no longer used; omit Channel for login attempts or pass an OTP delivery channel.
	ChannelMobile Channel = "mobile"
)

// Attestation status and provider values accepted by Argus.
const (
	AttestationPass = "pass"
	AttestationFail = "fail"
	AttestationNone = "none"

	ProviderAppAttest        = "app_attest"
	ProviderPlayIntegrity    = "play_integrity"
	ProviderFirebaseAppCheck = "firebase_app_check"
	ProviderCustom           = "custom"
)

// Attestation is an app attestation verdict that your backend already verified.
type Attestation struct {
	// Status is pass, fail or none. Empty means none.
	Status string
	// Provider is app_attest, play_integrity, firebase_app_check or custom.
	Provider string
	// VerifiedAt is when the verdict was obtained.
	VerifiedAt time.Time
}

// EvaluateInput describes one event. Only IP is required, but every identifier you
// add makes the decision better.
//
// A malformed optional value (an invalid channel, a broken JA4) is left out of the
// request: it costs that signal, never the whole evaluation.
type EvaluateInput struct {
	// IP is the end user's address, without a port. Behind a proxy, resolve it from
	// a trusted header; r.RemoteAddr would be the proxy.
	IP string

	// Phone is the number the code goes to. It is normalized and hashed locally
	// and never sent. Pass the exact E.164 number you hand to your SMS gateway
	// whenever you have it: what users type is ambiguous, and a number that
	// cannot be read costs the phone signals of the evaluation.
	Phone string
	// PhoneCountryISO is the ISO 3166-1 alpha-2 country of Phone, when known. It
	// takes precedence over Config.DefaultCountryISO.
	PhoneCountryISO string
	// MarketCountryISO is the optional ISO 3166-1 alpha-2 country of the business
	// market or flow (e.g. "ID", "KZ") for multi-country applications. It is
	// strictly opt-in and never derived from Config.DefaultCountryISO or Phone.
	// Setting MarketCountryISO requires Argus engine >= v3.1.0.
	MarketCountryISO string
	// AccountID is your user id or login. It is hashed locally and never sent.
	AccountID string
	// DeviceID identifies the app installation or device. It is hashed locally and
	// never sent.
	DeviceID string

	// Channel is the optional OTP delivery channel (for example ChannelSMS,
	// ChannelWhatsApp, ChannelTelegram, or a custom slug matching
	// ^[a-z][a-z0-9_-]{1,31}$). Omit for login attempts.
	Channel Channel
	// Context carries optional universal lowercase key/value dimensions (for
	// example brand, locale, flow, or platform; max 16 pairs). Keys and values
	// are trimmed and ASCII-lowercased locally; invalid or sensitive entries are
	// dropped before sending without failing the evaluation. Adding Context
	// makes EvaluateInput non-comparable with ==; do not mutate the map while
	// Evaluate is running. Requires Argus engine >= v3.2.0.
	Context map[string]string
	// JA4 is the TLS fingerprint computed by your edge proxy.
	JA4         string
	Attestation *Attestation

	// EventID is your correlation id, sent as is after trimming when it is valid
	// UTF-8 of at most 128 bytes with no control characters. Longer or unsafe
	// values are deterministically replaced by their lowercase hex SHA-256
	// (unsalted, for wire safety only — not PII protection: do not put personal
	// data in it). Generated when empty or blank.
	EventID string
	// IdempotencyKey makes a retry within 60 seconds return the same decision.
	// It is sent as Config.IdempotencyKeyPrefix + trimmed key when that value is
	// printable ASCII (0x20..0x7E) of at most 128 bytes; otherwise it is
	// deterministically replaced by Config.IdempotencyKeyPrefix + lowercase hex
	// SHA-256 of the prefixed trimmed key (unsalted, for header safety only —
	// not PII protection: do not put personal data in it).
	IdempotencyKey string
	// OccurredAt defaults to now. Argus rejects events more than five minutes away
	// from its own clock.
	OccurredAt time.Time
}

// plainEvaluateInput has the fields of EvaluateInput without its methods, so that
// it can be formatted and encoded without recursion.
type plainEvaluateInput EvaluateInput

// masked returns in with the IP address, identifiers, and context values masked.
func (in EvaluateInput) masked() plainEvaluateInput {
	in.IP = mask(in.IP)
	in.Phone = mask(in.Phone)
	in.AccountID = mask(in.AccountID)
	in.DeviceID = mask(in.DeviceID)
	in.IdempotencyKey = mask(in.IdempotencyKey)
	if len(in.Context) > 0 {
		cloned := make(map[string]string, len(in.Context))
		for k, v := range in.Context {
			cloned[k] = mask(v)
		}
		in.Context = cloned
	}
	return plainEvaluateInput(in)
}

// String implements fmt.Stringer with the IP address and the identifiers masked.
func (in EvaluateInput) String() string {
	return fmt.Sprintf("argus.EvaluateInput%+v", in.masked())
}

// GoString implements fmt.GoStringer with the IP address and the identifiers
// masked.
func (in EvaluateInput) GoString() string { return in.String() }

// LogValue implements slog.LogValuer with the IP address and the identifiers
// masked.
func (in EvaluateInput) LogValue() slog.Value { return slog.StringValue(in.String()) }

// MarshalJSON implements json.Marshaler with the IP address and the identifiers
// masked, so that an input never reaches a log or a queue in clear. It is not
// meant for storage: the masked values cannot be read back.
func (in EvaluateInput) MarshalJSON() ([]byte, error) { return json.Marshal(in.masked()) }

// Decision is the answer to an evaluation. It can be stored as JSON next to the
// OTP or session it belongs to.
type Decision struct {
	// DecisionID links outcome reports to this decision. Keep it until you have
	// reported one. Empty when failing open.
	DecisionID string `json:"decision_id,omitempty"`
	// Decision is the verdict, and the only field to enforce.
	Decision Action `json:"decision"`
	// RulesetVersion identifies the rules that decided.
	RulesetVersion string `json:"ruleset_version,omitempty"`
	// Reasons lists the reason codes of the rules that decided.
	Reasons []string `json:"reasons,omitempty"`
	// Shadow is what rules in shadow mode would have done. Informational only.
	Shadow Shadow `json:"shadow"`
	// Degraded reports that the decision was made with reduced accuracy.
	Degraded           bool       `json:"degraded"`
	DegradedComponents []string   `json:"degraded_components,omitempty"`
	DegradedSignals    []string   `json:"degraded_signals,omitempty"`
	Enrichment         Enrichment `json:"enrichment"`

	// FailOpen reports that Argus gave no usable answer and the SDK allowed the
	// event by itself.
	FailOpen bool `json:"fail_open"`
	// FailOpenReason is the cause, suitable as a metric label.
	FailOpenReason Reason `json:"fail_open_reason,omitempty"`
	// Err is the detailed cause, an *[Error]. It is nil unless FailOpen is set.
	Err error `json:"-"`
}

// Shadow is the result of the rules that run without being enforced.
type Shadow struct {
	Decision     Action        `json:"decision,omitempty"`
	MatchedRules []MatchedRule `json:"matched_rules,omitempty"`
}

// MatchedRule is a single rule that matched in shadow mode.
type MatchedRule struct {
	RuleID     string `json:"rule_id"`
	Action     Action `json:"action"`
	ReasonCode string `json:"reason_code"`
}

// Enrichment summarizes what Argus knows about the IP address.
type Enrichment struct {
	IPCountryISO string `json:"ip_country_iso,omitempty"`
	ASN          uint32 `json:"asn,omitempty"`
	NetType      string `json:"net_type,omitempty"`
	IsTor        bool   `json:"is_tor,omitempty"`
}

// Allowed reports whether the event may proceed.
func (d Decision) Allowed() bool { return d.Decision == DecisionAllow }

// Challenged reports whether the user should prove something first, for example
// with a CAPTCHA.
func (d Decision) Challenged() bool { return d.Decision == DecisionChallenge }

// Blocked reports whether the event must be refused.
func (d Decision) Blocked() bool { return d.Decision == DecisionBlock }

func failOpen(err *Error) Decision {
	return Decision{
		Decision:       DecisionAllow,
		Degraded:       true,
		FailOpen:       true,
		FailOpenReason: err.Reason,
		Err:            err,
	}
}

// EvaluateOTPSend asks whether an OTP may be sent. Call it before handing the
// message to your SMS, WhatsApp, voice or e-mail gateway.
func (c *Client) EvaluateOTPSend(ctx context.Context, in EvaluateInput) Decision {
	return c.Evaluate(ctx, EventOTPSend, in)
}

// EvaluateLoginAttempt asks whether a login attempt may proceed.
func (c *Client) EvaluateLoginAttempt(ctx context.Context, in EvaluateInput) Decision {
	return c.Evaluate(ctx, EventLoginAttempt, in)
}

// Evaluate sends an event to POST /v1/evaluate. It never fails: when Argus gives no
// usable answer the decision is allow with FailOpen set and the cause in Err.
func (c *Client) Evaluate(ctx context.Context, event EventType, in EvaluateInput) (decision Decision) {
	const op = "evaluate"
	if c.disabled() {
		return failOpen(newError(op, ReasonDisabled, ErrDisabled))
	}
	defer func() {
		if err := c.recovered(ctx, op, recover()); err != nil {
			decision = failOpen(err)
		}
	}()

	if event != EventOTPSend && event != EventLoginAttempt {
		return c.skipEvaluation(ctx, newError(op, ReasonInvalidEventType, ErrInvalidEventType))
	}
	ip, ok := parseIP(in.IP)
	if !ok {
		return c.skipEvaluation(ctx, newError(op, ReasonInvalidIP, ErrInvalidIP))
	}

	header := make(http.Header, 5)
	if key := c.idempotencyKey(in.IdempotencyKey); key != "" {
		header.Set("Idempotency-Key", key)
	}
	var out Decision
	if err := c.guarded(ctx, call{
		op:              op,
		subject:         string(event),
		method:          http.MethodPost,
		path:            "/v1/evaluate",
		header:          header,
		body:            c.evaluateRequest(ctx, event, ip, in),
		timeout:         c.cfg.EvalTimeout,
		status:          http.StatusOK,
		out:             &out,
		valid:           func() bool { return out.Decision != "" },
		sensitiveTokens: sensitiveIPTokens(ip, in.IP),
	}); err != nil {
		return failOpen(err)
	}

	switch out.Decision {
	case DecisionAllow, DecisionChallenge, DecisionBlock:
	default:
		// A verdict this version does not know. Argus itself is healthy, so this
		// does not count against the circuit breaker.
		return c.skipEvaluation(ctx, newError(op, ReasonInvalidResponse, ErrInvalidResponse))
	}
	// These describe the SDK's own behaviour; a server cannot set them.
	out.FailOpen, out.FailOpenReason, out.Err = false, "", nil
	return out
}

func (c *Client) skipEvaluation(ctx context.Context, err *Error) Decision {
	c.log.log(ctx, slog.LevelWarn, "argus: evaluation failed open",
		slog.String("op", err.Op), slog.String("reason", string(err.Reason)), slog.String("error", err.detail))
	return failOpen(err)
}

// The wire format of POST /v1/evaluate. Argus rejects unknown fields, and every
// optional group is omitted when empty.
type evaluateRequest struct {
	EventID    string              `json:"event_id"`
	EventType  EventType           `json:"event_type"`
	OccurredAt string              `json:"occurred_at"`
	IP         string              `json:"ip"`
	Entities   *evaluateEntities   `json:"entities,omitempty"`
	Attributes *evaluateAttributes `json:"attributes,omitempty"`
	Signals    *evaluateSignals    `json:"signals,omitempty"`
}

type evaluateEntities struct {
	PhoneHash   string `json:"phone_hash,omitempty"`
	AccountHash string `json:"account_hash,omitempty"`
	DeviceHash  string `json:"device_hash,omitempty"`
}

type evaluateAttributes struct {
	PhoneCountryISO  string            `json:"phone_country_iso,omitempty"`
	MarketCountryISO string            `json:"market_country_iso,omitempty"`
	PhonePrefix      string            `json:"phone_prefix,omitempty"`
	Channel          Channel           `json:"channel,omitempty"`
	Context          map[string]string `json:"context,omitempty"`
}

func (a evaluateAttributes) orNil() *evaluateAttributes {
	if a.PhoneCountryISO == "" && a.MarketCountryISO == "" && a.PhonePrefix == "" && a.Channel == "" && len(a.Context) == 0 {
		return nil
	}
	return &a
}

type evaluateSignals struct {
	JA4         string               `json:"ja4,omitempty"`
	Attestation *evaluateAttestation `json:"attestation,omitempty"`
}

type evaluateAttestation struct {
	Status     string `json:"status"`
	Provider   string `json:"provider,omitempty"`
	VerifiedAt string `json:"verified_at,omitempty"`
}

func (c *Client) evaluateRequest(ctx context.Context, event EventType, ip string, in EvaluateInput) evaluateRequest {
	var entities evaluateEntities
	var attributes evaluateAttributes

	if e164, ok := c.NormalizePhone(in.Phone, in.PhoneCountryISO); ok {
		entities.PhoneHash = c.hasher.HashPhone(e164)
		// The prefix goes out whenever the number is valid, with or without a known
		// country: Argus derives the country from it.
		attributes.PhonePrefix, _ = SafePhonePrefix(e164, c.cfg.PhonePrefixDigits)
		attributes.PhoneCountryISO, _ = CountryISOFromPhonePrefix(e164)
	} else if strings.TrimSpace(in.Phone) != "" {
		if suppressed, ok := c.phoneLog.allow(c.clock.Now()); ok {
			c.log.log(ctx, slog.LevelWarn, "argus: phone number could not be normalized, phone signals omitted; "+
				"pass the E.164 number you send the code to, or set PhoneCountryISO or Config.DefaultCountryISO",
				slog.String("event_type", string(event)), slog.Int64("suppressed", suppressed))
		}
	}
	if attributes.PhoneCountryISO == "" {
		attributes.PhoneCountryISO, _ = parseCountryISO(in.PhoneCountryISO)
	}
	attributes.MarketCountryISO, _ = parseCountryISO(in.MarketCountryISO)
	if canonicalAccount(in.AccountID) != "" {
		entities.AccountHash = c.hasher.HashAccount(in.AccountID)
	}
	if canonicalDevice(in.DeviceID) != "" {
		entities.DeviceHash = c.hasher.HashDevice(in.DeviceID)
	}
	attributes.Channel = validChannel(in.Channel)
	if cleanCtx, dropped := sanitizeContext(in.Context); dropped > 0 {
		attributes.Context = cleanCtx
		if suppressed, ok := c.contextLog.allow(c.clock.Now()); ok {
			c.log.log(ctx, slog.LevelWarn, "argus: invalid or sensitive context entries omitted",
				slog.String("event_type", string(event)), slog.Int("dropped", dropped), slog.Int64("suppressed", suppressed))
		}
	} else {
		attributes.Context = cleanCtx
	}

	return evaluateRequest{
		EventID:    eventID(in.EventID),
		EventType:  event,
		OccurredAt: wireTime(in.OccurredAt, c.clock.Now()),
		IP:         ip,
		Entities:   nonZero(entities),
		Attributes: attributes.orNil(),
		Signals: nonZero(evaluateSignals{
			JA4:         validJA4(in.JA4),
			Attestation: validAttestation(in.Attestation),
		}),
	}
}

// nonZero returns nil for a zero value, so that omitempty drops the whole group.
func nonZero[T comparable](value T) *T {
	var zero T
	if value == zero {
		return nil
	}
	return &value
}

// wireTime formats t, or now when t is not set, as RFC 3339 in UTC.
func wireTime(t, now time.Time) string {
	if t.IsZero() {
		t = now
	}
	return t.UTC().Format("2006-01-02T15:04:05.000Z")
}

func validChannel(channel Channel) Channel {
	s := asciiLower(strings.TrimSpace(string(channel)))
	if len(s) < 2 || len(s) > 32 {
		return ""
	}
	if s[0] < 'a' || s[0] > 'z' {
		return ""
	}
	for i := 1; i < len(s); i++ {
		c := s[i]
		isLower := c >= 'a' && c <= 'z'
		isDigit := c >= '0' && c <= '9'
		if !isLower && !isDigit && c != '_' && c != '-' {
			return ""
		}
	}
	return Channel(s)
}

var ja4Pattern = regexp.MustCompile(`^[tq][0-9a-z]{9}_[0-9a-f]{12}_[0-9a-f]{12}$`)

func validJA4(raw string) string {
	ja4 := strings.TrimSpace(raw)
	if !ja4Pattern.MatchString(ja4) {
		return ""
	}
	return ja4
}

// validAttestation drops the whole verdict when its status is unknown, and only
// the provider when that is unknown.
func validAttestation(a *Attestation) *evaluateAttestation {
	if a == nil || *a == (Attestation{}) {
		return nil
	}
	out := &evaluateAttestation{Status: asciiLower(strings.TrimSpace(a.Status))}
	switch out.Status {
	case AttestationPass, AttestationFail, AttestationNone:
	case "":
		out.Status = AttestationNone
	default:
		return nil
	}
	switch provider := asciiLower(strings.TrimSpace(a.Provider)); provider {
	case ProviderAppAttest, ProviderPlayIntegrity, ProviderFirebaseAppCheck, ProviderCustom:
		out.Provider = provider
	}
	if !a.VerifiedAt.IsZero() {
		out.VerifiedAt = wireTime(a.VerifiedAt, a.VerifiedAt)
	}
	return out
}

const maxTokenBytes = 128

// eventID returns trimmed raw when it is valid UTF-8 of at most maxTokenBytes
// bytes without control characters, its lowercase hex SHA-256 otherwise, and a
// random id when raw is blank. The SHA-256 replacement is unsalted and exists
// solely for deterministic wire safety, not PII masking.
func eventID(raw string) string {
	id := strings.TrimSpace(raw)
	if id == "" {
		var random [12]byte
		if _, err := rand.Read(random[:]); err != nil {
			return "evt_" + strconv.FormatInt(time.Now().UnixNano(), 16)
		}
		return "evt_" + hex.EncodeToString(random[:])
	}
	if len(id) > maxTokenBytes || !utf8.ValidString(id) || strings.ContainsFunc(id, unicode.IsControl) {
		return sha256Hex(id)
	}
	return id
}

// idempotencyKey prepends Config.IdempotencyKeyPrefix to trimmed raw and, when
// the prefixed value exceeds maxTokenBytes bytes or contains any rune outside
// printable ASCII (0x20..0x7E), replaces it with prefix + lowercase hex SHA-256
// of the prefixed trimmed value (at most 64 + 64 = 128 bytes) so equal inputs
// still produce equal keys. The SHA-256 replacement is unsalted and exists
// solely for header safety, not PII masking.
func (c *Client) idempotencyKey(raw string) string {
	key := strings.TrimSpace(raw)
	if key == "" {
		return ""
	}
	prefix := c.cfg.IdempotencyKeyPrefix
	key = prefix + key
	unsafe := strings.ContainsFunc(key, func(r rune) bool { return r < ' ' || r > '~' })
	if len(key) > maxTokenBytes || unsafe {
		return prefix + sha256Hex(key)
	}
	return key
}

func sha256Hex(s string) string {
	sum := sha256.Sum256([]byte(s))
	return hex.EncodeToString(sum[:])
}
