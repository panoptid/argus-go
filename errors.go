package argus

import (
	"errors"
	"fmt"
	"strings"
)

// Causes that can be matched with errors.Is on Decision.Err,
// EventOutcomeResult.Err and the errors of NetIntel and Lookup.
var (
	// ErrDisabled reports a call on a client built with Config.Disabled.
	ErrDisabled = errors.New("client is disabled")
	// ErrBreakerOpen reports that the call was skipped by the circuit breaker.
	ErrBreakerOpen = errors.New("circuit breaker is open")
	// ErrInvalidIP reports a missing or malformed IP address, or an IPv6 address
	// with a zone.
	ErrInvalidIP = errors.New("not a valid IPv4 or IPv6 address")
	// ErrInvalidEventType reports an event type Argus does not define.
	ErrInvalidEventType = errors.New("unsupported event type")
	// ErrInvalidDecisionID reports a missing decision id or one that is not a
	// UUID version 7.
	ErrInvalidDecisionID = errors.New("decision id is not a UUID version 7")
	// ErrInvalidResponse reports a response that does not follow the API contract.
	ErrInvalidResponse = errors.New("response does not follow the API contract")
	// ErrNotFound reports that Lookup knows nothing about the address.
	ErrNotFound = errors.New("address not found")
	// ErrPanic reports a panic recovered from a custom collaborator.
	ErrPanic = errors.New("recovered from a panic")
)

// Reason is a stable, machine-readable cause, suitable as a metric label. An HTTP
// status without a constant of its own is reported as "http_<status>", for
// example "http_503".
type Reason string

// Reasons reported by [Error], [Decision] and [EventOutcomeResult].
const (
	ReasonDisabled          Reason = "disabled"
	ReasonInvalidIP         Reason = "invalid_ip"
	ReasonInvalidEventType  Reason = "invalid_event_type"
	ReasonMissingDecisionID Reason = "missing_decision_id"
	ReasonInvalidDecisionID Reason = "invalid_decision_id"
	// ReasonBreakerOpen means no request was made: the circuit breaker is open.
	ReasonBreakerOpen Reason = "breaker_open"
	// ReasonCanceled means the caller's context ended the call before Argus had a
	// fair chance to answer. It does not count against Argus.
	ReasonCanceled Reason = "canceled"
	// ReasonTransportError covers timeouts and DNS, TCP, TLS and protocol errors.
	ReasonTransportError  Reason = "transport_error"
	ReasonRateLimited     Reason = "rate_limited"
	ReasonInvalidResponse Reason = "invalid_response"
	ReasonInternalError   Reason = "internal_error"
)

// Problem is an RFC 9457 error document returned by Argus.
type Problem struct {
	Type     string       `json:"type"`
	Title    string       `json:"title"`
	Status   int          `json:"status"`
	Detail   string       `json:"detail,omitempty"`
	Instance string       `json:"instance,omitempty"`
	Errors   []FieldError `json:"errors,omitempty"`
}

// FieldError is one validation failure inside a [Problem].
type FieldError struct {
	Field   string `json:"field"`
	Code    string `json:"code"`
	Message string `json:"message"`
}

// has reports whether p names field with the given code.
func (p *Problem) has(field, code string) bool {
	if p == nil {
		return false
	}
	for _, e := range p.Errors {
		if e.Field == field && e.Code == code {
			return true
		}
	}
	return false
}

// Error describes why a call to Argus produced no usable answer. Its message is
// safe to log: it contains no secret, no identifier and no response body.
type Error struct {
	// Op is the operation: "evaluate", "events", "netintel" or "lookup".
	Op string
	// Reason is the machine-readable cause.
	Reason Reason
	// StatusCode is the HTTP status, or 0 when there was no response.
	StatusCode int
	// Problem is the decoded error document, when Argus sent one.
	Problem *Problem
	// Err is the underlying cause, if any. Unlike the message of Error itself it
	// is not sanitized.
	Err error

	detail string // sanitized text of Err or Problem
}

// Error implements error.
func (e *Error) Error() string {
	message := fmt.Sprintf("argus: %s: %s", e.Op, e.Reason)
	if e.detail != "" {
		message += ": " + e.detail
	}
	return message
}

// Unwrap returns the underlying cause.
func (e *Error) Unwrap() error { return e.Err }

// newError builds an Error around one of the sentinel causes above.
func newError(op string, reason Reason, cause error) *Error {
	return &Error{Op: op, Reason: reason, Err: cause, detail: cause.Error()}
}

// describe summarizes p by its title and "field:code" pairs. Free-text details
// are left out: they may quote the request.
func (p *Problem) describe() string {
	parts := make([]string, 0, 2)
	if p.Title != "" {
		parts = append(parts, p.Title)
	}
	if len(p.Errors) > 0 {
		fields := make([]string, 0, 5)
		for _, e := range p.Errors[:min(len(p.Errors), 5)] {
			fields = append(fields, e.Field+":"+e.Code)
		}
		parts = append(parts, "["+strings.Join(fields, ", ")+"]")
	}
	return strings.Join(parts, " ")
}
