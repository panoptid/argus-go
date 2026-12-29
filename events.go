package argus

import (
	"context"
	"log/slog"
	"net/http"
	"regexp"
	"strings"
	"time"
)

// OutcomeType identifies what happened after a decision.
type OutcomeType string

// Outcome types accepted by [Client.RecordOutcome].
const (
	OutcomeOTPVerify      OutcomeType = "otp.verify"
	OutcomeOTPSendFailed  OutcomeType = "otp.send_failed"
	OutcomeLoginSucceeded OutcomeType = "auth.login_succeeded"
	OutcomeLoginFailed    OutcomeType = "auth.login_failed"
	OutcomeFraudConfirmed OutcomeType = "feedback.fraud_confirmed"
	OutcomeFalsePositive  OutcomeType = "feedback.false_positive"
)

func (t OutcomeType) valid() bool {
	switch t {
	case OutcomeOTPVerify, OutcomeOTPSendFailed, OutcomeLoginSucceeded,
		OutcomeLoginFailed, OutcomeFraudConfirmed, OutcomeFalsePositive:
		return true
	}
	return false
}

// OutcomeInput describes one outcome.
type OutcomeInput struct {
	// DecisionID is Decision.DecisionID of the evaluation. An empty id, which is
	// what a fail-open decision has, is accepted and skipped.
	DecisionID string
	Type       OutcomeType
	// OccurredAt defaults to now. Argus rejects outcomes more than 24 hours away
	// from its own clock.
	OccurredAt time.Time
}

// EventOutcomeResult tells what became of an outcome report. It is safe to ignore:
// failures have been logged already.
type EventOutcomeResult struct {
	// Accepted reports that Argus took the outcome.
	Accepted bool
	// Deduplicated reports that Argus had this outcome already.
	Deduplicated bool
	// Skipped reports that nothing was sent: the client is disabled, the decision
	// id is missing or malformed, or the circuit breaker is open.
	Skipped bool
	// Reason is the cause when Accepted is false, suitable as a metric label.
	Reason Reason
	// Err is the detailed cause, an *[Error], when Accepted is false.
	Err error
}

// RecordOTPVerify reports that the user entered the right code. Report it reliably:
// the share of codes that get verified is the strongest signal against SMS pumping.
func (c *Client) RecordOTPVerify(ctx context.Context, decisionID string) EventOutcomeResult {
	return c.RecordOutcome(ctx, OutcomeInput{DecisionID: decisionID, Type: OutcomeOTPVerify})
}

// RecordOTPSendFailed reports that your gateway could not deliver the code.
func (c *Client) RecordOTPSendFailed(ctx context.Context, decisionID string) EventOutcomeResult {
	return c.RecordOutcome(ctx, OutcomeInput{DecisionID: decisionID, Type: OutcomeOTPSendFailed})
}

// RecordLoginSucceeded reports an accepted login.
func (c *Client) RecordLoginSucceeded(ctx context.Context, decisionID string) EventOutcomeResult {
	return c.RecordOutcome(ctx, OutcomeInput{DecisionID: decisionID, Type: OutcomeLoginSucceeded})
}

// RecordLoginFailed reports a login refused for a wrong password or code.
func (c *Client) RecordLoginFailed(ctx context.Context, decisionID string) EventOutcomeResult {
	return c.RecordOutcome(ctx, OutcomeInput{DecisionID: decisionID, Type: OutcomeLoginFailed})
}

// RecordFraudConfirmed reports that an analyst confirmed the event was fraud.
func (c *Client) RecordFraudConfirmed(ctx context.Context, decisionID string) EventOutcomeResult {
	return c.RecordOutcome(ctx, OutcomeInput{DecisionID: decisionID, Type: OutcomeFraudConfirmed})
}

// RecordFalsePositive reports that a challenged or blocked user was legitimate.
func (c *Client) RecordFalsePositive(ctx context.Context, decisionID string) EventOutcomeResult {
	return c.RecordOutcome(ctx, OutcomeInput{DecisionID: decisionID, Type: OutcomeFalsePositive})
}

// RecordOutcome sends an outcome to POST /v1/events and waits for the answer, at
// most Config.EventsTimeout. Use [Client.RecordOutcomeAsync] on a request path.
func (c *Client) RecordOutcome(ctx context.Context, in OutcomeInput) (result EventOutcomeResult) {
	const op = "events"
	if c.disabled() {
		return skippedOutcome(newError(op, ReasonDisabled, ErrDisabled))
	}
	defer func() {
		if err := c.recovered(ctx, op, recover()); err != nil {
			result = EventOutcomeResult{Reason: err.Reason, Err: err}
		}
	}()

	id := asciiLower(strings.TrimSpace(in.DecisionID))
	switch {
	case id == "":
		// The normal consequence of a fail-open decision: nothing to report.
		return skippedOutcome(newError(op, ReasonMissingDecisionID, ErrInvalidDecisionID))
	case !uuidV7Pattern.MatchString(id):
		return c.rejectOutcome(ctx, newError(op, ReasonInvalidDecisionID, ErrInvalidDecisionID))
	case !in.Type.valid():
		return c.rejectOutcome(ctx, newError(op, ReasonInvalidEventType, ErrInvalidEventType))
	}

	// A nil Idempotency-Key is not sent. It tells net/http that this POST may be
	// replayed when a pooled connection turns out to be closed, which is safe
	// because Argus deduplicates outcomes.
	header := http.Header{"Idempotency-Key": nil}
	var out struct {
		Accepted     *bool `json:"accepted"`
		Deduplicated bool  `json:"deduplicated"`
	}
	if err := c.guarded(ctx, call{
		op:      op,
		subject: string(in.Type),
		method:  http.MethodPost,
		path:    "/v1/events",
		header:  header,
		body: outcomeRequest{
			DecisionID: id,
			EventType:  in.Type,
			OccurredAt: wireTime(in.OccurredAt, c.clock.Now()),
		},
		timeout: c.cfg.EventsTimeout,
		status:  http.StatusAccepted,
		out:     &out,
		valid:   func() bool { return out.Accepted != nil },
	}); err != nil {
		return EventOutcomeResult{Skipped: err.Reason == ReasonBreakerOpen, Reason: err.Reason, Err: err}
	}
	return EventOutcomeResult{Accepted: *out.Accepted, Deduplicated: out.Deduplicated}
}

// outcomeRetryDelay is the pause before an asynchronous outcome report is sent a
// second time.
const outcomeRetryDelay = 250 * time.Millisecond

// RecordOutcomeAsync sends an outcome in the background, so that the user does not
// wait for it. Cancelling ctx afterwards, as net/http does when a handler returns,
// does not stop the report; values in ctx stay available to the logger.
//
// A report that fails with a transport error is sent once more after a short
// pause, unless the circuit breaker opened meanwhile; Argus deduplicates it. A
// report that is lost all the same is counted by [Client.DroppedOutcomes] and
// logged at warning level, at most once every ten seconds.
//
// It never blocks. It returns false without consuming a queue slot or counting a
// dropped outcome when the client is disabled or in.DecisionID is blank (the
// normal result of a fail-open decision). It also returns false, and counts the
// report as dropped, when the client is shut down or Config.MaxAsyncOutcomes
// reports are in flight already. Call [Client.Shutdown] before the process exits,
// or reports in flight are lost.
func (c *Client) RecordOutcomeAsync(ctx context.Context, in OutcomeInput) (queued bool) {
	if c.disabled() || strings.TrimSpace(in.DecisionID) == "" {
		return false
	}
	if ctx == nil {
		ctx = context.Background()
	}
	defer func() {
		if r := recover(); r != nil {
			c.logPanic(ctx, "events", r)
			queued = false
		}
	}()
	if in.OccurredAt.IsZero() {
		in.OccurredAt = c.clock.Now() // when it happened, not when the report runs
	}

	select {
	case c.asyncSlots <- struct{}{}:
	default:
		c.dropOutcome(ctx, in, "queue_full", slog.Int("limit", cap(c.asyncSlots)))
		return false
	}

	c.asyncMu.Lock()
	if c.asyncDone {
		c.asyncMu.Unlock()
		<-c.asyncSlots
		c.dropOutcome(ctx, in, "shut_down")
		return false
	}
	c.asyncGroup.Add(1)
	c.asyncMu.Unlock()

	ctx = context.WithoutCancel(ctx)
	go func() {
		defer c.asyncGroup.Done()
		defer func() { <-c.asyncSlots }()
		defer func() {
			if r := recover(); r != nil {
				c.logPanic(ctx, "events", r)
				c.dropOutcome(ctx, in, string(ReasonInternalError))
			}
		}()
		c.deliverOutcome(ctx, in)
	}()
	return true
}

// deliverOutcome sends an asynchronous report, a second time after a transport
// error while the breaker of the route is still closed.
func (c *Client) deliverOutcome(ctx context.Context, in OutcomeInput) {
	result := c.RecordOutcome(ctx, in)
	if result.Reason == ReasonTransportError && c.breakers[routeEvents].closed() {
		pause := time.NewTimer(outcomeRetryDelay)
		<-pause.C
		if retried := c.RecordOutcome(ctx, in); retried.Reason != ReasonBreakerOpen {
			result = retried
		}
	}
	// Nothing is lost when there was nothing to report or Argus answered.
	if result.Err == nil || result.Reason == ReasonMissingDecisionID {
		return
	}
	c.dropOutcome(ctx, in, string(result.Reason))
}

// DroppedOutcomes returns the number of outcome reports passed to
// [Client.RecordOutcomeAsync] that never reached Argus: too many were in flight,
// the client was shut down, the circuit breaker was open, or the report failed
// twice. Reports without a decision id are not counted. Export it as a metric:
// lost otp.verify reports look like codes nobody verified.
func (c *Client) DroppedOutcomes() int64 {
	if c == nil {
		return 0
	}
	return c.droppedOutcomes.Load()
}

// dropOutcome counts a lost asynchronous report and logs it, rate-limited.
func (c *Client) dropOutcome(ctx context.Context, in OutcomeInput, reason string, attrs ...slog.Attr) {
	if strings.TrimSpace(in.DecisionID) == "" {
		return // the normal consequence of a fail-open decision: nothing to report
	}
	c.dropMu.Lock()
	defer c.dropMu.Unlock()

	total := c.droppedOutcomes.Load() + 1
	if suppressed, ok := c.dropLog.allow(c.clock.Now()); ok {
		attrs = append(attrs, slog.String("event_type", string(in.Type)), slog.String("reason", reason),
			slog.Int64("dropped_total", total), slog.Int64("suppressed", suppressed))
		c.log.log(ctx, slog.LevelWarn, "argus: outcome report lost, dropping it", attrs...)
	}
	c.droppedOutcomes.Store(total)
}

type outcomeRequest struct {
	DecisionID string      `json:"decision_id"`
	EventType  OutcomeType `json:"event_type"`
	OccurredAt string      `json:"occurred_at"`
}

var uuidV7Pattern = regexp.MustCompile(`^[0-9a-f]{8}-[0-9a-f]{4}-7[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$`)

func skippedOutcome(err *Error) EventOutcomeResult {
	return EventOutcomeResult{Skipped: true, Reason: err.Reason, Err: err}
}

func (c *Client) rejectOutcome(ctx context.Context, err *Error) EventOutcomeResult {
	c.log.log(ctx, slog.LevelWarn, "argus: outcome not sent",
		slog.String("op", err.Op), slog.String("reason", string(err.Reason)), slog.String("error", err.detail))
	return skippedOutcome(err)
}
