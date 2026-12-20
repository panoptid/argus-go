// Package argus is the official Go client for PanoptID Argus, a real-time
// antifraud API for OTP and login flows.
//
// Ask Argus before you send a one-time password or accept a login, enforce the
// answer, and report what happened afterwards:
//
//	client, err := argus.New(argus.Config{
//		APIKey:     os.Getenv("ARGUS_API_KEY"),
//		HMACSecret: os.Getenv("ARGUS_HMAC_SECRET"),
//	})
//	if err != nil {
//		return err // configuration errors surface here, once, at start-up
//	}
//
//	decision := client.EvaluateOTPSend(ctx, argus.EvaluateInput{
//		IP:      clientIP,
//		Phone:   phone, // hashed locally, never sent
//		Channel: argus.ChannelSMS,
//	})
//	if decision.Blocked() {
//		return errTooManyRequests
//	}
//	// ... send the OTP, keep decision.DecisionID, and once the code is verified:
//	client.RecordOTPVerify(ctx, decision.DecisionID)
//
// # Fail-open contract
//
// [Client.EvaluateOTPSend], [Client.EvaluateLoginAttempt] and the Record methods
// never return a Go error and never panic. When Argus gives no usable answer the
// decision is allow, with FailOpen set and the cause in FailOpenReason and Err.
// No call lasts longer than its configured timeout or the caller's context
// deadline, whichever comes first, even with a shared [BreakerStore] that hangs.
//
// # Privacy
//
// Phone numbers, account identifiers and device identifiers never leave the
// process. Argus receives a key-versioned HMAC-SHA256 of each (see
// [EntityHasher]) and a phone prefix of at most seven digits that never includes
// the last four digits of the number.
//
// # Concurrency
//
// A [Client] is safe for concurrent use. Create one per process and share it: it
// owns the keep-alive connection pool and the circuit breaker state.
package argus
