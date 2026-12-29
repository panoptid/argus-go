package argus

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"reflect"
	"strings"
	"testing"
	"time"
)

func fullInput() EvaluateInput {
	return EvaluateInput{
		IP: testIP, Phone: "+1 (202) 555-0100", AccountID: " User_42@Example.com ", DeviceID: testDevice,
		Channel: "SMS", JA4: "t13d1516h2_8daaf6152771_e5627efa2ab1",
		Attestation: &Attestation{Status: "pass", Provider: "play_integrity", VerifiedAt: time.Date(2026, 12, 20, 11, 59, 0, 0, time.UTC)},
		EventID:     "evt_1", IdempotencyKey: "otp-1",
	}
}

func TestEvaluateRequestOnTheWire(t *testing.T) {
	f := newFixture(t, reply(200, allowBody), func(c *Config) { c.IdempotencyKeyPrefix = "shop:" })
	if d := f.EvaluateOTPSend(context.Background(), fullInput()); d.FailOpen {
		t.Fatalf("failed open: %v", d.Err)
	}

	req := f.server.last(t)
	if req.Method != http.MethodPost || req.URI != "/v1/evaluate" {
		t.Errorf("%s %s", req.Method, req.URI)
	}
	for name, want := range map[string]string{
		"Authorization":   "Bearer " + testAPIKey,
		"Content-Type":    "application/json",
		"Accept":          "application/json",
		"Idempotency-Key": "shop:otp-1",
		"User-Agent":      "argus-go/" + Version,
	} {
		if got := req.Header.Get(name); got != want {
			t.Errorf("%s = %q, want %q", name, got, want)
		}
	}

	checkEvaluateBody(t, req.Body, f.clock.Now())
	var got, want any
	decodeStrict(t, req.Body, &got)
	decodeStrict(t, `{
		"event_id": "evt_1", "event_type": "otp.send", "occurred_at": "2026-12-20T12:00:00.000Z", "ip": "203.0.113.42",
		"entities": {"phone_hash": "`+phoneHash+`", "account_hash": "`+accountHash+`", "device_hash": "`+deviceHash+`"},
		"attributes": {"phone_prefix": "+12025", "phone_country_iso": "US", "channel": "sms"},
		"signals": {"ja4": "t13d1516h2_8daaf6152771_e5627efa2ab1",
			"attestation": {"status": "pass", "provider": "play_integrity", "verified_at": "2026-12-20T11:59:00.000Z"}}
	}`, &want)
	if !reflect.DeepEqual(got, want) {
		t.Errorf("body = %s", req.Body)
	}
	assertNoLeaks(t, req.Body)
	assertNoLeaks(t, f.logs.String())
}

func TestEvaluateLoginAttemptOmitsEmptyGroups(t *testing.T) {
	f := newFixture(t, reply(200, allowBody), nil)
	f.EvaluateLoginAttempt(context.Background(), EvaluateInput{IP: "2001:DB8:0:0::1"})

	req := f.server.last(t)
	body := checkEvaluateBody(t, req.Body, f.clock.Now())
	if body.EventType != "auth.login_attempt" || body.IP != "2001:db8::1" || !strings.HasPrefix(body.EventID, "evt_") {
		t.Errorf("body = %s", req.Body)
	}
	for _, group := range []string{"entities", "attributes", "signals", "null"} {
		if strings.Contains(req.Body, group) {
			t.Errorf("%q must be omitted: %s", group, req.Body)
		}
	}
	if _, sent := req.Header["Idempotency-Key"]; sent {
		t.Error("Idempotency-Key must not be sent unless the caller provides one")
	}
}

func TestEvaluateParsesTheWholeResponse(t *testing.T) {
	f := newFixture(t, reply(200, `{
		"decision_id": "`+testDecisionID+`", "decision": "challenge", "ruleset_version": "2026-12-11.1",
		"reasons": ["low_prefix_verify_rate"],
		"shadow": {"decision": "block", "matched_rules": [{"rule_id": "r1", "action": "block", "reason_code": "burst"}]},
		"degraded": true, "degraded_components": ["state_store"], "degraded_signals": ["ja4_absent"],
		"enrichment": {"ip_country_iso": "DE", "asn": 4294967295, "net_type": "hosting", "is_tor": true},
		"fail_open": true, "fail_open_reason": "spoofed", "added_later": {"ignored": 1}
	}`), nil)
	got := f.EvaluateOTPSend(context.Background(), EvaluateInput{IP: testIP})
	want := Decision{
		DecisionID: testDecisionID, Decision: DecisionChallenge, RulesetVersion: "2026-12-11.1",
		Reasons:  []string{"low_prefix_verify_rate"},
		Shadow:   Shadow{Decision: DecisionBlock, MatchedRules: []MatchedRule{{"r1", DecisionBlock, "burst"}}},
		Degraded: true, DegradedComponents: []string{"state_store"}, DegradedSignals: []string{"ja4_absent"},
		Enrichment: Enrichment{IPCountryISO: "DE", ASN: 4294967295, NetType: "hosting", IsTor: true},
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got  %+v\nwant %+v", got, want)
	}
	if got.Allowed() || got.Blocked() || !got.Challenged() {
		t.Error("verdict helpers disagree with Decision")
	}

	stored, err := json.Marshal(got)
	if err != nil {
		t.Fatal(err)
	}
	var restored Decision
	if err := json.Unmarshal(stored, &restored); err != nil || !reflect.DeepEqual(restored, got) {
		t.Errorf("a decision must survive storage as JSON: %+v, %v", restored, err)
	}
}

func TestEvaluateFailsOpen(t *testing.T) {
	const validation = `{"type":"https://argus.example/problems/validation-failed","title":"Validation Failed","status":422,` +
		`"errors":[{"field":"occurred_at","code":"out_of_range","message":"m"}]}`
	for _, tc := range []struct {
		name    string
		handler http.HandlerFunc
		reason  Reason
		status  int
		level   slog.Level
		log     string
	}{
		{"500", reply(500, `{"title":"Internal Server Error","status":500}`), "http_500", 500, slog.LevelWarn, "Internal Server Error"},
		{"503 without a body", reply(503, ``), "http_503", 503, slog.LevelWarn, ""},
		{"401", reply(401, `{"title":"Unauthorized"}`), "http_401", 401, slog.LevelError, "MISCONFIGURATION"},
		{"403", reply(403, ``), "http_403", 403, slog.LevelError, "MISCONFIGURATION"},
		{"404", reply(404, `404 page not found`), "http_404", 404, slog.LevelError, "MISCONFIGURATION"},
		{"409", reply(409, `{"title":"Idempotency Conflict"}`), "http_409", 409, slog.LevelError, "Idempotency Conflict"},
		{"422 for clock skew", reply(422, validation), "http_422", 422, slog.LevelError, "synchronize it (NTP)"},
		{"429", reply(429, ``, "Retry-After", "1"), ReasonRateLimited, 429, slog.LevelWarn, "rate limited"},
		{"204", func(w http.ResponseWriter, _ *http.Request) { w.WriteHeader(204) }, "http_204", 204, slog.LevelWarn, ""},
		{"HTML page", reply(200, `<html>Welcome to the hotel Wi-Fi</html>`), ReasonInvalidResponse, 200, slog.LevelWarn, ""},
		{"unrelated JSON", reply(200, `{"status":"ok"}`), ReasonInvalidResponse, 200, slog.LevelWarn, ""},
		{"wrong type", reply(200, `{"decision":7}`), ReasonInvalidResponse, 200, slog.LevelWarn, ""},
		{"unknown verdict", reply(200, `{"decision":"review"}`), ReasonInvalidResponse, 0, slog.LevelWarn, ""},
		{"connection reset", func(http.ResponseWriter, *http.Request) { panic(http.ErrAbortHandler) }, ReasonTransportError, 0, slog.LevelWarn, ""},
		{"truncated body", func(w http.ResponseWriter, _ *http.Request) {
			w.Header().Set("Content-Length", "1000")
			_, _ = w.Write([]byte(`{"decision":`))
		}, ReasonTransportError, 0, slog.LevelWarn, ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFixture(t, tc.handler, nil)
			d := f.EvaluateOTPSend(context.Background(), fullInput())
			if !d.Allowed() || !d.FailOpen || !d.Degraded || d.DecisionID != "" {
				t.Errorf("not a fail-open decision: %+v", d)
			}
			if d.FailOpenReason != tc.reason {
				t.Errorf("reason = %s, want %s", d.FailOpenReason, tc.reason)
			}
			var failure *Error
			if !errors.As(d.Err, &failure) || failure.StatusCode != tc.status || failure.Reason != tc.reason {
				t.Errorf("Err = %#v", d.Err)
			}
			if f.logs.count(tc.level, tc.log) != 1 {
				t.Errorf("want one %s record containing %q, got: %s", tc.level, tc.log, f.logs)
			}
			assertNoLeaks(t, d.Err.Error()+f.logs.String())
		})
	}
}

func TestEvaluateNeverFollowsRedirects(t *testing.T) {
	var leaked []string
	elsewhere := httptest.NewServer(http.HandlerFunc(func(_ http.ResponseWriter, r *http.Request) {
		leaked = append(leaked, r.Header.Get("Authorization"))
	}))
	defer elsewhere.Close()

	redirect := func(w http.ResponseWriter, r *http.Request) {
		http.Redirect(w, r, elsewhere.URL, http.StatusTemporaryRedirect)
	}
	for name, opts := range map[string][]Option{
		"built-in client": nil,
		// A custom client that follows redirects must not weaken the guarantee.
		"custom client": {WithHTTPClient(&http.Client{CheckRedirect: func(*http.Request, []*http.Request) error { return nil }})},
	} {
		f := newFixture(t, redirect, nil, opts...)
		d := f.EvaluateOTPSend(context.Background(), EvaluateInput{IP: testIP})
		if d.FailOpenReason != "http_307" {
			t.Errorf("%s: reason = %s", name, d.FailOpenReason)
		}
		if len(leaked) > 0 {
			t.Fatalf("%s: followed the redirect with Authorization %q", name, leaked)
		}
	}
}

func TestEvaluateTimeouts(t *testing.T) {
	hang := func(_ http.ResponseWriter, r *http.Request) { <-r.Context().Done() }

	run := func(t *testing.T, ctx context.Context, f *fixture) (Decision, time.Duration) {
		t.Helper()
		started := time.Now()
		d := f.EvaluateOTPSend(ctx, EvaluateInput{IP: testIP})
		return d, time.Since(started)
	}

	t.Run("configured timeout", func(t *testing.T) {
		f := newFixture(t, hang, func(c *Config) { c.EvalTimeout = 50 * time.Millisecond })
		d, elapsed := run(t, context.Background(), f)
		if d.FailOpenReason != ReasonTransportError || !errors.Is(d.Err, context.DeadlineExceeded) {
			t.Errorf("reason = %s, err = %v", d.FailOpenReason, d.Err)
		}
		if elapsed > 2*time.Second {
			t.Errorf("took %s", elapsed)
		}
	})
	t.Run("shorter caller deadline wins and is reported", func(t *testing.T) {
		f := newFixture(t, hang, nil)
		ctx, cancel := context.WithTimeout(context.Background(), 30*time.Millisecond)
		defer cancel()
		d, elapsed := run(t, ctx, f)
		if d.FailOpenReason != ReasonCanceled || !errors.Is(d.Err, context.DeadlineExceeded) || elapsed > 2*time.Second {
			t.Errorf("reason = %s, err = %v after %s", d.FailOpenReason, d.Err, elapsed)
		}
		if f.logs.count(slog.LevelWarn, "caller's context") != 1 {
			t.Errorf("a deadline that is always too short must be visible: %s", f.logs)
		}
	})
	t.Run("caller cancellation", func(t *testing.T) {
		f := newFixture(t, hang, nil)
		ctx, cancel := context.WithCancel(context.Background())
		time.AfterFunc(20*time.Millisecond, cancel)
		d, _ := run(t, ctx, f)
		if d.FailOpenReason != ReasonCanceled || !errors.Is(d.Err, context.Canceled) {
			t.Errorf("reason = %s, err = %v", d.FailOpenReason, d.Err)
		}
		if f.logs.count(slog.LevelWarn, "") != 0 {
			t.Errorf("a user who leaves is not worth a warning: %s", f.logs)
		}
	})
}

func TestEvaluateSkipsInvalidInput(t *testing.T) {
	f := newFixture(t, reply(200, allowBody), nil)
	for _, ip := range []string{"", "  ", "203.0.113.42:51234", "203.0.113", "fe80::1%eth0", "example.com", "203.0.113.42/24"} {
		d := f.EvaluateOTPSend(context.Background(), EvaluateInput{IP: ip})
		if !d.FailOpen || d.FailOpenReason != ReasonInvalidIP || !errors.Is(d.Err, ErrInvalidIP) {
			t.Errorf("IP %q: %+v", ip, d)
		}
	}
	if d := f.Evaluate(context.Background(), "otp.sned", EvaluateInput{IP: testIP}); d.FailOpenReason != ReasonInvalidEventType {
		t.Errorf("unknown event type: %+v", d)
	}
	if n := f.server.count(); n != 0 {
		t.Errorf("%d requests were sent", n)
	}
	if f.logs.count(slog.LevelWarn, "invalid_ip") != 7 {
		t.Errorf("every skipped evaluation must be logged: %s", f.logs)
	}
}

func TestEvaluateIPIsCanonical(t *testing.T) {
	f := newFixture(t, reply(200, allowBody), nil)
	for in, want := range map[string]string{
		" 203.0.113.42\n":      "203.0.113.42",
		"::ffff:198.51.100.10": "198.51.100.10",
		"2001:0DB8::0001":      "2001:db8::1",
	} {
		f.EvaluateOTPSend(context.Background(), EvaluateInput{IP: in})
		if got := checkEvaluateBody(t, f.server.last(t).Body, f.clock.Now()).IP; got != want {
			t.Errorf("IP %q was sent as %q, want %q", in, got, want)
		}
	}
}

func TestEvaluateDropsInvalidOptionalValues(t *testing.T) {
	valid := "t13d1516h2_8daaf6152771_e5627efa2ab1"
	for _, tc := range []struct {
		name string
		in   EvaluateInput
		want string // the JSON after "ip", or empty when nothing else is sent
	}{
		{"invalid channel", EvaluateInput{Channel: "sms/wa"}, ``},
		{"channel is canonical", EvaluateInput{Channel: " WhatsApp "}, `"attributes":{"channel":"whatsapp"}`},
		{"custom channel slug", EvaluateInput{Channel: "telegram-gateway"}, `"attributes":{"channel":"telegram-gateway"}`},
		{"malformed JA4", EvaluateInput{JA4: "T13D1516H2_8daaf6152771"}, ``},
		{"JA4 is trimmed", EvaluateInput{JA4: " " + valid + "\n"}, `"signals":{"ja4":"` + valid + `"}`},
		{"empty attestation", EvaluateInput{Attestation: &Attestation{}}, ``},
		{"unknown attestation status", EvaluateInput{JA4: valid, Attestation: &Attestation{Status: "maybe", Provider: "custom"}},
			`"signals":{"ja4":"` + valid + `"}`},
		{"unknown attestation provider", EvaluateInput{Attestation: &Attestation{Status: "FAIL", Provider: "acme"}},
			`"signals":{"attestation":{"status":"fail"}}`},
		{"attestation without a status", EvaluateInput{Attestation: &Attestation{Provider: "app_attest"}},
			`"signals":{"attestation":{"status":"none","provider":"app_attest"}}`},
		{"blank identifiers", EvaluateInput{Phone: " ", AccountID: "\t", DeviceID: "\n"}, ``},
		{"invalid phone", EvaluateInput{Phone: "12"}, ``},
		{"invalid phone keeps the country", EvaluateInput{Phone: "12", PhoneCountryISO: "id"}, `"attributes":{"phone_country_iso":"ID"}`},
		{"invalid country", EvaluateInput{PhoneCountryISO: "IDN"}, ``},
		{"market country is trimmed and uppercased", EvaluateInput{MarketCountryISO: " id "}, `"attributes":{"market_country_iso":"ID"}`},
		{"invalid market country", EvaluateInput{MarketCountryISO: "IDN"}, ``},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFixture(t, reply(200, allowBody), nil)
			tc.in.IP = testIP
			if d := f.EvaluateOTPSend(context.Background(), tc.in); d.FailOpen {
				t.Fatalf("failed open: %v", d.Err)
			}
			body := f.server.last(t).Body
			checkEvaluateBody(t, body, f.clock.Now())
			want := `"ip":"` + testIP + `"}`
			if tc.want != "" {
				want = `"ip":"` + testIP + `",` + tc.want + `}`
			}
			if !strings.HasSuffix(body, want) {
				t.Errorf("body = %s\nwant suffix %s", body, want)
			}
		})
	}
}

func TestEvaluatePhoneAttributes(t *testing.T) {
	for _, tc := range []struct {
		name            string
		config          Config
		phone, country  string
		prefix, wantISO string
	}{
		{"default country", Config{DefaultCountryISO: "ID"}, "0812-0000-0123", "", "+62812", "ID"},
		{"call country beats the default", Config{DefaultCountryISO: "ID"}, "0912 345 678", "vn", "+84912", "VN"},
		{"invalid call country falls back", Config{DefaultCountryISO: "ID"}, "0812-0000-0123", "??", "+62812", "ID"},
		{"the number beats the stated country", Config{}, "+77000000123", "RU", "+77000", "KZ"},
		{"short prefixes keep the full resolution", Config{PhonePrefixDigits: 2}, "+18095550100", "", "+18", "DO"},
		{"prefix never exceeds seven digits", Config{PhonePrefixDigits: 15}, testPhone, "", "+1202555", "US"},
		{"prefix is sent without a known country", Config{}, "+99912345678", "", "+99912", ""},
		{"stated country helps when the prefix is unknown", Config{}, "+99912345678", "XK", "+99912", "XK"},
		{"the last four digits stay hidden", Config{PhonePrefixDigits: 7}, "+6831234", "", "+683", "NU"},
		{"US national number", Config{DefaultCountryISO: "US"}, "(202) 555-0100", "", "+12025", "US"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFixture(t, reply(200, allowBody), func(c *Config) {
				c.DefaultCountryISO, c.PhonePrefixDigits = tc.config.DefaultCountryISO, tc.config.PhonePrefixDigits
			})
			f.EvaluateOTPSend(context.Background(), EvaluateInput{IP: testIP, Phone: tc.phone, PhoneCountryISO: tc.country})
			body := checkEvaluateBody(t, f.server.last(t).Body, f.clock.Now())
			if body.Entities == nil || body.Entities.PhoneHash == "" {
				t.Fatal("phone_hash is missing")
			}
			if got := body.Attributes; got.PhonePrefix != tc.prefix || got.PhoneCountryISO != tc.wantISO {
				t.Errorf("attributes = %+v, want prefix %s and country %s", *got, tc.prefix, tc.wantISO)
			}
		})
	}
}

func TestEvaluateMarketCountryISOIsStrictlyOptIn(t *testing.T) {
	f := newFixture(t, reply(200, allowBody), func(c *Config) { c.DefaultCountryISO = "ID" })

	// Omitting MarketCountryISO never derives it from DefaultCountryISO or Phone.
	f.EvaluateOTPSend(context.Background(), EvaluateInput{IP: testIP, Phone: "0812-0000-0123"})
	omitted := f.server.last(t).Body
	body := checkEvaluateBody(t, omitted, f.clock.Now())
	if body.Attributes == nil || body.Attributes.PhoneCountryISO != "ID" || body.Attributes.MarketCountryISO != "" {
		t.Fatalf("unexpected attributes when MarketCountryISO omitted: %+v", body.Attributes)
	}
	if strings.Contains(omitted, "market_country_iso") {
		t.Errorf("market_country_iso must be omitted: %s", omitted)
	}

	// Explicit MarketCountryISO is normalized independently of the phone country.
	f.EvaluateOTPSend(context.Background(), EvaluateInput{
		IP:               testIP,
		Phone:            "+491701234567",
		MarketCountryISO: " id ",
		Channel:          ChannelSMS,
	})
	body = checkEvaluateBody(t, f.server.last(t).Body, f.clock.Now())
	if body.Attributes == nil || body.Attributes.PhoneCountryISO != "DE" || body.Attributes.MarketCountryISO != "ID" || body.Attributes.Channel != "sms" {
		t.Fatalf("unexpected attributes with explicit MarketCountryISO: %+v", body.Attributes)
	}
}

func TestEvaluateChannels(t *testing.T) {
	maxSlug := "a" + strings.Repeat("b", 31)
	tooLongSlug := "a" + strings.Repeat("b", 32)

	t.Run("well-known constants", func(t *testing.T) {
		for _, tc := range []struct {
			ch   Channel
			want string
		}{
			{ChannelSMS, "sms"},
			{ChannelWhatsApp, "whatsapp"},
			{ChannelTelegram, "telegram"},
			{ChannelViber, "viber"},
			{ChannelVoice, "voice"},
			{ChannelFlashCall, "flashcall"},
			{ChannelPush, "push"},
			{ChannelRCS, "rcs"},
			{ChannelEmail, "email"},
			{ChannelLine, "line"},
			{ChannelZalo, "zalo"},
			{ChannelWeChat, "wechat"},
			{ChannelKakaoTalk, "kakaotalk"},
		} {
			if string(tc.ch) != tc.want {
				t.Errorf("constant value = %q, want %q", tc.ch, tc.want)
			}
			f := newFixture(t, reply(200, allowBody), nil)
			if d := f.EvaluateOTPSend(context.Background(), EvaluateInput{IP: testIP, Channel: tc.ch}); d.FailOpen {
				t.Fatalf("channel %q failed open: %v", tc.ch, d.Err)
			}
			body := checkEvaluateBody(t, f.server.last(t).Body, f.clock.Now())
			if body.Attributes == nil || body.Attributes.Channel != tc.want {
				t.Errorf("channel %q sent as %+v, want %q", tc.ch, body.Attributes, tc.want)
			}
		}
	})

	t.Run("custom slugs and normalization", func(t *testing.T) {
		for _, tc := range []struct {
			name string
			in   Channel
			want string
		}{
			{"two-char custom slug", Channel("vk"), "vk"},
			{"hyphenated custom slug", Channel("telegram-gateway"), "telegram-gateway"},
			{"underscored custom slug", Channel("whatsapp_business"), "whatsapp_business"},
			{"digits and punctuation", Channel("otp_2-v1"), "otp_2-v1"},
			{"max 32-char slug", Channel(maxSlug), maxSlug},
			{"uppercase normalized", Channel("Telegram"), "telegram"},
			{"trimmed and lowercased", Channel("  Telegram-Gateway \t\n"), "telegram-gateway"},
			{"uppercase custom slug", Channel("VK"), "vk"},
		} {
			t.Run(tc.name, func(t *testing.T) {
				f := newFixture(t, reply(200, allowBody), nil)
				if d := f.EvaluateOTPSend(context.Background(), EvaluateInput{IP: testIP, Channel: tc.in}); d.FailOpen {
					t.Fatalf("failed open: %v", d.Err)
				}
				body := checkEvaluateBody(t, f.server.last(t).Body, f.clock.Now())
				if body.Attributes == nil || body.Attributes.Channel != tc.want {
					t.Errorf("channel %q sent as %+v, want %q", tc.in, body.Attributes, tc.want)
				}
			})
		}
	})

	t.Run("legacy surface channels remain wire-compatible", func(t *testing.T) {
		//nolint:staticcheck // intentionally testing deprecated constants for v1.x wire compatibility
		legacy := []struct {
			ch   Channel
			want string
		}{
			{ChannelWeb, "web"},
			{ChannelMobile, "mobile"},
		}
		for _, tc := range legacy {
			f := newFixture(t, reply(200, allowBody), nil)
			if d := f.EvaluateLoginAttempt(context.Background(), EvaluateInput{IP: testIP, Channel: tc.ch}); d.FailOpen {
				t.Fatalf("legacy channel %q failed open: %v", tc.ch, d.Err)
			}
			body := checkEvaluateBody(t, f.server.last(t).Body, f.clock.Now())
			if body.Attributes == nil || body.Attributes.Channel != tc.want {
				t.Errorf("legacy channel %q sent as %+v, want %q", tc.ch, body.Attributes, tc.want)
			}
		}
	})

	t.Run("invalid slugs are omitted", func(t *testing.T) {
		for _, raw := range []Channel{
			"",
			"   ",
			"a",
			"__empty__",
			"-sms",
			"1sms",
			"sms/wa",
			"sms!",
			"sms wa",
			"sms.v2",
			Channel(tooLongSlug),
			"смс",
			"\u212Asms", // Kelvin sign must not fold into ASCII 'k'
		} {
			f := newFixture(t, reply(200, allowBody), nil)
			if d := f.EvaluateOTPSend(context.Background(), EvaluateInput{IP: testIP, Channel: raw}); d.FailOpen {
				t.Fatalf("invalid channel %q failed open: %v", raw, d.Err)
			}
			wire := f.server.last(t).Body
			body := checkEvaluateBody(t, wire, f.clock.Now())
			if body.Attributes != nil || strings.Contains(wire, "channel") {
				t.Errorf("invalid channel %q must be omitted, got body = %s", raw, wire)
			}
		}
	})
}

func TestEvaluateSanitizesTokens(t *testing.T) {
	long := strings.Repeat("x", 129)
	for _, tc := range []struct{ name, prefix, raw, wantEvent, wantKey string }{
		{"plain", "", " id-1 ", "id-1", "id-1"},
		{"longest allowed", "", long[:128], long[:128], long[:128]},
		{"too long", "", long, sha256Hex(long), sha256Hex(long)},
		{"header injection", "", "a\r\nX-Admin: 1", sha256Hex("a\r\nX-Admin: 1"), sha256Hex("a\r\nX-Admin: 1")},
		{"NUL", "", "a\x00b", sha256Hex("a\x00b"), sha256Hex("a\x00b")},
		{"invalid UTF-8", "", "a\xffb", sha256Hex("a\xffb"), sha256Hex("a\xffb")},
		{"non-ASCII is fine in JSON, not in a header", "", "caf\u00e9", "caf\u00e9", sha256Hex("caf\u00e9")},
		{"prefixed", "shop:", "id-1", "id-1", "shop:id-1"},
		{"prefix pushes the key over the limit", "shop:", long[:125], long[:125], "shop:" + sha256Hex("shop:"+long[:125])},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFixture(t, reply(200, allowBody), func(c *Config) { c.IdempotencyKeyPrefix = tc.prefix })
			d := f.EvaluateOTPSend(context.Background(), EvaluateInput{IP: testIP, EventID: tc.raw, IdempotencyKey: tc.raw})
			if d.FailOpen {
				t.Fatalf("failed open: %v", d.Err)
			}
			req := f.server.last(t)
			if got := checkEvaluateBody(t, req.Body, f.clock.Now()).EventID; got != tc.wantEvent {
				t.Errorf("event_id = %q, want %q", got, tc.wantEvent)
			}
			if got := req.Header.Get("Idempotency-Key"); got != tc.wantKey {
				t.Errorf("Idempotency-Key = %q, want %q", got, tc.wantKey)
			}
			if req.Header.Get("X-Admin") != "" {
				t.Error("header injection")
			}
		})
	}

	f := newFixture(t, reply(200, allowBody), nil)
	seen := map[string]bool{}
	for range 20 {
		f.EvaluateOTPSend(context.Background(), EvaluateInput{IP: testIP, EventID: " "})
		seen[checkEvaluateBody(t, f.server.last(t).Body, f.clock.Now()).EventID] = true
	}
	if len(seen) != 20 {
		t.Errorf("generated event ids are not unique: %v", seen)
	}
}

type funcNormalizer func(raw, iso string) (string, bool)

func (f funcNormalizer) NormalizePhone(raw, iso string) (string, bool) { return f(raw, iso) }

type roundTripper func(*http.Request) (*http.Response, error)

func (f roundTripper) RoundTrip(r *http.Request) (*http.Response, error) { return f(r) }

type panickingHandler struct{ slog.Handler }

func (panickingHandler) Enabled(context.Context, slog.Level) bool { panic("broken handler") }

func TestEvaluateSurvivesBrokenCollaborators(t *testing.T) {
	ctx := context.Background()
	secretPanic := func() { panic("number " + testPhone) }

	t.Run("normalizer panics", func(t *testing.T) {
		f := newFixture(t, reply(200, allowBody), nil, WithPhoneNormalizer(funcNormalizer(func(string, string) (string, bool) {
			secretPanic()
			return "", false
		})))
		if d := f.EvaluateOTPSend(ctx, fullInput()); d.FailOpen {
			t.Errorf("only the phone signals should be lost: %v", d.Err)
		}
		if body := checkEvaluateBody(t, f.server.last(t).Body, f.clock.Now()); body.Entities.PhoneHash != "" || body.Entities.AccountHash == "" {
			t.Errorf("entities = %+v", *body.Entities)
		}
		assertNoLeaks(t, f.logs.String())
	})
	t.Run("normalizer returns something that is not E.164", func(t *testing.T) {
		f := newFixture(t, reply(200, allowBody), nil, WithPhoneNormalizer(funcNormalizer(func(raw, _ string) (string, bool) { return raw, true })))
		f.EvaluateOTPSend(ctx, EvaluateInput{IP: testIP, Phone: "0812 0000 0123"})
		if body := checkEvaluateBody(t, f.server.last(t).Body, f.clock.Now()); body.Entities != nil || body.Attributes != nil {
			t.Errorf("body = %+v", body)
		}
	})
	t.Run("transport panics", func(t *testing.T) {
		f := newFixture(t, reply(200, allowBody), nil, WithHTTPClient(&http.Client{Transport: roundTripper(func(*http.Request) (*http.Response, error) {
			secretPanic()
			return nil, nil
		})}))
		d := f.EvaluateOTPSend(ctx, fullInput())
		if !d.Allowed() || d.FailOpenReason != ReasonInternalError || !errors.Is(d.Err, ErrPanic) {
			t.Errorf("decision = %+v", d)
		}
		if f.logs.count(slog.LevelError, "recovered from a panic") != 1 {
			t.Errorf("the panic must be logged: %s", f.logs)
		}
		assertNoLeaks(t, f.logs.String()+d.Err.Error())
	})
	t.Run("transport error quotes the request", func(t *testing.T) {
		f := newFixture(t, reply(200, allowBody), nil, WithHTTPClient(&http.Client{Transport: roundTripper(func(r *http.Request) (*http.Response, error) {
			return nil, fmt.Errorf("cannot send %v for %s", r.Header, testPhone)
		})}))
		d := f.EvaluateOTPSend(ctx, fullInput())
		if d.FailOpenReason != ReasonTransportError {
			t.Errorf("decision = %+v", d)
		}
		assertNoLeaks(t, f.logs.String()+d.Err.Error())
	})
	t.Run("logger panics", func(t *testing.T) {
		f := newFixture(t, reply(500, ``), nil, WithLogger(slog.New(panickingHandler{})))
		if d := f.EvaluateOTPSend(ctx, fullInput()); d.FailOpenReason != "http_500" {
			t.Errorf("decision = %+v", d)
		}
	})
	t.Run("nil context", func(t *testing.T) {
		f := newFixture(t, reply(200, allowBody), nil)
		//nolint:staticcheck // deliberately wrong
		if d := f.EvaluateOTPSend(nil, fullInput()); !d.Allowed() {
			t.Errorf("decision = %+v", d)
		}
	})
}

func TestNilAndDisabledClients(t *testing.T) {
	disabled, err := New(Config{Disabled: true})
	if err != nil {
		t.Fatal(err)
	}
	ctx := context.Background()
	for name, c := range map[string]*Client{"nil": nil, "disabled": disabled} {
		if d := c.EvaluateOTPSend(ctx, fullInput()); !d.Allowed() || d.FailOpenReason != ReasonDisabled || !errors.Is(d.Err, ErrDisabled) {
			t.Errorf("%s: decision = %+v", name, d)
		}
		if r := c.RecordOTPVerify(ctx, testDecisionID); !r.Skipped || r.Reason != ReasonDisabled {
			t.Errorf("%s: outcome = %+v", name, r)
		}
		if c.RecordOutcomeAsync(ctx, OutcomeInput{DecisionID: testDecisionID, Type: OutcomeOTPVerify}) {
			t.Errorf("%s: async outcome accepted", name)
		}
		if _, err := c.NetIntel(ctx, testIP); !errors.Is(err, ErrDisabled) {
			t.Errorf("%s: NetIntel: %v", name, err)
		}
		if _, err := c.Lookup(ctx, testIP); !errors.Is(err, ErrDisabled) {
			t.Errorf("%s: Lookup: %v", name, err)
		}
		if err := c.Shutdown(ctx); err != nil {
			t.Errorf("%s: Shutdown: %v", name, err)
		}
		//nolint:staticcheck // deliberately wrong
		if err := c.Shutdown(nil); err != nil {
			t.Errorf("%s: Shutdown(nil): %v", name, err)
		}
		if n := c.DroppedOutcomes(); n != 0 {
			t.Errorf("%s: DroppedOutcomes = %d", name, n)
		}
		if !c.Config().Disabled {
			t.Errorf("%s: Config().Disabled = false", name)
		}
	}
}

func TestEvaluateInputNeverPrintsIdentifiers(t *testing.T) {
	in := fullInput()
	in.Phone, in.AccountID, in.IdempotencyKey = testPhone, testAccount, "otp:"+testPhone
	var logs logBuffer
	logs.logger().Info("evaluating", "input", in, "pointer", &in)
	encoded, err := json.Marshal(map[string]any{"input": in, "pointer": &in, "nested": struct{ In EvaluateInput }{in}})
	if err != nil {
		t.Fatal(err)
	}
	out := fmt.Sprintf("%v %+v %#v %s", in, in, &in, in) + logs.String() + string(encoded)
	assertNoLeaks(t, out)
	if strings.Contains(out, testIP) {
		t.Errorf("the IP address must not be printed: %s", out)
	}
	if !strings.Contains(out, "evt_1") || !strings.Contains(out, Redacted) || !strings.Contains(string(encoded), "t13d1516h2") {
		t.Errorf("other fields should stay visible: %s", out)
	}
}

func TestUnreadablePhoneNumbersAreReported(t *testing.T) {
	f := newFixture(t, allow, func(c *Config) { c.DefaultCountryISO = "US" })
	for range 3 {
		f.EvaluateOTPSend(context.Background(), EvaluateInput{IP: testIP, Phone: "555-0100"})
	}
	f.EvaluateOTPSend(context.Background(), EvaluateInput{IP: testIP, Phone: " "})
	if n := f.logs.count(slog.LevelWarn, "phone number could not be normalized"); n != 1 {
		t.Errorf("%d records, want one per interval: %s", n, f.logs)
	}
	f.clock.Advance(rateLimitInterval)
	f.EvaluateOTPSend(context.Background(), EvaluateInput{IP: testIP, Phone: "555-0100"})
	if n := f.logs.count(slog.LevelWarn, `"suppressed":2`); n != 1 {
		t.Errorf("the next record must count the suppressed ones: %s", f.logs)
	}
	assertNoLeaks(t, f.logs.String())
	if strings.Contains(f.logs.String(), "5550100") {
		t.Errorf("the number is logged: %s", f.logs)
	}
}

func TestEvaluateRedactsIPFromProblemAndTransportErrors(t *testing.T) {
	for _, tc := range []struct {
		name      string
		rawIP     string
		canonical string
		echo      string
	}{
		{"IPv4 problem", "203.0.113.42", "203.0.113.42", "203.0.113.42"},
		{"IPv6 uppercase problem", "2001:0DB8::0001", "2001:db8::1", "2001:DB8::1"},
		{"IPv6 raw problem", "2001:0DB8::0001", "2001:db8::1", "2001:0DB8::0001"},
		{"IPv4-mapped problem", "::ffff:198.51.100.10", "198.51.100.10", "::ffff:198.51.100.10"},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newFixture(t, reply(422, fmt.Sprintf(`{"title":"rejected ip %s","status":422}`, tc.echo)), nil)
			d := f.EvaluateOTPSend(context.Background(), EvaluateInput{IP: tc.rawIP})
			if !d.FailOpen || d.FailOpenReason != "http_422" {
				t.Fatalf("decision = %+v", d)
			}
			combined := d.Err.Error() + f.logs.String()
			for _, forbidden := range []string{tc.echo, tc.canonical, tc.rawIP} {
				if strings.Contains(strings.ToLower(combined), strings.ToLower(forbidden)) {
					t.Errorf("leaked %q in %s", forbidden, combined)
				}
			}
			if !strings.Contains(d.Err.Error(), Redacted) {
				t.Errorf("expected %s in %s", Redacted, d.Err.Error())
			}
		})
	}

	t.Run("RoundTripper quotes IP and formatted phone", func(t *testing.T) {
		rt := roundTripper(func(*http.Request) (*http.Response, error) {
			return nil, errors.New("proxy error for 2001:DB8::1 phone +62 812-0000-0123 token arg_live_12345678")
		})
		f := newFixture(t, allow, nil, WithHTTPClient(&http.Client{Transport: rt}))
		d := f.EvaluateOTPSend(context.Background(), EvaluateInput{IP: "2001:db8::1"})
		if !d.FailOpen || d.FailOpenReason != ReasonTransportError {
			t.Fatalf("decision = %+v", d)
		}
		combined := d.Err.Error() + f.logs.String()
		for _, forbidden := range []string{"2001:db8::1", "812-0000-0123", "arg_live_12345678"} {
			if strings.Contains(strings.ToLower(combined), strings.ToLower(forbidden)) {
				t.Errorf("leaked %q in %s", forbidden, combined)
			}
		}
	})
}
