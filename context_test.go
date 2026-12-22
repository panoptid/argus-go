package argus

import (
	"bytes"
	"context"
	"encoding/json"
	"io"
	"log/slog"
	"net/http"
	"net/http/httptest"
	"os"
	"path/filepath"
	"testing"
)

type contextCasesFile struct {
	SchemaVersion int `json:"schema_version"`
	ValidPairs    []struct {
		Key   string `json:"key"`
		Value string `json:"value"`
	} `json:"valid_pairs"`
	HardWireErrors []struct {
		Name  string `json:"name"`
		Key   string `json:"key"`
		Value string `json:"value"`
		Code  string `json:"code"`
	} `json:"hard_wire_errors"`
	SoftScrubRejected []struct {
		Name   string `json:"name"`
		Key    string `json:"key"`
		Value  string `json:"value"`
		Reason string `json:"reason"`
	} `json:"soft_scrub_rejected"`
	SDKNormalizationCases []struct {
		Name     string            `json:"name"`
		Input    map[string]string `json:"input"`
		Expected map[string]string `json:"expected"`
		Dropped  int               `json:"dropped"`
	} `json:"sdk_normalization_cases"`
}

func TestContextSharedVectors(t *testing.T) {
	raw, err := os.ReadFile(filepath.Join("testdata", "context_cases.json"))
	if err != nil {
		t.Fatal(err)
	}
	var doc contextCasesFile
	if err := json.Unmarshal(raw, &doc); err != nil {
		t.Fatal(err)
	}
	if doc.SchemaVersion != 1 {
		t.Fatalf("unexpected schema_version %d", doc.SchemaVersion)
	}

	for _, tc := range doc.ValidPairs {
		got, dropped := sanitizeContext(map[string]string{tc.Key: tc.Value})
		if dropped != 0 || got[tc.Key] != tc.Value || len(got) != 1 {
			t.Errorf("valid %s=%s: got=%v dropped=%d", tc.Key, tc.Value, got, dropped)
		}
	}
	for _, tc := range doc.HardWireErrors {
		if isValidContextKey(tc.Key) && isValidContextValue(tc.Value) {
			t.Errorf("hard %s: expected raw wire validator to reject %q=%q", tc.Name, tc.Key, tc.Value)
		}
	}
	for _, tc := range doc.SoftScrubRejected {
		got, dropped := sanitizeContext(map[string]string{tc.Key: tc.Value, "brand": "acme"})
		if dropped != 1 || len(got) != 1 || got["brand"] != "acme" {
			t.Errorf("soft %s: expected only brand=acme, got=%v dropped=%d", tc.Name, got, dropped)
		}
	}
	for _, tc := range doc.SDKNormalizationCases {
		got, dropped := sanitizeContext(tc.Input)
		if dropped != tc.Dropped {
			t.Errorf("sdk %s: dropped=%d want=%d", tc.Name, dropped, tc.Dropped)
		}
		if (got == nil) != (tc.Expected == nil) || len(got) != len(tc.Expected) {
			t.Errorf("sdk %s: got=%v want=%v", tc.Name, got, tc.Expected)
			continue
		}
		for k, v := range tc.Expected {
			if got[k] != v {
				t.Errorf("sdk %s key %s: got=%q want=%q", tc.Name, k, got[k], v)
			}
		}
	}
}

func TestContextWireMaskingAndNoKeyLeak(t *testing.T) {
	var logBuf bytes.Buffer
	var gotBody map[string]any
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		b, _ := io.ReadAll(r.Body)
		_ = json.Unmarshal(b, &gotBody)
		w.Header().Set("Content-Type", "application/json")
		_, _ = io.WriteString(w, `{"decision_id":"019400d6-5c00-7000-8000-000000000001","decision":"allow"}`)
	}))
	defer srv.Close()

	client, err := New(Config{
		BaseURL:    srv.URL,
		APIKey:     "test-key",
		HMACSecret: "test-secret",
	}, WithLogger(slog.New(slog.NewJSONHandler(&logBuf, nil))))
	if err != nil {
		t.Fatal(err)
	}

	callerCtx := map[string]string{
		"Brand":            "Acme",
		"super_secret_key": "arg_live_12345678",
	}
	in := EvaluateInput{
		IP:      "203.0.113.10",
		Context: callerCtx,
	}

	// Formatting / JSON encoding must mask context values without mutating caller's map.
	maskedStr := in.String()
	if bytes.Contains([]byte(maskedStr), []byte("Acme")) || bytes.Contains([]byte(maskedStr), []byte("arg_live_12345678")) {
		t.Fatalf("masked String leaked context value: %s", maskedStr)
	}
	if callerCtx["Brand"] != "Acme" {
		t.Fatalf("masked() mutated caller's map: %v", callerCtx)
	}

	dec := client.EvaluateOTPSend(context.Background(), in)
	if dec.FailOpen {
		t.Fatalf("unexpected fail-open: %+v", dec)
	}
	attrs, ok := gotBody["attributes"].(map[string]any)
	if !ok {
		t.Fatalf("missing attributes: %+v", gotBody)
	}
	ctxObj, ok := attrs["context"].(map[string]any)
	if !ok || len(ctxObj) != 1 || ctxObj["brand"] != "acme" {
		t.Fatalf("unexpected attributes.context: %+v", attrs)
	}
	if bytes.Contains(logBuf.Bytes(), []byte("super_secret_key")) || bytes.Contains(logBuf.Bytes(), []byte("arg_live_12345678")) {
		t.Fatalf("warning log leaked rejected context key or value: %s", logBuf.String())
	}

	// When every entry is dropped and no other attribute is set, attributes is omitted completely.
	gotBody = nil
	_ = client.EvaluateOTPSend(context.Background(), EvaluateInput{
		IP:      "203.0.113.10",
		Context: map[string]string{"sms_code": "482910"},
	})
	if _, hasAttrs := gotBody["attributes"]; hasAttrs {
		t.Fatalf("expected attributes to be omitted when context is empty after scrubbing: %+v", gotBody)
	}
}
