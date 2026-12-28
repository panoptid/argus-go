package argus

import (
	"go/ast"
	"go/parser"
	"go/token"
	"slices"
	"strconv"
	"testing"
)

// TestCanonicalFailOpenReasons locks the exported Reason constants to the exact
// cross-SDK canonical set shared by argus-go, argus-ts, argus-php and argus-dotnet.
func TestCanonicalFailOpenReasons(t *testing.T) {
	gotConstants := map[string]Reason{
		"ReasonDisabled":          ReasonDisabled,
		"ReasonInvalidIP":         ReasonInvalidIP,
		"ReasonInvalidEventType":  ReasonInvalidEventType,
		"ReasonMissingDecisionID": ReasonMissingDecisionID,
		"ReasonInvalidDecisionID": ReasonInvalidDecisionID,
		"ReasonBreakerOpen":       ReasonBreakerOpen,
		"ReasonCanceled":          ReasonCanceled,
		"ReasonTransportError":    ReasonTransportError,
		"ReasonRateLimited":       ReasonRateLimited,
		"ReasonInvalidResponse":   ReasonInvalidResponse,
		"ReasonInternalError":     ReasonInternalError,
	}
	wantCanonical := map[string]string{
		"ReasonDisabled":          "disabled",
		"ReasonInvalidIP":         "invalid_ip",
		"ReasonInvalidEventType":  "invalid_event_type",
		"ReasonMissingDecisionID": "missing_decision_id",
		"ReasonInvalidDecisionID": "invalid_decision_id",
		"ReasonBreakerOpen":       "breaker_open",
		"ReasonCanceled":          "canceled",
		"ReasonTransportError":    "transport_error",
		"ReasonRateLimited":       "rate_limited",
		"ReasonInvalidResponse":   "invalid_response",
		"ReasonInternalError":     "internal_error",
	}

	for name, want := range wantCanonical {
		got, ok := gotConstants[name]
		if !ok {
			t.Errorf("missing constant %s in test table", name)
			continue
		}
		if string(got) != want {
			t.Errorf("%s = %q, want %q", name, got, want)
		}
	}

	// Parse errors.go to ensure no extra or missing Reason constants exist.
	fset := token.NewFileSet()
	file, err := parser.ParseFile(fset, "errors.go", nil, 0)
	if err != nil {
		t.Fatalf("parse errors.go: %v", err)
	}
	declared := make(map[string]string)
	for _, decl := range file.Decls {
		gen, ok := decl.(*ast.GenDecl)
		if !ok || gen.Tok != token.CONST {
			continue
		}
		var currentType string
		for _, spec := range gen.Specs {
			vs, ok := spec.(*ast.ValueSpec)
			if !ok {
				continue
			}
			if vs.Type != nil {
				if ident, ok := vs.Type.(*ast.Ident); ok {
					currentType = ident.Name
				} else {
					currentType = ""
				}
			}
			if currentType != "Reason" {
				continue
			}
			for i, name := range vs.Names {
				if i >= len(vs.Values) {
					continue
				}
				lit, ok := vs.Values[i].(*ast.BasicLit)
				if !ok || lit.Kind != token.STRING {
					t.Errorf("Reason constant %s is not a string literal", name.Name)
					continue
				}
				val, err := strconv.Unquote(lit.Value)
				if err != nil {
					t.Errorf("unquote %s: %v", name.Name, err)
					continue
				}
				declared[name.Name] = val
			}
		}
	}

	var gotValues, wantValues []string
	for name, val := range declared {
		gotValues = append(gotValues, val)
		if want, ok := wantCanonical[name]; !ok {
			t.Errorf("unexpected Reason constant %s = %q in errors.go", name, val)
		} else if val != want {
			t.Errorf("errors.go declares %s = %q, want %q", name, val, want)
		}
	}
	for name, want := range wantCanonical {
		wantValues = append(wantValues, want)
		if _, ok := declared[name]; !ok {
			t.Errorf("errors.go is missing canonical Reason constant %s = %q", name, want)
		}
	}
	slices.Sort(gotValues)
	slices.Sort(wantValues)
	if !slices.Equal(gotValues, wantValues) {
		t.Errorf("canonical Reason values = %v, want %v", gotValues, wantValues)
	}

	// Verify HTTP status fallback follows canonical "http_<status>" format,
	// while 429 maps to ReasonRateLimited.
	for _, tc := range []struct {
		status int
		want   Reason
	}{
		{503, "http_503"},
		{422, "http_422"},
		{429, ReasonRateLimited},
	} {
		f := newFixture(t, reply(tc.status, ""), nil)
		if d := f.evaluate(); !d.FailOpen || d.FailOpenReason != tc.want {
			t.Errorf("HTTP %d: fail_open=%v reason=%q, want %q", tc.status, d.FailOpen, d.FailOpenReason, tc.want)
		}
	}
}
