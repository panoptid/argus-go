package argus

import (
	"context"
	"errors"
	"fmt"
	"net/http"
	"net/url"
	"reflect"
	"strings"
	"testing"
)

func ptr[T any](v T) *T { return &v }

func TestNetIntel(t *testing.T) {
	f := newFixture(t, reply(200, `{
		"ip": "203.0.113.42",
		"geo": {"country_iso": "DE", "city": "Falkenstein", "latitude": 50.47, "longitude": 0},
		"network": {"asn": 64500, "organization": "Example Networks", "registered_country": "DE"},
		"net_type": {"kind": "hosting", "is_tor": true, "is_cloud": true, "cloud_provider": "example", "peering_type": "NSP"},
		"degraded_signals": ["geo_stale"]
	}`), nil)
	got, err := f.NetIntel(context.Background(), " 203.0.113.42 ")
	if err != nil {
		t.Fatal(err)
	}
	want := &NetIntel{
		IP:              "203.0.113.42",
		Geo:             &NetIntelGeo{CountryISO: "DE", City: "Falkenstein", Latitude: ptr(50.47), Longitude: ptr(0.0)},
		Network:         &NetIntelNetwork{ASN: 64500, Organization: "Example Networks", RegisteredCountry: "DE"},
		NetType:         &NetIntelNetType{Kind: "hosting", IsTor: true, IsCloud: true, CloudProvider: "example", PeeringType: "NSP"},
		DegradedSignals: []string{"geo_stale"},
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got %+v, want %+v", got, want)
	}
	req := f.server.last(t)
	if req.Method != http.MethodGet || req.URI != "/v1/netintel/203.0.113.42" || req.Header.Get("Authorization") != "Bearer "+testAPIKey {
		t.Errorf("%s %s %v", req.Method, req.URI, req.Header)
	}
	if req.Header.Get("Content-Type") != "" || req.Body != "" {
		t.Errorf("a GET must not carry a body: %v %q", req.Header, req.Body)
	}
}

// TestIPv6GoesIntoThePathVerbatim matters because Argus reads the raw path segment:
// a percent-encoded colon is answered with 422.
func TestIPv6GoesIntoThePathVerbatim(t *testing.T) {
	f := newFixture(t, reply(200, `{"ip":"2001:db8::1","degraded_signals":[]}`), nil)
	if _, err := f.NetIntel(context.Background(), "2001:DB8::1"); err != nil {
		t.Fatal(err)
	}
	if got := f.server.last(t).URI; got != "/v1/netintel/2001:db8::1" {
		t.Errorf("request target = %s", got)
	}
	if _, err := f.Lookup(context.Background(), "2001:db8::1"); err != nil {
		t.Fatal(err)
	}
	if got := f.server.last(t).URI; got != "/lookup/2001:db8::1" {
		t.Errorf("request target = %s", got)
	}
}

func TestIPIsValidatedBeforeItReachesTheURL(t *testing.T) {
	f := newFixture(t, reply(200, `{"ip":"x"}`), nil)
	for _, ip := range []string{"", "fe80::1%eth0", "../../admin", "203.0.113.42/../x", "203.0.113.42?x=1", "example.com", "[2001:db8::1]"} {
		if got, err := f.NetIntel(context.Background(), ip); got != nil || !errors.Is(err, ErrInvalidIP) {
			t.Errorf("NetIntel(%q) = %v, %v", ip, got, err)
		}
		if got, err := f.Lookup(context.Background(), ip); got != nil || !errors.Is(err, ErrInvalidIP) {
			t.Errorf("Lookup(%q) = %v, %v", ip, got, err)
		}
	}
	if n := f.server.count(); n != 0 {
		t.Errorf("%d requests were sent", n)
	}
}

func TestNetIntelErrors(t *testing.T) {
	for _, tc := range []struct {
		handler http.HandlerFunc
		reason  Reason
	}{
		{reply(500, `{"title":"Internal Server Error"}`), "http_500"},
		{reply(401, ``), "http_401"},
		{reply(429, ``), ReasonRateLimited},
		{reply(200, `{}`), ReasonInvalidResponse},
		// net/http puts the URL, and with it the address, into transport errors.
		{func(http.ResponseWriter, *http.Request) { panic(http.ErrAbortHandler) }, ReasonTransportError},
	} {
		f := newFixture(t, tc.handler, nil)
		got, err := f.NetIntel(context.Background(), testIP)
		var failure *Error
		if got != nil || !errors.As(err, &failure) || failure.Reason != tc.reason || failure.Op != "netintel" {
			t.Errorf("%s: got %v, %v", tc.reason, got, err)
		}
		if strings.Contains(f.logs.String()+err.Error(), testIP) {
			t.Errorf("the address must not be logged: %s", f.logs)
		}
	}
}

func TestLookup(t *testing.T) {
	f := newFixture(t, reply(200, `{
		"ip": "198.51.100.10", "country": {"iso_code": "DE", "name": "Deutschland"}, "continent": {"code": "EU", "name": "Europa"},
		"city": {"name": "Berlin"}, "subdivisions": [{"iso_code": "BE", "name": "Land Berlin"}], "postal": {"code": "10115"},
		"location": {"latitude": 52.5, "longitude": 13.4, "accuracy_radius_km": 20, "time_zone": "Europe/Berlin"},
		"network": {"asn": 64500, "as_name": "EXAMPLE", "as_country": "DE", "routed": true},
		"extended": {"geoname_id": 1}
	}`), nil)
	got, err := f.Lookup(context.Background(), "198.51.100.10", WithLocale("pt-BR&x=1"), WithExtended(), nil)
	if err != nil {
		t.Fatal(err)
	}
	want := &LookupResult{
		IP: "198.51.100.10", Country: &LookupCountry{"DE", "Deutschland"}, Continent: &LookupContinent{"EU", "Europa"},
		City: &LookupCity{"Berlin"}, Subdivisions: []LookupSubdivision{{"BE", "Land Berlin"}}, Postal: &LookupPostal{"10115"},
		Location: &LookupLocation{52.5, 13.4, 20, "Europe/Berlin"}, Network: &LookupNetwork{64500, "EXAMPLE", "DE", true},
		Extended: map[string]any{"geoname_id": 1.0},
	}
	if !reflect.DeepEqual(got, want) {
		t.Errorf("got %+v, want %+v", got, want)
	}
	req := f.server.last(t)
	if req.URI != "/lookup/198.51.100.10?extended=1&locale=pt-BR%26x%3D1" {
		t.Errorf("request target = %s", req.URI)
	}
	if req.Header.Get("Authorization") != "" {
		t.Error("the API key must not be sent to the public route")
	}
	if req.Header.Get("Accept") != "application/json" {
		t.Errorf("Accept = %q", req.Header.Get("Accept"))
	}
}

func TestLookupErrorsAndBreaker(t *testing.T) {
	ctx := context.Background()
	f := newFixture(t, reply(404, `{"title":"Not Found","status":404}`), func(c *Config) { c.BreakerFailureThreshold = 1 })
	if _, err := f.Lookup(ctx, testIP); !errors.Is(err, ErrNotFound) {
		t.Errorf("unknown address: %v", err)
	}
	f.server.respond(reply(400, `{"type":"https://argus.example/problems/private-ip","title":"Private or reserved IP address","status":400}`))
	var failure *Error
	if _, err := f.Lookup(ctx, "10.0.0.1"); !errors.As(err, &failure) || failure.StatusCode != 400 || failure.Problem == nil ||
		!strings.HasSuffix(failure.Problem.Type, "/private-ip") {
		t.Errorf("private address: %v", err)
	}
	// An outage of the public geolocation database says nothing about evaluations.
	for _, status := range []int{503, 429, 401} {
		f.server.respond(reply(status, ``))
		if _, err := f.Lookup(ctx, testIP); err == nil {
			t.Errorf("status %d must be an error", status)
		}
	}
	f.server.respond(allow)
	f.expect(t, "", true)
	// And the other way round.
	f.server.respond(fail)
	f.evaluate()
	f.expect(t, ReasonBreakerOpen, false)
	f.server.respond(reply(200, `{"ip":"203.0.113.42"}`))
	if _, err := f.Lookup(ctx, testIP); err != nil {
		t.Errorf("Lookup while the breaker is open: %v", err)
	}
}

func TestNetIntelAndLookupRedactIPFromProblemAndTransportErrors(t *testing.T) {
	const leakedToken = "arg_live_secret123456"
	for _, tc := range []struct {
		name      string
		rawIP     string
		canonical string
		echoes    []string
	}{
		{
			name:      "IPv4",
			rawIP:     " 203.0.113.42 ",
			canonical: "203.0.113.42",
			echoes:    []string{"203.0.113.42"},
		},
		{
			name:      "IPv6 non-canonical and escaped",
			rawIP:     " 2001:0DB8::0001 ",
			canonical: "2001:db8::1",
			echoes:    []string{"2001:db8::1", "2001:DB8::1", "2001:0DB8::0001", url.QueryEscape("2001:db8::1"), strings.ToLower(url.QueryEscape("2001:db8::1"))},
		},
		{
			name:      "IPv4-mapped IPv6",
			rawIP:     "::ffff:198.51.100.10",
			canonical: "198.51.100.10",
			echoes:    []string{"::ffff:198.51.100.10", "198.51.100.10", url.QueryEscape("::ffff:198.51.100.10")},
		},
	} {
		t.Run(tc.name+"/problem title", func(t *testing.T) {
			for _, echo := range tc.echoes {
				body := fmt.Sprintf(`{"title":"denied /v1/netintel/%s using %s","status":422}`, echo, leakedToken)
				f := newFixture(t, reply(422, body), nil)

				_, err := f.NetIntel(context.Background(), tc.rawIP)
				if err == nil {
					t.Fatal("NetIntel expected error")
				}
				combined := err.Error() + f.logs.String()
				for _, forbidden := range append([]string{echo, tc.canonical, strings.TrimSpace(tc.rawIP), leakedToken}, tc.echoes...) {
					if strings.Contains(strings.ToLower(combined), strings.ToLower(forbidden)) {
						t.Errorf("NetIntel leaked %q in %s", forbidden, combined)
					}
				}
				if !strings.Contains(err.Error(), Redacted) {
					t.Errorf("NetIntel error should contain %s: %s", Redacted, err.Error())
				}

				_, err = f.Lookup(context.Background(), tc.rawIP)
				if err == nil {
					t.Fatal("Lookup expected error")
				}
				combined = err.Error() + f.logs.String()
				for _, forbidden := range append([]string{echo, tc.canonical, strings.TrimSpace(tc.rawIP), leakedToken}, tc.echoes...) {
					if strings.Contains(strings.ToLower(combined), strings.ToLower(forbidden)) {
						t.Errorf("Lookup leaked %q in %s", forbidden, combined)
					}
				}
			}
		})

		t.Run(tc.name+"/RoundTripper error", func(t *testing.T) {
			for _, echo := range tc.echoes {
				rt := roundTripper(func(*http.Request) (*http.Response, error) {
					return nil, fmt.Errorf("upstream proxy refused GET /v1/netintel/%s key=%s", echo, leakedToken)
				})
				f := newFixture(t, allow, nil, WithHTTPClient(&http.Client{Transport: rt}))

				_, err := f.NetIntel(context.Background(), tc.rawIP)
				if err == nil {
					t.Fatal("NetIntel expected transport error")
				}
				combined := err.Error() + f.logs.String()
				for _, forbidden := range []string{echo, tc.canonical, strings.TrimSpace(tc.rawIP), leakedToken} {
					if strings.Contains(strings.ToLower(combined), strings.ToLower(forbidden)) {
						t.Errorf("NetIntel transport error leaked %q in %s", forbidden, combined)
					}
				}

				_, err = f.Lookup(context.Background(), tc.rawIP)
				if err == nil {
					t.Fatal("Lookup expected transport error")
				}
				combined = err.Error() + f.logs.String()
				for _, forbidden := range []string{echo, tc.canonical, strings.TrimSpace(tc.rawIP), leakedToken} {
					if strings.Contains(strings.ToLower(combined), strings.ToLower(forbidden)) {
						t.Errorf("Lookup transport error leaked %q in %s", forbidden, combined)
					}
				}
			}
		})
	}
}
