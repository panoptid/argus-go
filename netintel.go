package argus

import (
	"context"
	"log/slog"
	"net/http"
	"net/url"
)

// NetIntel is what Argus knows about an IP address. A section is nil when its data
// set has no record for the address or is not available.
type NetIntel struct {
	IP      string           `json:"ip"`
	Geo     *NetIntelGeo     `json:"geo,omitempty"`
	Network *NetIntelNetwork `json:"network,omitempty"`
	NetType *NetIntelNetType `json:"net_type,omitempty"`
	// DegradedSignals names missing or stale data sets, for example "geo_stale". It
	// is "private_ip" for an address that is not publicly routable.
	DegradedSignals []string `json:"degraded_signals"`
}

// NetIntelGeo is the location of the address.
type NetIntelGeo struct {
	CountryISO string   `json:"country_iso,omitempty"`
	City       string   `json:"city,omitempty"`
	Latitude   *float64 `json:"latitude,omitempty"`
	Longitude  *float64 `json:"longitude,omitempty"`
}

// NetIntelNetwork is the autonomous system announcing the address. ASN 0 means the
// range is not routed on the public internet.
type NetIntelNetwork struct {
	ASN               uint32 `json:"asn"`
	Organization      string `json:"organization,omitempty"`
	RegisteredCountry string `json:"registered_country,omitempty"`
}

// NetIntelNetType classifies the network the address belongs to.
type NetIntelNetType struct {
	// Kind is hosting, residential, mobile, vpn, corp, edu or unknown.
	Kind          string `json:"kind"`
	IsTor         bool   `json:"is_tor"`
	IsCloud       bool   `json:"is_cloud"`
	CloudProvider string `json:"cloud_provider"`
	PeeringType   string `json:"peering_type"`
}

// NetIntel returns IP intelligence from GET /v1/netintel/{ip}. Private addresses are
// answered, with "private_ip" in DegradedSignals.
//
// The route has a circuit breaker of its own, separate from those of evaluations
// and outcome reports. Any error is an *[Error].
func (c *Client) NetIntel(ctx context.Context, ip string) (_ *NetIntel, err error) {
	const op = "netintel"
	if c.disabled() {
		return nil, newError(op, ReasonDisabled, ErrDisabled)
	}
	defer func() {
		if failure := c.recovered(ctx, op, recover()); failure != nil {
			err = failure
		}
	}()
	addr, ok := parseIP(ip)
	if !ok {
		return nil, newError(op, ReasonInvalidIP, ErrInvalidIP)
	}
	var out NetIntel
	if err := c.guarded(ctx, call{
		op:     op,
		method: http.MethodGet,
		// The address goes into the path verbatim. Argus does not decode the
		// segment, so a percent-encoded IPv6 colon would be rejected with 422.
		path:            "/v1/netintel/" + addr,
		timeout:         c.cfg.NetIntelTimeout,
		status:          http.StatusOK,
		out:             &out,
		valid:           func() bool { return out.IP != "" },
		sensitiveTokens: sensitiveIPTokens(addr, ip),
	}); err != nil {
		return nil, err
	}
	return &out, nil
}

// LookupResult is the public geolocation record of an address. Absent data is nil or
// empty.
type LookupResult struct {
	IP           string              `json:"ip"`
	Country      *LookupCountry      `json:"country,omitempty"`
	Continent    *LookupContinent    `json:"continent,omitempty"`
	City         *LookupCity         `json:"city,omitempty"`
	Subdivisions []LookupSubdivision `json:"subdivisions,omitempty"`
	Postal       *LookupPostal       `json:"postal,omitempty"`
	Location     *LookupLocation     `json:"location,omitempty"`
	Network      *LookupNetwork      `json:"network,omitempty"`
	// Extended is the full served record, present only with [WithExtended].
	Extended map[string]any `json:"extended,omitempty"`
}

// LookupCountry names a country.
type LookupCountry struct {
	ISOCode string `json:"iso_code"`
	Name    string `json:"name,omitempty"`
}

// LookupContinent names a continent.
type LookupContinent struct {
	Code string `json:"code"`
	Name string `json:"name,omitempty"`
}

// LookupCity names a city, always in English.
type LookupCity struct {
	Name string `json:"name"`
}

// LookupSubdivision names a region, always in English.
type LookupSubdivision struct {
	ISOCode string `json:"iso_code,omitempty"`
	Name    string `json:"name,omitempty"`
}

// LookupPostal is a postal code.
type LookupPostal struct {
	Code string `json:"code"`
}

// LookupLocation holds coordinates.
type LookupLocation struct {
	Latitude         float64 `json:"latitude"`
	Longitude        float64 `json:"longitude"`
	AccuracyRadiusKM int     `json:"accuracy_radius_km,omitempty"`
	TimeZone         string  `json:"time_zone,omitempty"`
}

// LookupNetwork is the autonomous system of the address. Routed is false when ASN is
// 0.
type LookupNetwork struct {
	ASN       uint32 `json:"asn"`
	ASName    string `json:"as_name,omitempty"`
	ASCountry string `json:"as_country,omitempty"`
	Routed    bool   `json:"routed"`
}

// LookupOption adjusts a [Client.Lookup] call.
type LookupOption func(url.Values)

// WithLocale sets the language of country and continent names: en (the default), de,
// es, fr, ja, pt-BR, ru or zh-CN.
func WithLocale(locale string) LookupOption {
	return func(query url.Values) { query.Set("locale", locale) }
}

// WithExtended also returns the full served record in LookupResult.Extended.
func WithExtended() LookupOption {
	return func(query url.Values) { query.Set("extended", "1") }
}

// Lookup returns the geolocation of a public address from GET /lookup/{ip}. The
// route is public: the API key is not sent. An unknown address is reported as
// [ErrNotFound], a private one as an *[Error] with StatusCode 400.
//
// Lookup is independent of the circuit breaker, in both directions.
func (c *Client) Lookup(ctx context.Context, ip string, opts ...LookupOption) (_ *LookupResult, err error) {
	const op = "lookup"
	if c.disabled() {
		return nil, newError(op, ReasonDisabled, ErrDisabled)
	}
	defer func() {
		if failure := c.recovered(ctx, op, recover()); failure != nil {
			err = failure
		}
	}()
	addr, ok := parseIP(ip)
	if !ok {
		return nil, newError(op, ReasonInvalidIP, ErrInvalidIP)
	}
	if ctx == nil {
		ctx = context.Background()
	}
	path := "/lookup/" + addr
	query := url.Values{}
	for _, opt := range opts {
		if opt != nil {
			opt(query)
		}
	}
	if len(query) > 0 {
		path += "?" + query.Encode()
	}

	var out LookupResult
	failure, _ := c.exchange(ctx, call{
		op:              op,
		method:          http.MethodGet,
		path:            path,
		timeout:         c.cfg.NetIntelTimeout,
		status:          http.StatusOK,
		out:             &out,
		valid:           func() bool { return out.IP != "" },
		sensitiveTokens: sensitiveIPTokens(addr, ip),
	})
	if failure != nil {
		if failure.StatusCode == http.StatusNotFound {
			failure.Err = ErrNotFound
		}
		c.log.log(ctx, slog.LevelDebug, "argus: lookup failed",
			slog.String("reason", string(failure.Reason)), slog.String("error", failure.detail))
		return nil, failure
	}
	return &out, nil
}
