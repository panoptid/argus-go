package argus

import (
	"encoding/json"
	"os"
	"strings"
	"testing"
)

// Every phone number in this file is synthetic.
func TestDefaultPhoneNormalizer(t *testing.T) {
	for _, tc := range []struct{ name, raw, country, want string }{
		{"E.164", "+6281200000123", "", "+6281200000123"},
		{"punctuation", "+62 812-0000-0123", "", "+6281200000123"},
		{"dots", "+62.812.0000.0123", "", "+6281200000123"},
		{"international ignores the country", "+6281200000123", "RU", "+6281200000123"},
		{"00 prefix", "0062 812 0000 0123", "", "+6281200000123"},
		{"00 prefix ignores the country", "0062 812 0000 0123", "RU", "+6281200000123"},
		{"bracketed trunk zero", "+44 (0) 7700 900123", "", "+447700900123"},
		{"digits only are international", "6281200000123", "", "+6281200000123"},
		{"NANP", "+1 (202) 555-0100", "", "+12025550100"},

		{"RU trunk 8", "8 (900) 000-01-23", "RU", "+79000000123"},
		{"KZ trunk 8", "8 700 000 01 23", "KZ", "+77000000123"},
		{"lower-case country", "8 (900) 000-01-23", "ru", "+79000000123"},
		{"8 without a country is left alone", "89000000123", "", "+89000000123"},
		{"8 with another country is not guessed", "89000000123", "VN", ""},
		{"Vietnam is not rewritten to +7", "84912345678", "", "+84912345678"},
		{"Cambodia is not rewritten to +7", "85512345678", "KH", "+85512345678"},
		{"China is not rewritten to +7", "8613800000123", "CN", "+8613800000123"},
		{"RU, ten digits are national without trunk prefix", "8900000012", "RU", "+78900000012"},
		{"RU, already international", "79000000123", "RU", "+79000000123"},
		{"RU, national number is not India", "916 123 45 67", "RU", "+79161234567"},
		{"KZ, national number without trunk prefix", "700 000 01 23", "KZ", "+77000000123"},
		{"RU, too short", "916 123 45", "RU", ""},
		{"RU, international of another country is not guessed", "6281200000123", "RU", ""},

		{"Indonesia", "0812-0000-0123", "ID", "+6281200000123"},
		{"Vietnam", "0912 345 678", "VN", "+84912345678"},
		{"Cambodia", "012 345 678", "KH", "+85512345678"},
		{"Philippines", "0917 123 4567", "PH", "+639171234567"},
		{"Bangladesh", "01712-345678", "BD", "+8801712345678"},
		{"Iran", "0912 000 0123", "IR", "+989120000123"},
		{"Nigeria", "0803 000 0123", "NG", "+2348030000123"},
		{"United Kingdom", "07700 900123", "GB", "+447700900123"},
		{"Belarus trunk 80", "8 029 000-01-23", "BY", "+375290000123"},
		{"national format needs a country", "08120000123", "", ""},
		{"US national number is not Egypt", "(202) 555-0100", "US", "+12025550100"},
		{"US with the country code", "1 202 555 0100", "US", "+12025550100"},
		{"US national number cannot start with 1", "1025550100", "US", ""},
		{"US national exchange cannot start with 1", "2021550100", "US", ""},
		{"US with calling code and invalid area code", "11025550100", "US", ""},
		{"US, too short", "202 555 010", "US", ""},
		{"Canada national number", "416 555 0100", "CA", "+14165550100"},
		{"NANP number of another NANP country", "1 416 555 0100", "US", "+14165550100"},
		{"India national number", "98765 43210", "IN", "+919876543210"},
		{"India national number starting with 91", "91234 56789", "IN", "+919123456789"},
		{"India with the country code", "91 98765 43210", "IN", "+919876543210"},
		{"Iran national number starting with 998", "9981234567", "IR", "+989981234567"},
		{"Turkey national number without trunk", "5320000123", "TR", "+905320000123"},
		{"Belarus national number without trunk", "29 000 01 23", "BY", "+375290000123"},
		{"Belarus with the country code", "375 29 000 01 23", "BY", "+375290000123"},
		{"Spain national number is not Australia", "612 345 678", "ES", "+34612345678"},
		{"Spain, wrong length", "6123 4567", "ES", ""},
		{"Indonesia with the country code", "62 812 0000 0123", "ID", "+6281200000123"},
		{"Indonesia without trunk prefix is not Japan", "812 0000 0123", "ID", ""},
		{"foreign number without plus is not guessed", "84912345678", "ID", ""},
		{"country with two calling codes (Ascension)", "2471234", "SH", "+2471234"},
		{"country with two calling codes (Saint Helena)", "2901234", "SH", "+2901234"},
		{"country unknown to the tables reads as international", "2025550100", "AQ", "+2025550100"},
		{"placeholder country ZZ reads as international", "2025550100", "ZZ", "+2025550100"},
		{"malformed country reads digits as international", "6281200000123", "IDN", "+6281200000123"},

		{"Persian digits", "\u06f0\u06f9\u06f1\u06f2 \u06f0\u06f0\u06f0 \u06f0\u06f1\u06f2\u06f3", "IR", "+989120000123"},
		{"Arabic digits", "+\u0662\u0660\u0661\u0660\u0660\u0660\u0660\u0660\u0661\u0662\u0663\u0664", "", "+201000001234"},
		{"Bengali digits", "\u09e6\u09e7\u09ed\u09e7\u09e8-\u09e9\u09ea\u09eb\u09ec\u09ed\u09ee", "BD", "+8801712345678"},
		{"Thai digits", "\u0e50\u0e58\u0e51 \u0e50\u0e50\u0e50 \u0e50\u0e51\u0e52\u0e53", "TH", "+66810000123"},
		{"Myanmar digits", "\u1040\u1049 \u1041\u1042\u1043\u1044 \u1045\u1046\u1047\u1048", "MM", "+95912345678"},
		{"Khmer digits", "\u17e0\u17e1\u17e2 \u17e3\u17e4\u17e5 \u17e6\u17e7\u17e8", "KH", "+85512345678"},
		{"Lao digits", "\u0ed0\u0ed2\u0ed0 \u0ed5\u0ed5\u0ed5\u0ed5 \u0ed0\u0ed1\u0ed2\u0ed3", "LA", "+8562055550123"},
		{"Devanagari digits", "\u0966\u096f\u096e\u096d\u096c\u096b \u096a\u0969\u0968\u0967\u0966", "IN", "+919876543210"},
		{"full-width digits", "\uff0b\uff11\uff12\uff10\uff12\uff15\uff15\uff15\uff10\uff11\uff10\uff10", "", "+12025550100"},

		{"empty", "", "", ""},
		{"blank", "  \t ", "RU", ""},
		{"letters", "not a phone", "RU", ""},
		{"too short", "+12345", "", ""},
		{"too long", "+1234567890123456", "", ""},
		{"zero after plus", "+0812000012", "", ""},
		{"plus only", "+", "", ""},
		{"double zero only", "00", "", ""},
		{"two pluses", "++6281200000123", "", ""},
		{"plus inside", "+62+81200000123", "", ""},
	} {
		t.Run(tc.name, func(t *testing.T) {
			got, ok := DefaultPhoneNormalizer{}.NormalizePhone(tc.raw, tc.country)
			if got != tc.want || ok != (tc.want != "") {
				t.Errorf("NormalizePhone(%q, %q) = %q, %v; want %q", tc.raw, tc.country, got, ok, tc.want)
			}
		})
	}
}

func FuzzDefaultPhoneNormalizer(f *testing.F) {
	for _, seed := range []string{"+62 812-0000-0123", "0812-0000-0123", "8 (900) 000-01-23", "\u06f0\u06f9\u06f1\u06f2", "+44 (0) 7700", "\xff+1"} {
		f.Add(seed, "ID")
	}
	f.Fuzz(func(t *testing.T, raw, country string) {
		e164, ok := DefaultPhoneNormalizer{}.NormalizePhone(raw, country)
		if ok != isE164(e164) {
			t.Fatalf("NormalizePhone(%q, %q) = %q, %v", raw, country, e164, ok)
		}
		if !ok {
			return
		}
		again, ok := DefaultPhoneNormalizer{}.NormalizePhone(e164, country)
		if !ok || again != e164 {
			t.Fatalf("not idempotent: %q became %q", e164, again)
		}
		for digits := -1; digits <= 20; digits++ {
			prefix, ok := SafePhonePrefix(e164, digits)
			if !ok || len(prefix)-1 > 7 || len(prefix)-1 < 2 || len(e164)-len(prefix) < 4 || !strings.HasPrefix(e164, prefix) {
				t.Fatalf("SafePhonePrefix(%q, %d) = %q, %v", e164, digits, prefix, ok)
			}
		}
	})
}

func TestSafePhonePrefix(t *testing.T) {
	for digits, want := range map[int]string{
		-3: "+62", 0: "+62", 2: "+62", 5: "+62812", 7: "+6281200", 8: "+6281200", 99: "+6281200",
	} {
		if got, ok := SafePhonePrefix("+6281200000123", digits); !ok || got != want {
			t.Errorf("SafePhonePrefix(%d) = %q, %v; want %q", digits, got, ok, want)
		}
	}
	// The last four digits are never sent, however short the number.
	for _, tc := range []struct {
		e164   string
		digits int
		want   string
	}{
		{"+6831234", 7, "+683"}, {"+6831234", 5, "+683"}, {"+6831234", 2, "+68"},
		{"+12345678", 7, "+1234"}, {"+1234567890", 7, "+123456"}, {"+12345678901", 7, "+1234567"},
		{"+12025550100", 99, "+1202555"},
	} {
		if got, ok := SafePhonePrefix(tc.e164, tc.digits); !ok || got != tc.want {
			t.Errorf("SafePhonePrefix(%q, %d) = %q, %v; want %q", tc.e164, tc.digits, got, ok, tc.want)
		}
	}
	for _, bad := range []string{"", "+", "6281200000123", "+0812000012", "+62812", "+62812000001234567"} {
		if got, ok := SafePhonePrefix(bad, 5); ok {
			t.Errorf("SafePhonePrefix(%q) = %q, want none", bad, got)
		}
	}
}

// TestCountryISOFromPhonePrefix verifies country resolution against the Argus API contract.
func TestCountryISOFromPhonePrefix(t *testing.T) {
	for prefix, want := range map[string]string{
		"+62812": "ID", "+35988": "BG", "+60123": "MY", "+99450": "AZ", "+99559": "GE", "+99290": "TJ",
		"+66812": "TH", "+37491": "AM", "+63917": "PH", "+51987": "PE", "+57300": "CO", "+54911": "AR",
		"+55119": "BR", "+88017": "BD", "+90532": "TR", "+84912": "VN", "+99655": "KG", "+27821": "ZA",
		"+37529": "BY", "+85512": "KH", "+85620": "LA", "+25571": "TZ", "+67855": "VU", "+99890": "UZ",
		"+95979": "MM", "+67077": "TL", "+98912": "IR", "+49151": "DE", "+33612": "FR", "+23480": "NG",
		"+38050": "UA", "+24712": "SH",
		// +7 is split between Kazakhstan and Russia.
		"+77086": "KZ", "+76012": "KZ", "+79165": "RU", "+74951": "RU",
		// +1 is split between some twenty-five countries.
		"+12125": "US", "+14155": "US", "+14165": "CA", "+16045": "CA", "+12575": "CA", "+13875": "CA",
		"+18515": "CA", "+18765": "JM", "+17875": "PR", "+18095": "DO", "+18295": "DO", "+18495": "DO",
		"+14": "", "+180": "", "+10125": "",
		// +44 covers the Crown Dependencies.
		"+44770": "GB", "+441481": "GG", "+447781": "GG", "+441534": "JE", "+447797": "JE",
		"+441624": "IM", "+447624": "IM",
		// Invalid or unassigned.
		"": "", "62812": "", "+62abc": "", "+7": "", "+99912": "",
	} {
		got, ok := CountryISOFromPhonePrefix(prefix)
		if got != want || ok != (want != "") {
			t.Errorf("CountryISOFromPhonePrefix(%q) = %q, %v; want %q", prefix, got, ok, want)
		}
	}
}

// TestCountryTablesAreComplete catches an accidental edit of the tables, which must
// stay aligned with the canonical dial_codes.json contract fixture. Update the sizes
// together with the tables.
func TestCountryTablesAreComplete(t *testing.T) {
	for name, tc := range map[string]struct {
		table      map[string]string
		size, keys int
	}{
		"e164TwoDigit":      {e164TwoDigit, 54, 2},
		"e164ThreeDigit":    {e164ThreeDigit, 161, 3},
		"ukCrownDependency": {ukCrownDependency, 11, 6},
		"nanpNonUS":         {nanpNonUS, 84, 4},
	} {
		if len(tc.table) != tc.size {
			t.Errorf("%s has %d entries, want %d", name, len(tc.table), tc.size)
		}
		for key, iso := range tc.table {
			if len(key) != tc.keys || !countryPattern.MatchString(iso) {
				t.Errorf("%s[%q] = %q is malformed", name, key, iso)
			}
		}
	}
}

// TestCallingCodes checks the table derived from the country tables.
func TestCallingCodes(t *testing.T) {
	for iso, want := range map[string]string{
		"RU": "7", "KZ": "7", "US": "1", "CA": "1", "JM": "1", "GB": "44", "GG": "44", "ID": "62", "KH": "855", "SH": "247,290",
	} {
		if got := strings.Join(callingCodes[iso], ","); got != want {
			t.Errorf("callingCodes[%s] = %s, want %s", iso, got, want)
		}
	}
	for code := range nationalLengths {
		if iso, ok := CountryISOFromPhonePrefix("+" + code + "2000"); !ok && code != "1" {
			t.Errorf("national length for the unknown calling code %s (%s)", code, iso)
		}
	}
}

type dialCodesFixture struct {
	SchemaVersion      int               `json:"schema_version"`
	NANPDefaultCountry string            `json:"nanp_default_country"`
	TwoDigit           map[string]string `json:"two_digit"`
	ThreeDigit         map[string]string `json:"three_digit"`
	UKCrownDependency  map[string]string `json:"uk_crown_dependency"`
	NANPNonUS          map[string]string `json:"nanp_non_us"`
}

// TestCountryTablesMatchDialCodesJSON verifies 100% table and resolution parity
// against the language-neutral dial_codes.json contract fixture when
// ARGUS_DIAL_CODES_JSON is set.
func TestCountryTablesMatchDialCodesJSON(t *testing.T) {
	path := strings.TrimSpace(os.Getenv("ARGUS_DIAL_CODES_JSON"))
	if path == "" {
		t.Skip("ARGUS_DIAL_CODES_JSON is not set")
	}
	raw, err := os.ReadFile(path)
	if err != nil {
		t.Fatalf("read ARGUS_DIAL_CODES_JSON: %v", err)
	}
	var fixture dialCodesFixture
	if err := json.Unmarshal(raw, &fixture); err != nil {
		t.Fatalf("decode ARGUS_DIAL_CODES_JSON: %v", err)
	}
	if fixture.SchemaVersion != 1 {
		t.Fatalf("unexpected schema_version %d, want 1", fixture.SchemaVersion)
	}
	if !countryPattern.MatchString(fixture.NANPDefaultCountry) {
		t.Fatalf("invalid nanp_default_country %q", fixture.NANPDefaultCountry)
	}

	assertPrefixTableEqual(t, "two_digit", e164TwoDigit, fixture.TwoDigit)
	assertPrefixTableEqual(t, "three_digit", e164ThreeDigit, fixture.ThreeDigit)
	assertPrefixTableEqual(t, "uk_crown_dependency", ukCrownDependency, fixture.UKCrownDependency)
	assertPrefixTableEqual(t, "nanp_non_us", nanpNonUS, fixture.NANPNonUS)

	checkedDefault := 0
	for _, prefix := range []string{"1202", "1212", "1415"} {
		if _, nonUS := fixture.NANPNonUS[prefix]; nonUS {
			continue
		}
		checkedDefault++
		got, ok := CountryISOFromPhonePrefix("+" + prefix)
		if !ok || got != fixture.NANPDefaultCountry {
			t.Errorf("CountryISOFromPhonePrefix(+%s) = %q, %v; want %q, true", prefix, got, ok, fixture.NANPDefaultCountry)
		}
	}
	if checkedDefault == 0 {
		t.Fatal("no default NANP prefix was available to check nanp_default_country")
	}
	for _, table := range []map[string]string{
		fixture.TwoDigit,
		fixture.ThreeDigit,
		fixture.UKCrownDependency,
		fixture.NANPNonUS,
	} {
		for prefix, want := range table {
			got, ok := CountryISOFromPhonePrefix("+" + prefix)
			if !ok || got != want {
				t.Errorf("CountryISOFromPhonePrefix(+%s) = %q, %v; want %q, true", prefix, got, ok, want)
			}
		}
	}
}

func assertPrefixTableEqual(t *testing.T, name string, got, want map[string]string) {
	t.Helper()
	if len(want) == 0 {
		t.Errorf("%s fixture table is empty", name)
		return
	}
	for k, wv := range want {
		if gv, ok := got[k]; !ok {
			t.Errorf("%s: missing key %q (want %q)", name, k, wv)
		} else if gv != wv {
			t.Errorf("%s[%q] = %q, want %q", name, k, gv, wv)
		}
	}
	for k, gv := range got {
		if _, ok := want[k]; !ok {
			t.Errorf("%s: unexpected extra key %q = %q", name, k, gv)
		}
	}
}
