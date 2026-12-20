package argus

import (
	"regexp"
	"strings"
)

const (
	minPhonePrefixDigits = 2
	// maxPhonePrefixDigits is a hard privacy limit: Argus rejects a phone_prefix
	// of eight or more digits as personal data (422 pii_rejected).
	maxPhonePrefixDigits = 7
)

// PhoneNormalizer turns user input into a strict E.164 phone number.
// Implementations must be safe for concurrent use.
type PhoneNormalizer interface {
	// NormalizePhone returns raw as "+" followed by 7 to 15 digits, or false when
	// that is not possible. defaultCountryISO is the upper-case ISO 3166-1 alpha-2
	// country of numbers in national format, or empty when it is not known.
	NormalizePhone(raw, defaultCountryISO string) (e164 string, ok bool)
}

// DefaultPhoneNormalizer is the built-in [PhoneNormalizer]. It needs no numbering
// metadata and understands what people actually type:
//
//   - digits of Arabic, Persian, Devanagari, Bengali, Thai, Lao, Myanmar, Khmer
//     and full-width keyboards;
//   - "+", the "00" international prefix and the "(0)" trunk marker;
//   - national formats, for a default country with a simple trunk prefix.
//
// Digits without "+" that match no national rule are read as an international
// number. For complete numbering-plan validation implement [PhoneNormalizer] on
// top of a phone number library.
type DefaultPhoneNormalizer struct{}

var _ PhoneNormalizer = DefaultPhoneNormalizer{}

var (
	e164Pattern          = regexp.MustCompile(`^\+[1-9][0-9]{6,14}$`)
	phonePrefixPattern   = regexp.MustCompile(`^\+[1-9][0-9]{1,6}$`)
	internationalPattern = regexp.MustCompile(`^[^0-9+]*(?:\+|00)`)
	trunkMarkerPattern   = regexp.MustCompile(`\([\s\v]*0[\s\v]*\)`)
)

// NormalizePhone implements [PhoneNormalizer].
func (DefaultPhoneNormalizer) NormalizePhone(raw, defaultCountryISO string) (string, bool) {
	value := strings.Map(asciiDigit, raw)
	if internationalPattern.MatchString(value) {
		// "+44 (0) 20 ...": the bracketed zero is a national trunk marker.
		value = trunkMarkerPattern.ReplaceAllString(value, "")
	}

	digits := strings.Map(func(r rune) rune {
		if r == '+' || ('0' <= r && r <= '9') {
			return r
		}
		return -1
	}, value)

	var candidate string
	if strings.HasPrefix(digits, "+") {
		candidate = digits
	} else if rest, ok := strings.CutPrefix(digits, "00"); ok {
		candidate = "+" + rest
	} else if e164, ok := applyTrunkRule(digits, defaultCountryISO); ok {
		candidate = e164
	} else {
		candidate = "+" + digits
	}
	if !isE164(candidate) {
		return "", false
	}
	return candidate, true
}

func isE164(s string) bool { return e164Pattern.MatchString(s) }

// trunkRule rewrites a national number: the trunk prefix is replaced by the
// country calling code. A non-zero length is the exact number of digits that must
// follow the trunk prefix.
type trunkRule struct {
	trunk, code string
	length      int
}

// trunkRules lists countries whose national format starts with a simple trunk
// prefix. The "8" rule is limited to RU and KZ and to exactly ten digits, because
// many international numbers written without "+" also start with 8 (Vietnam 84,
// Cambodia 855, China 86).
var trunkRules = map[string]trunkRule{
	"RU": {"8", "7", 10}, "KZ": {"8", "7", 10},
	"BY": {"80", "375", 9},

	// South-East and East Asia, Oceania.
	"ID": {"0", "62", 0}, "MY": {"0", "60", 0}, "PH": {"0", "63", 0}, "TH": {"0", "66", 0},
	"VN": {"0", "84", 0}, "KH": {"0", "855", 0}, "LA": {"0", "856", 0}, "MM": {"0", "95", 0},
	"JP": {"0", "81", 0}, "KR": {"0", "82", 0}, "CN": {"0", "86", 0}, "TW": {"0", "886", 0},
	"AU": {"0", "61", 0}, "NZ": {"0", "64", 0},

	// South Asia.
	"BD": {"0", "880", 0}, "IN": {"0", "91", 0}, "PK": {"0", "92", 0}, "LK": {"0", "94", 0},
	"NP": {"0", "977", 0}, "AF": {"0", "93", 0},

	// Middle East, Caucasus and Central Asia.
	"IR": {"0", "98", 0}, "TR": {"0", "90", 0}, "IQ": {"0", "964", 0}, "SA": {"0", "966", 0},
	"AE": {"0", "971", 0}, "IL": {"0", "972", 0}, "JO": {"0", "962", 0}, "AZ": {"0", "994", 0},
	"GE": {"0", "995", 0}, "AM": {"0", "374", 0}, "KG": {"0", "996", 0},

	// Africa.
	"EG": {"0", "20", 0}, "MA": {"0", "212", 0}, "DZ": {"0", "213", 0}, "ZA": {"0", "27", 0},
	"NG": {"0", "234", 0}, "KE": {"0", "254", 0}, "TZ": {"0", "255", 0}, "UG": {"0", "256", 0},
	"GH": {"0", "233", 0}, "ET": {"0", "251", 0}, "RW": {"0", "250", 0},

	// Europe.
	"GB": {"0", "44", 0}, "DE": {"0", "49", 0}, "FR": {"0", "33", 0}, "NL": {"0", "31", 0},
	"BE": {"0", "32", 0}, "AT": {"0", "43", 0}, "CH": {"0", "41", 0}, "SE": {"0", "46", 0},
	"FI": {"0", "358", 0}, "IE": {"0", "353", 0}, "RO": {"0", "40", 0}, "BG": {"0", "359", 0},
	"RS": {"0", "381", 0}, "HR": {"0", "385", 0}, "SI": {"0", "386", 0}, "SK": {"0", "421", 0},
	"UA": {"0", "380", 0}, "MD": {"0", "373", 0},

	// Latin America.
	"VE": {"0", "58", 0}, "PE": {"0", "51", 0},
}

func applyTrunkRule(digits, countryISO string) (string, bool) {
	iso, _ := parseCountryISO(countryISO)
	rule, ok := trunkRules[iso]
	if !ok {
		return "", false
	}
	national, ok := strings.CutPrefix(digits, rule.trunk)
	if !ok || national == "" || (rule.length > 0 && len(national) != rule.length) {
		return "", false
	}
	return "+" + rule.code + national, true
}

// digitBlocks holds the zero of each supported block of ten decimal digits.
var digitBlocks = [...]rune{
	0x0660, // Arabic-Indic
	0x06F0, // Extended Arabic-Indic (Persian, Urdu)
	0x0966, // Devanagari
	0x09E6, // Bengali
	0x0E50, // Thai
	0x0ED0, // Lao
	0x1040, // Myanmar
	0x17E0, // Khmer
	0xFF10, // Full-width
}

// asciiDigit maps a supported non-ASCII digit, or a full-width plus, to ASCII.
func asciiDigit(r rune) rune {
	if r < 0x80 {
		return r
	}
	if r == 0xFF0B {
		return '+'
	}
	for _, zero := range digitBlocks {
		if zero <= r && r <= zero+9 {
			return '0' + r - zero
		}
	}
	return r
}

// SafePhonePrefix returns "+" and the first digits of an E.164 number, the only
// part of a phone number that is ever sent to Argus in clear. digits is clamped to
// 2..7, the range Argus accepts. It returns false when e164 is not strict E.164.
func SafePhonePrefix(e164 string, digits int) (string, bool) {
	if !isE164(e164) {
		return "", false
	}
	prefix := e164[:1+min(clampPrefixDigits(digits), len(e164)-1)]
	return prefix, phonePrefixPattern.MatchString(prefix)
}

func clampPrefixDigits(digits int) int {
	return min(max(digits, minPhonePrefixDigits), maxPhonePrefixDigits)
}
