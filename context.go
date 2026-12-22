package argus

import (
	"slices"
	"strconv"
	"strings"
)

const (
	maxContextEntries    = 16
	minContextKeyBytes   = 2
	maxContextKeyBytes   = 32
	minContextValueBytes = 1
	maxContextValueBytes = 64
)

var exactSensitiveContextKeys = map[string]struct{}{
	"ip":            {},
	"ip_address":    {},
	"ipaddress":     {},
	"client_ip":     {},
	"clientip":      {},
	"remote_ip":     {},
	"remoteip":      {},
	"user_ip":       {},
	"userip":        {},
	"sid":           {},
	"card_number":   {},
	"cardnumber":    {},
	"session":       {},
	"session_id":    {},
	"sessionid":     {},
	"phone_hash":    {},
	"phonehash":     {},
	"phonenumber":   {},
	"account_hash":  {},
	"accounthash":   {},
	"device_hash":   {},
	"devicehash":    {},
	"emailaddress":  {},
	"auth_code":     {},
	"authcode":      {},
	"smscode":       {},
	"otpcode":       {},
	"first_name":    {},
	"firstname":     {},
	"last_name":     {},
	"lastname":      {},
	"full_name":     {},
	"fullname":      {},
	"middle_name":   {},
	"middlename":    {},
	"user_id":       {},
	"userid":        {},
	"account_id":    {},
	"accountid":     {},
	"device_id":     {},
	"deviceid":      {},
	"customer_id":   {},
	"customerid":    {},
	"client_id":     {},
	"clientid":      {},
	"member_id":     {},
	"memberid":      {},
	"api_key":       {},
	"apikey":        {},
	"access_token":  {},
	"accesstoken":   {},
	"refresh_token": {},
	"refreshtoken":  {},
	"id_token":      {},
	"idtoken":       {},
	"auth_token":    {},
	"authtoken":     {},
	"bearer_token":  {},
	"bearertoken":   {},
	"csrf_token":    {},
	"csrftoken":     {},
}

var strongSensitiveKeyStems = map[string]struct{}{
	"phone":         {},
	"msisdn":        {},
	"email":         {},
	"mail":          {},
	"password":      {},
	"passwd":        {},
	"pwd":           {},
	"secret":        {},
	"token":         {},
	"jwt":           {},
	"authorization": {},
	"cookie":        {},
	"otp":           {},
	"code":          {},
	"pin":           {},
	"pan":           {},
	"inn":           {},
	"card":          {},
	"cvv":           {},
	"cvc":           {},
	"ssn":           {},
	"passport":      {},
	"username":      {},
	"login":         {},
	"address":       {},
	"dob":           {},
	"iban":          {},
	"iin":           {},
	"nik":           {},
	"snils":         {},
	"imei":          {},
	"imsi":          {},
	"iccid":         {},
}

var metadataContextKeySuffixes = map[string]struct{}{
	"type":     {},
	"status":   {},
	"verified": {},
	"kind":     {},
	"mode":     {},
	"method":   {},
	"channel":  {},
	"count":    {},
	"tier":     {},
	"level":    {},
	"enabled":  {},
	"present":  {},
	"required": {},
	"policy":   {},
	"provider": {},
	"source":   {},
	"format":   {},
	"version":  {},
}

var exactSecretContextValuePrefixes = []string{
	"sk_live_",
	"sk_test_",
	"sk_proj_",
	"pk_live_",
	"pk_test_",
	"rk_live_",
	"rk_test_",
	"ghp_",
	"gho_",
	"ghu_",
	"ghs_",
	"ghr_",
	"github_pat_",
	"glpat-",
	"xoxb-",
	"xoxp-",
	"xoxa-",
	"xoxr-",
	"xoxs-",
	"xoxe-",
}

// sanitizeContext applies the canonical cross-SDK normalization and filtering
// algorithm: sort raw keys in byte order, ASCII-trim and ASCII-lowercase keys
// and values, drop invalid/sensitive/PII entries without reserving keys or
// consuming quota slots, resolve case collisions in favor of the earliest valid
// sorted raw key, and keep at most 16 pairs (returning nil when empty).
func sanitizeContext(raw map[string]string) (clean map[string]string, dropped int) {
	if len(raw) == 0 {
		return nil, 0
	}
	rawKeys := make([]string, 0, len(raw))
	for k := range raw {
		rawKeys = append(rawKeys, k)
	}
	slices.Sort(rawKeys)

	for _, rawK := range rawKeys {
		k := asciiLower(asciiTrim(rawK))
		v := asciiLower(asciiTrim(raw[rawK]))
		if !isValidContextKey(k) || !isValidContextValue(v) {
			dropped++
			continue
		}
		if _, exists := clean[k]; exists {
			dropped++
			continue
		}
		if len(clean) >= maxContextEntries {
			dropped++
			continue
		}
		if clean == nil {
			clean = make(map[string]string, min(len(rawKeys), maxContextEntries))
		}
		clean[k] = v
	}
	return clean, dropped
}

func isValidContextKey(k string) bool {
	return isValidContextKeySyntax(k) && !isSensitiveContextKey(k)
}

func isValidContextValue(v string) bool {
	return isValidContextValueSyntax(v) && !isUnambiguousRawPII(v) && !isPIIOrSecretContextValue(v)
}

func isValidContextKeySyntax(k string) bool {
	if len(k) < minContextKeyBytes || len(k) > maxContextKeyBytes {
		return false
	}
	if k[0] < 'a' || k[0] > 'z' {
		return false
	}
	for i := 1; i < len(k); i++ {
		c := k[i]
		isLower := c >= 'a' && c <= 'z'
		isDigit := c >= '0' && c <= '9'
		if !isLower && !isDigit && c != '_' {
			return false
		}
	}
	return true
}

func isValidContextValueSyntax(v string) bool {
	if len(v) < minContextValueBytes || len(v) > maxContextValueBytes {
		return false
	}
	if !isASCIIAlnumLower(v[0]) {
		return false
	}
	for i := 1; i < len(v); i++ {
		c := v[i]
		if !isASCIIAlnumLower(c) && c != '_' && c != '.' && c != ':' && c != '/' && c != '-' {
			return false
		}
	}
	return true
}

func isSensitiveContextKey(k string) bool {
	lower := asciiLower(k)
	if _, hit := exactSensitiveContextKeys[lower]; hit {
		return true
	}
	segs := strings.Split(lower, "_")
	if len(segs) >= 2 {
		if _, safeSuffix := metadataContextKeySuffixes[segs[len(segs)-1]]; safeSuffix {
			return false
		}
	}
	for _, seg := range segs {
		if _, hit := strongSensitiveKeyStems[seg]; hit {
			return true
		}
	}
	return false
}

func isPIIOrSecretContextValue(v string) bool {
	lower := asciiLower(v)
	if lower == "" {
		return false
	}
	if hasSecretTokenPrefix(lower) {
		return true
	}
	if isUUID(lower) || isVersionedHashPrefix(lower) || hasConsecutiveHex(lower, 32) {
		return true
	}
	if isIPv4Like(lower) || isMACAddress(lower) || isIPv6Like(lower) {
		return true
	}
	return isDigitHeavyIdentifier(lower)
}

func hasSecretTokenPrefix(lower string) bool {
	if strings.HasPrefix(lower, "arg_") && len(lower) >= 12 && strings.Count(lower, "_") >= 2 {
		return true
	}
	if strings.HasPrefix(lower, "eyj") && len(lower) >= 16 {
		return true
	}
	if (strings.HasPrefix(lower, "akia") || strings.HasPrefix(lower, "asia")) && len(lower) == 20 && isAllASCIIAlnumLower(lower) {
		return true
	}
	for _, pfx := range exactSecretContextValuePrefixes {
		if strings.HasPrefix(lower, pfx) {
			return true
		}
	}
	return false
}

func isUnambiguousRawPII(v string) bool {
	if strings.ContainsRune(v, '@') {
		return true
	}
	if len(v) < 9 || v[0] != '+' {
		return false
	}
	digits := 0
	for i := 1; i < len(v); i++ {
		c := v[i]
		switch {
		case isASCIIDigit(c):
			digits++
		case c == '-' || c == '.' || c == ' ' || c == '(' || c == ')':
		default:
			return false
		}
	}
	return digits >= 8
}

func isUUID(s string) bool {
	if len(s) != 36 {
		return false
	}
	for i := 0; i < 36; i++ {
		switch i {
		case 8, 13, 18, 23:
			if s[i] != '-' {
				return false
			}
		default:
			if !isLowerHex(s[i]) {
				return false
			}
		}
	}
	return true
}

func isVersionedHashPrefix(s string) bool {
	colon := strings.IndexByte(s, ':')
	if colon < 2 || len(s)-colon-1 < 32 {
		return false
	}
	if s[0] != 'v' || s[1] < '1' || s[1] > '9' {
		return false
	}
	for i := 2; i < colon; i++ {
		if !isASCIIDigit(s[i]) {
			return false
		}
	}
	for i := colon + 1; i < len(s); i++ {
		if !isLowerHex(s[i]) {
			return false
		}
	}
	return true
}

func hasConsecutiveHex(s string, minRun int) bool {
	run := 0
	for i := 0; i < len(s); i++ {
		if isLowerHex(s[i]) {
			run++
			if run >= minRun {
				return true
			}
		} else {
			run = 0
		}
	}
	return false
}

func isCanonicalIPv4Octets(parts []string) bool {
	if len(parts) != 4 {
		return false
	}
	for _, p := range parts {
		if len(p) == 0 || len(p) > 3 {
			return false
		}
		if len(p) > 1 && p[0] == '0' {
			return false
		}
		for i := 0; i < len(p); i++ {
			if !isASCIIDigit(p[i]) {
				return false
			}
		}
		n, err := strconv.Atoi(p)
		if err != nil || n > 255 {
			return false
		}
	}
	return true
}

func isCanonicalIPv4(s string) bool {
	return isCanonicalIPv4Octets(strings.Split(s, "."))
}

func isIPv4Like(s string) bool {
	if isCanonicalIPv4(s) {
		return true
	}
	if slash := strings.IndexByte(s, '/'); slash > 0 && isCanonicalIPv4(s[:slash]) {
		return true
	}
	if colon := strings.IndexByte(s, ':'); colon > 0 && isCanonicalIPv4(s[:colon]) && isAllASCIIDigitsNonEmpty(s[colon+1:]) {
		return true
	}
	return isHyphenatedIPv4(s)
}

func isHyphenatedIPv4(s string) bool {
	parts := strings.Split(s, "-")
	if len(parts) == 4 {
		return isCanonicalIPv4Octets(parts)
	}
	if len(parts) == 5 && (parts[0] == "ip" || strings.HasSuffix(parts[0], "_ip")) {
		return isCanonicalIPv4Octets(parts[1:])
	}
	return false
}

func isMACAddress(s string) bool {
	if len(s) != 17 {
		return false
	}
	sep := s[2]
	if sep != ':' && sep != '-' {
		return false
	}
	for i := 0; i < 17; i++ {
		if (i+1)%3 == 0 {
			if s[i] != sep {
				return false
			}
		} else if !isLowerHex(s[i]) {
			return false
		}
	}
	return true
}

func isIPv6Like(s string) bool {
	if slash := strings.IndexByte(s, '/'); slash >= 0 {
		prefixLen := s[slash+1:]
		if len(prefixLen) < 1 || len(prefixLen) > 3 || !isAllASCIIDigitsNonEmpty(prefixLen) {
			return false
		}
		s = s[:slash]
	}
	if strings.Count(s, ":") < 2 {
		return false
	}
	if strings.Contains(s, ":::") {
		return false
	}
	compressed := strings.Split(s, "::")
	if len(compressed) > 2 {
		return false
	}
	validateSide := func(side string, allowTrailingIPv4 bool) (int, bool) {
		if side == "" {
			return 0, true
		}
		parts := strings.Split(side, ":")
		count := 0
		for i, p := range parts {
			if i == len(parts)-1 && allowTrailingIPv4 && strings.ContainsRune(p, '.') {
				if !isCanonicalIPv4(p) {
					return 0, false
				}
				count += 2
				continue
			}
			if len(p) < 1 || len(p) > 4 {
				return 0, false
			}
			for j := 0; j < len(p); j++ {
				if !isLowerHex(p[j]) {
					return 0, false
				}
			}
			count++
		}
		return count, true
	}
	if len(compressed) == 1 {
		n, ok := validateSide(compressed[0], true)
		return ok && n == 8
	}
	left, okL := validateSide(compressed[0], false)
	right, okR := validateSide(compressed[1], true)
	return okL && okR && left+right < 8
}

func isDigitHeavyIdentifier(s string) bool {
	digitRun := 0
	totalDigits := 0
	onlyDigitsAndSep := true
	onlyDigitsAndDot := true
	hasDot := false

	for i := 0; i < len(s); i++ {
		c := s[i]
		if isASCIIDigit(c) {
			digitRun++
			totalDigits++
			if digitRun >= 10 {
				return true
			}
			continue
		}
		digitRun = 0
		switch c {
		case '-', '_', '/', ':':
			onlyDigitsAndDot = false
		case '.':
			hasDot = true
		default:
			onlyDigitsAndSep = false
			onlyDigitsAndDot = false
		}
	}

	if onlyDigitsAndSep && totalDigits >= 10 {
		if onlyDigitsAndDot && hasDot && isAllowedFourPartVersion(s, totalDigits) {
			return false
		}
		return true
	}
	return false
}

func isAllowedFourPartVersion(s string, totalDigits int) bool {
	if totalDigits > 12 {
		return false
	}
	groups := strings.Split(s, ".")
	if len(groups) != 4 {
		return false
	}
	for _, g := range groups {
		if len(g) == 0 {
			return false
		}
	}
	return len(groups[0]) <= 3 && len(groups[1]) <= 3
}

func asciiTrim(s string) string {
	start := 0
	for start < len(s) && isASCIIWhitespace(s[start]) {
		start++
	}
	end := len(s)
	for end > start && isASCIIWhitespace(s[end-1]) {
		end--
	}
	return s[start:end]
}

func isASCIIWhitespace(c byte) bool {
	return c == ' ' || (c >= '\t' && c <= '\r')
}

func isASCIIAlnumLower(c byte) bool {
	return (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9')
}

func isASCIIDigit(c byte) bool {
	return c >= '0' && c <= '9'
}

func isLowerHex(c byte) bool {
	return (c >= '0' && c <= '9') || (c >= 'a' && c <= 'f')
}

func isAllASCIIDigitsNonEmpty(s string) bool {
	if len(s) == 0 {
		return false
	}
	for i := 0; i < len(s); i++ {
		if !isASCIIDigit(s[i]) {
			return false
		}
	}
	return true
}

func isAllASCIIAlnumLower(s string) bool {
	for i := 0; i < len(s); i++ {
		if !isASCIIAlnumLower(s[i]) {
			return false
		}
	}
	return true
}
