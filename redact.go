package argus

import (
	"regexp"
	"strings"
	"unicode"
)

const maxDetailBytes = 256

var (
	bearerPattern = regexp.MustCompile(`(?i)bearer\s+\S+`)
	// longDigitsPattern matches anything that could be a phone number.
	longDigitsPattern = regexp.MustCompile(`\+?[0-9]{8,}`)
)

// newRedactor returns a function that makes third-party text (transport errors,
// problem titles) safe to log: secrets, bearer tokens and long digit runs are
// masked, control characters removed and the length bounded.
//
// The secrets live in the closure, never in a struct field, so that no debug
// printer can reach them through a Client.
func newRedactor(secrets ...string) func(string) string {
	var pairs []string
	for _, secret := range secrets {
		if secret != "" {
			pairs = append(pairs, secret, Redacted)
		}
	}
	replacer := strings.NewReplacer(pairs...)

	return func(text string) string {
		text = replacer.Replace(text)
		text = bearerPattern.ReplaceAllString(text, "Bearer "+Redacted)
		text = longDigitsPattern.ReplaceAllString(text, Redacted)
		text = strings.Map(func(r rune) rune {
			if unicode.IsControl(r) {
				return ' '
			}
			return r
		}, text)
		if len(text) > maxDetailBytes {
			text = strings.ToValidUTF8(text[:maxDetailBytes], "") + "..."
		}
		return text
	}
}
