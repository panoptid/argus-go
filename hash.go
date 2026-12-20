package argus

import (
	"crypto/hmac"
	"crypto/sha256"
	"encoding/hex"
	"strings"
)

// Domain-separation labels of the hashed entity kinds.
const (
	kindPhone   = "phone"
	kindAccount = "account"
	kindDevice  = "device"
)

// asciiSpace is the whitespace trimmed from account and device ids. The set is
// part of the hashing specification shared by all PanoptID SDKs: trimming more
// (strings.TrimSpace also removes Unicode spaces) would change hashes.
const asciiSpace = " \t\n\r\x00\x0B"

// EntityHasher pseudonymizes identifiers the way Argus expects them:
//
//	<keyVersion>:<lowercase hex of HMAC-SHA256(secret, kind + ":" + canonical)>
//
// where kind is phone, account or device. A [Client] does this internally; use an
// EntityHasher directly to produce the same hashes elsewhere, for example in a
// data pipeline. It is safe for concurrent use.
type EntityHasher struct {
	keyVersion string
	// mac captures the secret in a closure, out of reach of debug printers.
	mac func(message string) []byte
}

// NewEntityHasher returns a hasher for the given secret and key version label
// (v1, v2, ...).
func NewEntityHasher(secret, keyVersion string) (*EntityHasher, error) {
	if secret == "" {
		return nil, invalidConfig("HMACSecret is required")
	}
	if !keyVersionPattern.MatchString(keyVersion) {
		return nil, invalidConfig("HMACKeyVersion must match " + keyVersionPattern.String())
	}
	key := []byte(secret)
	return &EntityHasher{
		keyVersion: keyVersion,
		mac: func(message string) []byte {
			h := hmac.New(sha256.New, key)
			h.Write([]byte(message))
			return h.Sum(nil)
		},
	}, nil
}

// HashPhone hashes a phone number that is already in strict E.164 form. Use
// [DefaultPhoneNormalizer] or [Client.NormalizePhone] to get there.
func (h *EntityHasher) HashPhone(e164 string) string {
	return h.hash(kindPhone, e164)
}

// HashAccount hashes an account identifier after trimming it and lower-casing its
// ASCII letters.
func (h *EntityHasher) HashAccount(accountID string) string {
	return h.hash(kindAccount, canonicalAccount(accountID))
}

// HashDevice hashes a device identifier after trimming it. Case is significant.
func (h *EntityHasher) HashDevice(deviceID string) string {
	return h.hash(kindDevice, canonicalDevice(deviceID))
}

func (h *EntityHasher) hash(kind, canonical string) string {
	return h.keyVersion + ":" + hex.EncodeToString(h.mac(kind+":"+canonical))
}

func canonicalAccount(accountID string) string {
	return asciiLower(strings.Trim(accountID, asciiSpace))
}

func canonicalDevice(deviceID string) string {
	return strings.Trim(deviceID, asciiSpace)
}

// asciiLower lower-cases A-Z and leaves every other byte alone. Unlike
// strings.ToLower it gives the same result as the SDKs for other languages on
// non-ASCII input.
func asciiLower(s string) string {
	b := []byte(s)
	for i, c := range b {
		if 'A' <= c && c <= 'Z' {
			b[i] = c + ('a' - 'A')
		}
	}
	return string(b)
}
