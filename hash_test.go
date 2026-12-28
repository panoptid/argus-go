package argus

import (
	"errors"
	"fmt"
	"strings"
	"testing"
)

func mustHasher(t *testing.T, secret, version string) *EntityHasher {
	t.Helper()
	h, err := NewEntityHasher(secret, version)
	if err != nil {
		t.Fatal(err)
	}
	return h
}

// TestGoldenVectors pins the vectors published in the integration guide. They are
// shared by every PanoptID SDK: changing one resets the history Argus has
// accumulated for every identifier.
func TestGoldenVectors(t *testing.T) {
	h := mustHasher(t, testHMACSecret, "v1")
	for _, tc := range []struct{ name, got, want string }{
		{"phone", h.HashPhone("+12025550100"), phoneHash},
		{"account", h.HashAccount("user_42@example.com"), accountHash},
		{"device", h.HashDevice("dev-9f8e7d6c"), deviceHash},
	} {
		if tc.got != tc.want {
			t.Errorf("%s hash = %s, want %s", tc.name, tc.got, tc.want)
		}
	}
}

func TestHashCanonicalization(t *testing.T) {
	h := mustHasher(t, testHMACSecret, "v1")

	if got := h.HashAccount(" \t\r\n\x00\x0bUser_42@Example.COM\n "); got != accountHash {
		t.Error("accounts must be trimmed and ASCII-lower-cased")
	}
	if got := h.HashDevice("\n dev-9f8e7d6c\t"); got != deviceHash {
		t.Error("devices must be trimmed")
	}
	if h.HashDevice("ABC") == h.HashDevice("abc") {
		t.Error("device case must be significant")
	}
	// Only ASCII letters and ASCII whitespace are touched, as in the other SDKs.
	if got := canonicalAccount("\u00c0\u0130I\u00a0"); got != "\u00c0\u0130i\u00a0" {
		t.Errorf("canonicalAccount changed non-ASCII input: %q", got)
	}
	if h.hash(kindPhone, "42") == h.hash(kindAccount, "42") || h.hash(kindAccount, "42") == h.hash(kindDevice, "42") {
		t.Error("entity kinds must not collide")
	}
	v1, v2 := h.HashPhone(testPhone), mustHasher(t, testHMACSecret, "v2").HashPhone(testPhone)
	if v2 != "v2"+strings.TrimPrefix(v1, "v1") {
		t.Error("the key version is a label and must not change the digest")
	}
}

func TestNewEntityHasherRejectsBadInput(t *testing.T) {
	if _, err := NewEntityHasher("", "v1"); !errors.Is(err, ErrInvalidConfig) {
		t.Errorf("empty secret: %v", err)
	}
	for _, version := range []string{"", "1", "v0", "v01", "V1", "v1\n", "v1a", "v"} {
		if _, err := NewEntityHasher("secret", version); !errors.Is(err, ErrInvalidConfig) {
			t.Errorf("version %q: %v", version, err)
		}
	}
}

func TestHasherDoesNotPrintItsSecret(t *testing.T) {
	h := mustHasher(t, testHMACSecret, "v1")
	hexSecret := fmt.Sprintf("%x", testHMACSecret)
	decimalSecret := strings.Trim(fmt.Sprintf("%d", []byte(testHMACSecret)), "[]")
	for _, format := range []string{"%v", "%+v", "%#v", "%s", "%x"} {
		out := fmt.Sprintf(format, h) + fmt.Sprintf(format, *h)
		if strings.Contains(out, testHMACSecret) || strings.Contains(out, hexSecret) ||
			strings.Contains(out, decimalSecret) {
			t.Errorf("%s leaks the secret: %s", format, out)
		}
	}
}
