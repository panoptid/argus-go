package argus

import (
	"bytes"
	"io/fs"
	"net/netip"
	"net/url"
	"os"
	"path/filepath"
	"regexp"
	"slices"
	"strings"
	"testing"
)

// TestRepositoryHygiene keeps private details out of this public repository. It is an
// allowlist on purpose: naming the forbidden values here would publish them.
func TestRepositoryHygiene(t *testing.T) {
	var (
		ipv4 = regexp.MustCompile(`\b(?:[0-9]{1,3}\.){3}[0-9]{1,3}\b`)
		// ipv6 finds candidates, including IPv4-mapped ones; netip decides.
		ipv6        = regexp.MustCompile(`(?i)[0-9a-f]{0,4}(?::[0-9a-f]{0,4}){1,6}:(?:(?:[0-9]{1,3}\.){3}[0-9]{1,3}|[0-9a-f]{0,4})`)
		link        = regexp.MustCompile(`\b(?:https?|ftp)://[^\s"'<>)\x60\\]+`)
		homePath    = regexp.MustCompile(`(?:^|[\s"'=(\x60])/(?:root|home|Users)/`)
		privateKey  = regexp.MustCompile(`-----BEGIN [A-Z ]*PRIVATE`)
		documentary = []netip.Prefix{
			netip.MustParsePrefix("127.0.0.0/8"),
			netip.MustParsePrefix("10.0.0.0/8"),
			netip.MustParsePrefix("192.0.2.0/24"),    // RFC 5737
			netip.MustParsePrefix("198.51.100.0/24"), // RFC 5737
			netip.MustParsePrefix("203.0.113.0/24"),  // RFC 5737
			netip.MustParsePrefix("8.8.8.8/32"),      // public resolver probed by argus-doctor
		}
		documentaryV6 = []netip.Prefix{
			netip.MustParsePrefix("::/127"),        // unspecified and loopback
			netip.MustParsePrefix("fe80::/10"),     // link-local
			netip.MustParsePrefix("2001:db8::/32"), // RFC 3849
		}
		hosts = []string{
			"api.panoptid.online", "panoptid.online", "github.com", "pkg.go.dev", "go.dev", "img.shields.io",
			"keepachangelog.com", "semver.org", "localhost",
		}
	)

	scanned := 0
	err := filepath.WalkDir(".", func(path string, entry fs.DirEntry, err error) error {
		if err != nil {
			return err
		}
		if entry.IsDir() {
			// Hidden directories are local tool state, except the workflows.
			name := entry.Name()
			if name == "bin" || (strings.HasPrefix(name, ".") && name != "." && name != ".github") {
				return filepath.SkipDir
			}
			return nil
		}
		content, err := os.ReadFile(path)
		if err != nil {
			return err
		}
		if bytes.IndexByte(content, 0) >= 0 {
			return nil // a locally built binary
		}
		scanned++
		text := string(content)

		for _, match := range ipv4.FindAllString(text, -1) {
			addr, err := netip.ParseAddr(match)
			if err == nil && !slices.ContainsFunc(documentary, func(p netip.Prefix) bool { return p.Contains(addr) }) {
				t.Errorf("%s contains the address %s; use an RFC 5737 one", path, match)
			}
		}
		for _, match := range ipv6.FindAllString(text, -1) {
			addr, err := netip.ParseAddr(match)
			if err != nil || !addr.Is6() {
				continue // a time of day, a label or an IPv4 address
			}
			addr = addr.WithZone("")
			allowed := documentaryV6
			if addr.Is4In6() {
				addr, allowed = addr.Unmap(), documentary
			}
			if !slices.ContainsFunc(allowed, func(p netip.Prefix) bool { return p.Contains(addr) }) {
				t.Errorf("%s contains the address %s; use an RFC 3849 or RFC 5737 one", path, match)
			}
		}
		for _, match := range link.FindAllString(text, -1) {
			u, err := url.Parse(match)
			if err != nil {
				continue
			}
			host := strings.TrimRight(strings.ToLower(u.Hostname()), ".")
			_, notAddress := netip.ParseAddr(host)
			reserved := regexp.MustCompile(`(^|\.)example(\.com)?$`).MatchString(host)
			if host != "" && notAddress != nil && !reserved && !slices.Contains(hosts, host) && strings.Contains(host, ".") {
				t.Errorf("%s links to the unexpected host %s", path, host)
			}
		}
		if match := homePath.FindString(text); match != "" {
			t.Errorf("%s contains the private path %s", path, match)
		}
		if privateKey.MatchString(text) {
			t.Errorf("%s contains a private key", path)
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	if scanned < 20 {
		t.Errorf("only %d files were scanned", scanned)
	}
}

// TestNoDependencies keeps the module free of third-party code.
func TestNoDependencies(t *testing.T) {
	mod, err := os.ReadFile("go.mod")
	if err != nil {
		t.Fatal(err)
	}
	if strings.Contains(string(mod), "require") {
		t.Errorf("go.mod must not require anything:\n%s", mod)
	}
	if _, err := os.Stat("go.sum"); err == nil {
		t.Error("go.sum must not exist")
	}
}
