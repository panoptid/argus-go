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
	"strconv"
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
		argusEnv    = regexp.MustCompile(`\bARGUS_[A-Z0-9_]+\b`)
		pkgRef      = regexp.MustCompile(`(?m)(?:^|//\s*|["'\x60])package\s+([a-z][a-z0-9_]*)\b`)
		goFileRef   = regexp.MustCompile(`\b[a-z][a-z0-9_]*\.go\b`)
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
		allowedEnv = []string{
			"ARGUS_API_KEY", "ARGUS_BASE_URL", "ARGUS_DIAL_CODES_JSON", "ARGUS_HMAC_SECRET",
		}
		allowedPackages = []string{
			"argus", "argus_test", "main", "redact", "transport",
		}
	)

	scanned := 0
	goFiles := make(map[string]bool)
	texts := make(map[string]string)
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
		if strings.HasSuffix(path, ".go") {
			goFiles[filepath.Base(path)] = true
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
		texts[path] = text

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
		for _, match := range argusEnv.FindAllString(text, -1) {
			if !slices.Contains(allowedEnv, match) {
				t.Errorf("%s contains unexpected environment variable %s", path, match)
			}
		}
		for _, match := range pkgRef.FindAllStringSubmatch(text, -1) {
			if !slices.Contains(allowedPackages, match[1]) {
				t.Errorf("%s references unexpected Go package %q", path, match[1])
			}
		}
		return nil
	})
	if err != nil {
		t.Fatal(err)
	}
	for path, text := range texts {
		slashed := filepath.ToSlash(path)
		for _, loc := range goFileRef.FindAllStringIndex(text, -1) {
			start, end := loc[0], loc[1]
			if start > 0 && text[start-1] == '.' {
				continue // dotted identifier or host
			}
			if end+1 < len(text) && text[end] == '.' && isASCIIAlpha(text[end+1]) {
				continue // domain name such as pkg.go.dev
			}
			name := text[start:end]
			if strings.HasPrefix(slashed, ".github/") && strings.HasSuffix(strings.TrimRight(text[:start], " "), "${{") {
				continue // GitHub Actions workflow expression
			}
			if !goFiles[name] {
				t.Errorf("%s references unknown Go file %q", path, name)
			}
		}
	}
	if scanned < 20 {
		t.Errorf("only %d files were scanned", scanned)
	}
}

func isASCIIAlpha(b byte) bool {
	return ('a' <= b && b <= 'z') || ('A' <= b && b <= 'Z')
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

// TestSecurityPolicyListsActiveMajor verifies that SECURITY.md lists the active
// major version of this SDK as supported and that go.mod matches it.
func TestSecurityPolicyListsActiveMajor(t *testing.T) {
	majorStr, _, ok := strings.Cut(Version, ".")
	if !ok {
		t.Fatalf("Version %q is not semver", Version)
	}
	major, err := strconv.Atoi(majorStr)
	if err != nil || major < 0 {
		t.Fatalf("invalid major version in %q: %v", Version, err)
	}

	modBytes, err := os.ReadFile("go.mod")
	if err != nil {
		t.Fatal(err)
	}
	moduleMatch := regexp.MustCompile(`(?m)^module\s+(\S+)\s*$`).FindSubmatch(modBytes)
	if len(moduleMatch) != 2 {
		t.Fatalf("missing module directive in go.mod:\n%s", modBytes)
	}
	modulePath := string(moduleMatch[1])
	if major >= 2 {
		wantSuffix := "/v" + majorStr
		if !strings.HasSuffix(modulePath, wantSuffix) {
			t.Errorf("go.mod module %q must end with %q for Version %s", modulePath, wantSuffix, Version)
		}
	} else if regexp.MustCompile(`/v[0-9]+$`).MatchString(modulePath) {
		t.Errorf("go.mod module %q must not carry a major suffix for Version %s", modulePath, Version)
	}

	policyBytes, err := os.ReadFile("SECURITY.md")
	if err != nil {
		t.Fatal(err)
	}
	rowPattern := regexp.MustCompile(`(?mi)^\|\s*` + regexp.QuoteMeta(majorStr) + `\.x\s*\|\s*yes\s*\|$`)
	if !rowPattern.Match(policyBytes) {
		t.Errorf("SECURITY.md Supported versions table must list %s.x as supported (yes)", majorStr)
	}
}
