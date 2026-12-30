package scanner

import (
	"encoding/json"
	"path"
	"regexp"
	"strconv"
	"strings"

	"github.com/rz4tix/secman/internal/redact"
)

// packageRef is a dependency declared by a manifest file.
type packageRef struct {
	Ecosystem string // "npm", "go", "pip" or "rubygems"
	Name      string
	Version   string // the version, or lowest version, the declaration allows
	Declared  string // as written in the file
	File      string
}

// vulnerability is one advisory that applies to a package version.
type vulnerability struct {
	ID       string
	Summary  string
	Severity string
	Fixed    string // empty when no fixed version is known
}

type versionRange struct{ introduced, fixed string }

type advisory struct {
	ecosystem, pkg, cve, severity, summary string
	ranges                                 []versionRange
}

// knownVulns is a short built-in list, used when OSV lookups are off or fail.
// Ranges were taken from api.osv.dev; a match covers introduced <= version < fixed.
var knownVulns = []advisory{
	{"npm", "lodash", "CVE-2019-10744", "critical", "Prototype pollution in lodash", []versionRange{{"0", "4.17.12"}}},
	{"npm", "lodash", "CVE-2020-8203", "high", "Prototype pollution in lodash", []versionRange{{"3.7.0", "4.17.19"}}},
	{"npm", "lodash", "CVE-2021-23337", "high", "Command injection in lodash", []versionRange{{"0", "4.17.21"}}},
	{"npm", "lodash", "CVE-2020-28500", "medium", "Regular expression denial of service in lodash", []versionRange{{"4.0.0", "4.17.21"}}},
	{"npm", "axios", "CVE-2020-28168", "medium", "Server-side request forgery in axios", []versionRange{{"0", "0.21.1"}}},
	{"npm", "axios", "CVE-2021-3749", "high", "Regular expression denial of service in axios", []versionRange{{"0", "0.21.2"}}},
	{"npm", "axios", "CVE-2023-45857", "medium", "Cross-site request forgery token exposure in axios", []versionRange{{"0.8.1", "0.28.0"}, {"1.0.0", "1.6.0"}}},
	{"npm", "minimist", "CVE-2020-7598", "medium", "Prototype pollution in minimist", []versionRange{{"0", "0.2.1"}, {"1.0.0", "1.2.3"}}},
	{"npm", "minimist", "CVE-2021-44906", "critical", "Prototype pollution in minimist", []versionRange{{"0", "0.2.4"}, {"1.0.0", "1.2.6"}}},
	{"npm", "node-fetch", "CVE-2022-0235", "high", "node-fetch forwards secure headers to other sites", []versionRange{{"0", "2.6.7"}, {"3.0.0", "3.1.1"}}},
	{"npm", "glob-parent", "CVE-2020-28469", "high", "Regular expression denial of service in glob-parent", []versionRange{{"4.0.0", "5.1.2"}}},
	{"npm", "ansi-regex", "CVE-2021-3807", "high", "Regular expression denial of service in ansi-regex", []versionRange{{"3.0.0", "3.0.1"}, {"4.0.0", "4.1.1"}, {"5.0.0", "5.0.1"}, {"6.0.0", "6.0.1"}}},
	{"rubygems", "nokogiri", "CVE-2022-29181", "high", "Nokogiri improperly handles unexpected data types", []versionRange{{"0", "1.13.6"}}},
	{"rubygems", "rack", "CVE-2022-30122", "high", "Denial of service in Rack multipart parsing", []versionRange{{"1.2", "2.0.9.1"}, {"2.1", "2.1.4.1"}, {"2.2", "2.2.3.1"}}},
	{"rubygems", "rack", "CVE-2022-30123", "critical", "Shell escape sequence injection in Rack", []versionRange{{"0", "2.0.9.1"}, {"2.1", "2.1.4.1"}, {"2.2", "2.2.3.1"}}},
	{"go", "golang.org/x/text", "CVE-2021-38561", "high", "Out-of-bounds read in golang.org/x/text/language", []versionRange{{"0", "0.3.7"}}},
	{"go", "golang.org/x/text", "CVE-2022-32149", "high", "Denial of service via Accept-Language header in golang.org/x/text", []versionRange{{"0", "0.3.8"}}},
	{"go", "gopkg.in/yaml.v2", "CVE-2019-11254", "medium", "Excessive resource use when parsing YAML", []versionRange{{"0", "2.2.8"}}},
	{"go", "gopkg.in/yaml.v2", "CVE-2022-3064", "high", "Excessive CPU or memory use when parsing YAML", []versionRange{{"0", "2.2.4"}}},
	{"pip", "requests", "CVE-2023-32681", "medium", "Proxy-Authorization header leak in requests", []versionRange{{"2.3.0", "2.31.0"}}},
	{"pip", "requests", "CVE-2024-35195", "medium", "Certificate checks stay off after verify=False in requests", []versionRange{{"0", "2.32.0"}}},
	{"pip", "requests", "CVE-2024-47081", "medium", ".netrc credential leak in requests", []versionRange{{"0", "2.32.4"}}},
	{"pip", "urllib3", "CVE-2023-43804", "high", "Cookie header kept on cross-origin redirects in urllib3", []versionRange{{"0", "1.26.17"}, {"2.0.0", "2.0.6"}}},
	{"pip", "urllib3", "CVE-2023-45803", "medium", "Request body kept after a 303 redirect in urllib3", []versionRange{{"0", "1.26.18"}, {"2.0.0", "2.0.7"}}},
	{"pip", "urllib3", "CVE-2024-37891", "medium", "Proxy-Authorization header kept on redirects in urllib3", []versionRange{{"0", "1.26.19"}, {"2.0.0", "2.2.2"}}},
}

// matchKnown returns the built-in advisories that apply to a package.
func matchKnown(p packageRef) []vulnerability {
	var out []vulnerability
	for _, a := range knownVulns {
		if a.ecosystem != p.Ecosystem || !strings.EqualFold(a.pkg, p.Name) {
			continue
		}
		for _, r := range a.ranges {
			if compareVersions(p.Version, r.introduced) >= 0 && compareVersions(p.Version, r.fixed) < 0 {
				out = append(out, vulnerability{ID: a.cve, Summary: a.summary, Severity: a.severity, Fixed: r.fixed})
				break
			}
		}
	}
	return out
}

// cleanVersion reduces a version declaration to a plain version. It reports
// false for declarations without one, such as "latest" or a repository URL.
func cleanVersion(declared string) (string, bool) {
	v := strings.TrimSpace(declared)
	v = strings.TrimLeft(v, "^~>=<! ")
	v = strings.TrimPrefix(v, "v")
	if i := strings.IndexAny(v, " ,|"); i >= 0 {
		v = v[:i]
	}
	if v == "" || v[0] < '0' || v[0] > '9' {
		return "", false
	}
	return v, true
}

var gemLine = regexp.MustCompile(`^gem\s+['"]([^'"]+)['"](?:\s*,\s*['"]([^'"]+)['"])?`)

// splitLines returns every line of a file, however long it is. A bufio.Scanner
// would stop at a long line, hiding every dependency after it.
func splitLines(content []byte) []string {
	return strings.Split(string(content), "\n")
}

// Package names and versions come from repository files. Real ones are far
// shorter than this.
const maxDependencyText = 512

// boundedText cuts such a value to a length worth analysing and storing. It
// returns a copy, so that a result does not keep the whole file in memory.
func boundedText(s string) string {
	if len(s) > maxDependencyText {
		// Redacted first: a URL that is cut may no longer be seen to hold a password.
		s = redact.Text(s)
		s = strings.ToValidUTF8(s[:min(len(s), maxDependencyText)], "")
	}
	return strings.Clone(s)
}

// extractPackages reads the dependencies declared by a manifest file.
func extractPackages(filePath string, content []byte) []packageRef {
	var out []packageRef
	add := func(ecosystem, name, declared string) {
		if name == "" || len(name) > maxDependencyText {
			return // cut short it would be the name of something else
		}
		declared = boundedText(declared)
		if version, ok := cleanVersion(declared); ok {
			out = append(out, packageRef{ecosystem, strings.Clone(name), version, declared, filePath})
		}
	}
	lines := func(visit func(line string)) {
		for _, line := range splitLines(content) {
			visit(strings.TrimSpace(line))
		}
	}

	switch base := path.Base(filePath); {
	case strings.HasSuffix(base, "package.json"):
		var pkg struct {
			Dependencies    map[string]string `json:"dependencies"`
			DevDependencies map[string]string `json:"devDependencies"`
		}
		if json.Unmarshal(content, &pkg) != nil {
			return nil
		}
		for name, version := range pkg.Dependencies {
			add("npm", name, version)
		}
		for name, version := range pkg.DevDependencies {
			add("npm", name, version)
		}

	case base == "go.mod":
		inRequire := false
		lines(func(line string) {
			line, _, _ = strings.Cut(line, "//")
			fields := strings.Fields(line)
			switch {
			case len(fields) >= 2 && fields[0] == "require" && fields[1] == "(":
				inRequire = true
			case inRequire && len(fields) >= 1 && fields[0] == ")":
				inRequire = false
			case inRequire && len(fields) >= 2:
				add("go", fields[0], fields[1])
			case len(fields) >= 3 && fields[0] == "require":
				add("go", fields[1], fields[2])
			}
		})

	case strings.HasSuffix(base, "requirements.txt"):
		lines(func(line string) {
			line, _, _ = strings.Cut(line, "#")
			line, _, _ = strings.Cut(line, ";")
			name, version, found := strings.Cut(line, "==")
			if !found || strings.HasPrefix(line, "-") {
				return
			}
			name, _, _ = strings.Cut(name, "[")
			add("pip", strings.TrimSpace(name), version)
		})

	case base == "Gemfile":
		lines(func(line string) {
			if m := gemLine.FindStringSubmatch(line); m != nil {
				add("rubygems", m[1], m[2])
			}
		})
	}
	return out
}

// compareVersions compares two dotted versions by their numeric parts. It
// returns -1 if v1 < v2, 0 if equal, 1 if v1 > v2.
func compareVersions(v1, v2 string) int {
	parts1 := strings.Split(strings.TrimPrefix(v1, "v"), ".")
	parts2 := strings.Split(strings.TrimPrefix(v2, "v"), ".")

	for i := 0; i < max(len(parts1), len(parts2)); i++ {
		n1, n2 := versionPart(parts1, i), versionPart(parts2, i)
		if n1 < n2 {
			return -1
		}
		if n1 > n2 {
			return 1
		}
	}
	return 0
}

// versionPart returns the leading number of a part, or 0.
func versionPart(parts []string, i int) int {
	if i >= len(parts) {
		return 0
	}
	end := 0
	for end < len(parts[i]) && parts[i][end] >= '0' && parts[i][end] <= '9' {
		end++
	}
	n, _ := strconv.Atoi(parts[i][:end])
	return n
}
