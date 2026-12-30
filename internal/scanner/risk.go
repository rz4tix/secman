package scanner

// This file decides which declared or imported dependencies deserve a look.

import (
	"fmt"
	"regexp"
	"slices"
	"strings"

	"github.com/rz4tix/secman/internal/models"
)

// analyzeDependency checks one dependency against the list of known malicious
// packages, suspicious words, misspellings of popular packages and signs that
// it is somebody's personal code.
func (ds *DependencyScanner) analyzeDependency(projectID, scanJobID int64, filePath, name, version, ecosystem string) []models.DependencyFinding {
	name = boundedText(strings.TrimSpace(name))
	version = boundedText(version)
	if name == "" {
		return nil
	}
	found := func(level models.DependencyRiskLevel, reason, malicious string) []models.DependencyFinding {
		return []models.DependencyFinding{{
			ProjectID:           projectID,
			ScanJobID:           scanJobID,
			FilePath:            filePath,
			DependencyName:      name,
			DependencyType:      ecosystem,
			VersionSpecified:    version,
			RiskLevel:           level,
			RiskReason:          reason,
			IsMalicious:         malicious != "",
			KnownMaliciousMatch: malicious,
		}}
	}

	registry := ecosystem
	if registry == "gradle" {
		registry = "maven" // the same packages
	}

	for _, m := range knownMaliciousPackages {
		if m.Ecosystem == registry && matchesPackage(registry, name, m.Name) {
			return found(DependencyRisk(m.RiskLevel), m.Description, m.Name)
		}
	}
	for _, p := range suspiciousPkgPatterns {
		if hasSuspiciousWord(name, p.Pattern) {
			return found(DependencyRisk(p.RiskLevel), p.Description, "")
		}
	}
	if popular := misspelledPackage(registry, name); popular != "" {
		return found(models.DependencyRiskHigh,
			fmt.Sprintf("Typosquatting of popular package '%s' — possible supply-chain attack", popular), "")
	}
	if installedFromSource(registry, version) {
		return found(models.DependencyRiskMedium,
			"Installed from a source repository or URL, not from a package registry", "")
	}
	if looksPersonal(registry, name) {
		return found(models.DependencyRiskMedium,
			"Name ends like a personal or experimental package — check who owns it", "")
	}
	return nil
}

// PyPI treats these separators as the same.
var pipSeparators = strings.NewReplacer("_", "-", ".", "-")

// canonicalName is the form under which a registry treats names as equal.
func canonicalName(ecosystem, name string) string {
	name = strings.ToLower(name)
	if ecosystem == "pip" {
		name = pipSeparators.Replace(name)
	}
	return name
}

// matchesPackage reports whether name is the listed package. A listed name
// ending in "/" stands for everything under it. A name that only contains the
// listed one is a different package.
func matchesPackage(ecosystem, name, listed string) bool {
	name, listed = canonicalName(ecosystem, name), canonicalName(ecosystem, listed)
	switch {
	case strings.HasSuffix(listed, "/"):
		return strings.HasPrefix(name, listed)
	case ecosystem == "go":
		return name == listed || strings.HasPrefix(name, listed+"/")
	case ecosystem == "maven":
		return name == listed || strings.HasSuffix(name, ":"+listed)
	}
	return name == listed
}

// Words short enough to turn up inside ordinary ones: "worm" in "wormhole",
// "spam" in "antispam".
var wholeWordPatterns = map[string]bool{"worm": true, "spam": true, "ddos": true, "spoof": true}

func nameWords(name string) []string {
	return strings.FieldsFunc(strings.ToLower(name), func(r rune) bool {
		return strings.ContainsRune("-_./:@", r)
	})
}

func hasSuspiciousWord(name, pattern string) bool {
	if wholeWordPatterns[pattern] {
		return slices.Contains(nameWords(name), pattern)
	}
	return strings.Contains(strings.ToLower(name), pattern)
}

// Real packages that happen to be a letter or two from a popular one.
var nearNamesakes = map[string]bool{
	"npm:preact": true, "npm:rambda": true, "npm:nest": true, "npm:tslint": true, "npm:jslint": true,
	"npm:days": true, "npm:guid": true, "npm:cuid": true, "npm:ulid": true, "npm:scrypt": true,
	"npm:dotenvx": true, "npm:compressing": true,
	"pip:boto": true, "pip:psycopg": true, "pip:jinja": true, "pip:scapy": true, "pip:fastai": true,
	"pip:torchx": true, "pip:willow": true,
	"cargo:ulid": true, "rubygems:mysql": true, "rubygems:sqlite": true,
}

var majorSuffix = regexp.MustCompile(`/v[0-9]+$`)

// misspelledPackage returns the popular package that name looks like a
// misspelling of, or "".
func misspelledPackage(ecosystem, name string) string {
	name = canonicalName(ecosystem, name)
	if ecosystem == "go" {
		// The Go project's own namespaces, where neighbours differ by a letter.
		if strings.HasPrefix(name, "golang.org/x/") || strings.HasPrefix(name, "google.golang.org/") {
			return ""
		}
		name = majorSuffix.ReplaceAllString(name, "")
	}
	if nearNamesakes[ecosystem+":"+name] {
		return ""
	}
	popular := popularPackages[ecosystem]
	for _, p := range popular {
		if canonicalName(ecosystem, p) == name {
			return "" // popular itself, however close it is to another
		}
	}
	for _, p := range popular {
		if isTyposquatting(name, canonicalName(ecosystem, p)) {
			return p
		}
	}
	return ""
}

// isTyposquatting reports whether name looks like a misspelling of popular.
// Short names are a letter or two apart by chance ("fs" and "ws", "vite" and
// "vue"), so how much may differ depends on the length.
func isTyposquatting(name, popular string) bool {
	n1, n2 := strings.ToLower(name), strings.ToLower(popular)
	if n1 == n2 || len(n1) < 4 || len(n2) < 4 {
		return false
	}
	allowed := 1
	if len(n2) >= 8 {
		allowed = 2
	}
	// Stopping here also avoids the memory the distance would take for a long name.
	if len(n1) > len(n2)+allowed || len(n2) > len(n1)+allowed {
		return false
	}
	return editDistance(n1, n2) <= allowed
}

// editDistance counts the letters added, dropped, changed or swapped with a
// neighbour to turn s into t.
func editDistance(s, t string) int {
	before, previous, current := make([]int, len(t)+1), make([]int, len(t)+1), make([]int, len(t)+1)
	for j := range previous {
		previous[j] = j
	}
	for i := 1; i <= len(s); i++ {
		current[0] = i
		for j := 1; j <= len(t); j++ {
			cost := 1
			if s[i-1] == t[j-1] {
				cost = 0
			}
			current[j] = min(previous[j]+1, current[j-1]+1, previous[j-1]+cost)
			if i > 1 && j > 1 && s[i-1] == t[j-2] && s[i-2] == t[j-1] {
				current[j] = min(current[j], before[j-2]+1)
			}
		}
		before, previous, current = previous, current, before
	}
	return previous[len(t)]
}

var sourcePrefixes = []string{"git+", "git://", "git@", "ssh://", "http://", "https://", "github:", "gitlab:", "bitbucket:"}

// npm also takes "user/repository" to mean a GitHub repository.
var npmRepositoryShorthand = regexp.MustCompile(`^[A-Za-z0-9][\w.-]*/[\w.-]+(#.*)?$`)

// installedFromSource reports whether a version names a repository or URL.
func installedFromSource(ecosystem, version string) bool {
	v := strings.ToLower(strings.TrimSpace(version))
	for _, prefix := range sourcePrefixes {
		if strings.HasPrefix(v, prefix) {
			return true
		}
	}
	return strings.Contains(v, "github.com/") || (ecosystem == "npm" && npmRepositoryShorthand.MatchString(v))
}

// Endings that mark a package as one person's helper or experiment.
var personalWords = map[string]bool{
	"util": true, "utils": true, "helper": true, "helpers": true, "lib": true, "libs": true,
	"tool": true, "tools": true, "custom": true, "private": true, "dev": true, "test": true,
	"playground": true, "sandbox": true, "scratch": true, "draft": true, "experiment": true,
	"trial": true, "prototype": true, "boilerplate": true, "starter": true, "template": true,
	"demo": true, "sample": true, "tutorial": true, "example": true, "internal": true,
	"personal": true, "fork": true, "hack": true, "unofficial": true,
}

func looksPersonal(ecosystem, name string) bool {
	if strings.HasPrefix(name, "@") {
		return false // the scope says who owns it
	}
	if ecosystem == "go" {
		name = majorSuffix.ReplaceAllString(name, "")
	}
	words := nameWords(name)
	return len(words) > 1 && personalWords[words[len(words)-1]]
}

func wordSet(words string) map[string]bool {
	set := map[string]bool{}
	for _, w := range strings.Fields(words) {
		set[w] = true
	}
	return set
}

// Modules that come with a language are not dependencies.
var nodeBuiltins = wordSet(`assert async_hooks buffer child_process cluster console constants crypto dgram
	diagnostics_channel dns domain events fs http http2 https inspector module net os path perf_hooks process
	punycode querystring readline repl stream string_decoder sys test timers tls trace_events tty url util v8 vm
	wasi worker_threads zlib`)

var pythonStdlib = wordSet(`__future__ abc argparse array ast asyncio atexit base64 bisect builtins bz2
	calendar cmath cmd codecs collections colorsys concurrent configparser contextlib contextvars copy copyreg
	cProfile csv ctypes curses dataclasses datetime decimal difflib dis doctest email encodings enum errno
	faulthandler fcntl filecmp fileinput fnmatch fractions ftplib functools gc getopt getpass gettext glob
	graphlib grp gzip hashlib heapq hmac html http imaplib importlib inspect io ipaddress itertools json keyword
	linecache locale logging lzma mailbox marshal math mimetypes mmap modulefinder msvcrt multiprocessing netrc
	numbers operator os pathlib pdb pickle pickletools pkgutil platform plistlib poplib posix posixpath pprint
	profile pstats pty pwd py_compile pyclbr pydoc queue quopri random re readline reprlib resource rlcompleter
	runpy sched secrets select selectors shelve shlex shutil signal site smtplib socket socketserver sqlite3 ssl
	stat statistics string stringprep struct subprocess symtable sys sysconfig syslog tabnanny tarfile tempfile
	termios textwrap threading time timeit tkinter token tokenize tomllib trace traceback tracemalloc tty turtle
	types typing unicodedata unittest urllib uuid venv warnings wave weakref webbrowser winreg winsound wsgiref
	xml xmlrpc zipapp zipfile zipimport zlib zoneinfo`)

var rustOwnPaths = wordSet("std core alloc crate self super")

// importedPackage reduces what source code imports to the name of the package
// that provides it. It returns "" for the language's own modules and for paths
// inside the project.
func importedPackage(ecosystem, spec string) string {
	switch ecosystem {
	case "npm":
		spec = strings.TrimPrefix(spec, "node:")
		if spec == "" || strings.ContainsAny(spec[:1], "./~#$") || strings.HasPrefix(spec, "@/") || strings.Contains(spec, ":") {
			return ""
		}
		parts := strings.Split(spec, "/")
		if strings.HasPrefix(spec, "@") {
			if len(parts) < 2 {
				return ""
			}
			return parts[0] + "/" + parts[1]
		}
		if nodeBuiltins[parts[0]] {
			return ""
		}
		return parts[0]
	case "pip":
		if pythonStdlib[spec] {
			return ""
		}
	case "go":
		parts := strings.Split(spec, "/")
		if !strings.Contains(parts[0], ".") {
			return "" // the standard library, or this module
		}
		if len(parts) > 3 && (parts[0] == "github.com" || parts[0] == "gitlab.com" || parts[0] == "bitbucket.org") {
			return strings.Join(parts[:3], "/")
		}
	case "cargo":
		if rustOwnPaths[spec] {
			return ""
		}
	}
	return spec
}

// analyzeImport checks a package that source code imports.
func (ds *DependencyScanner) analyzeImport(projectID, scanJobID int64, filePath string, lineNum int, spec, ecosystem string) []models.DependencyFinding {
	name := importedPackage(ecosystem, strings.TrimSpace(spec))
	findings := ds.analyzeDependency(projectID, scanJobID, filePath, name, "", ecosystem)
	for i := range findings {
		findings[i].LineNumber = lineNum
	}
	return findings
}
