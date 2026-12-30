package deps

import (
	"net/url"
	"path"
	"regexp"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/rz4tix/secman/internal/redact"
)

const (
	maxName    = 256
	maxText    = 512
	maxAddress = 1024
)

// Shown instead of an address that cannot be read and may hold a password.
const unreadableAddress = "[unreadable address]"

// Ends a value that was cut short.
const cutMark = "…"

// bounded cuts a value taken from a repository file, so that a crafted file
// cannot fill the database.
func bounded(s string, n int) string {
	if len(s) <= n {
		return s
	}
	for n > 0 && !utf8.RuneStart(s[n]) {
		n--
	}
	return s[:n] + cutMark
}

// unreliable reports whether a kept address may differ from the one that is
// fetched: it could not be read, was too long to keep whole, or has dot segments
// that a Git or SSH server resolves in its own way. No rule or trusted host can
// approve it; deny rules still see what is kept of it.
func unreliable(address string) bool {
	if address == unreadableAddress || strings.HasSuffix(address, cutMark) {
		return true
	}
	u, err := url.Parse(address)
	return err == nil && u.Host != "" && u.Scheme != "" && u.Scheme != "http" && u.Scheme != "https" &&
		hasDotSegment(strings.Split(u.Path, "/"))
}

// isWebAddress reports whether a value starts as a web address does. Some
// clients read "https:host/path" as one too.
func isWebAddress(s string) bool {
	lower := strings.ToLower(s)
	return strings.HasPrefix(lower, "http:") || strings.HasPrefix(lower, "https:")
}

// isAddress reports whether a value names a place on a network, not a file.
func isAddress(s string) bool {
	return strings.Contains(s, "://") || isWebAddress(s)
}

// "user:password@host:path", which is not a URL.
var scpPassword = regexp.MustCompile(`(^|[\s='"@+])[A-Za-z0-9._\-]+:[^/\s@'"]+@([A-Za-z0-9.\-]+:)`)

// A user or password of an address, whatever is written in front of the
// scheme: "%20https://" hides it from a pattern that looks for a word.
var anyUserinfo = regexp.MustCompile(`(://[/\\]*)[^/\s'"?#]*@`)

// The same in a web address written with any number of slashes, or none.
var shortUserinfo = regexp.MustCompile(`((?i:https?):[/\\]*)[^/\s'"?#]+@`)

// A password with "/", "?" or "#" in it ends the authority early, so that the
// user name reads as a host and the start of the password as its port.
var spilledPassword = regexp.MustCompile(`((?i:https?):[/\\]*|:[/\\]{2,})` +
	`(?:[^/\\\s'"?#@:\[\]]*:[0-9]*[^0-9/\\?#\s'"@]|[^/\\\s'"?#@:\[\]]{2,}:[/?#])[^\s'"]*@`)

// The same after a user name that is an e-mail address, in a web address. It is
// removed first, or the part up to its "@" would pass for the whole user.
var emailSpilledPassword = regexp.MustCompile(`((?i:https?):[/\\]*)[^/\\\s'"?#:\[\]]*@[^/\\\s'"?#@:\[\]]*:` +
	`(?:[0-9]*[^0-9/\\?#\s'"@]|[/?#])[^\s'"]*@`)

// A password that starts with digits reads as a port. What follows its "@" looks
// like a host, which a ref or a version in a path does not.
var digitSpilledPassword = regexp.MustCompile(`((?i:https?):[/\\]*)(?:[^/\\\s'"?#:\[\]]*@)?[^/\\\s'"?#@:\[\]]*:[0-9]+` +
	`(?:/[^\s'"]*[^/\s'"]|[?#][^\s'"]*)@` +
	`((?:(?:[A-Za-z0-9\-]+\.)+[A-Za-z]{2,}|(?:[0-9]{1,3}\.){3}[0-9]{1,3})(?::[0-9]+)?(?:[/?#\s'"]|$))`)

// startsWithMatch reports whether s begins with what the pattern describes.
func startsWithMatch(pattern *regexp.Regexp, s string) bool {
	found := pattern.FindStringIndex(s)
	return found != nil && found[0] == 0
}

// spills reports whether the host part of "scheme://rest" is cut short by a
// password with "/", "?" or "#" in it, so that pieces of the password would be
// read as a host, a port or a path.
func spills(scheme, rest string) bool {
	web := scheme == "http" || scheme == "https"
	if web && startsWithMatch(digitSpilledPassword, scheme+"://"+rest) {
		return true
	}
	end := strings.IndexAny(rest, "/?#")
	if end < 0 {
		end = len(rest)
	}
	// A user name may hold an "@", so what follows one is read like the start.
	at := strings.LastIndexByte(rest[:end], '@')
	host := rest[at+1:]
	// The query and fragment of a Git address may hold an "@" of their own, as
	// a tag does.
	if i := strings.IndexAny(host, "?#"); at >= 0 && !web && i >= 0 {
		host = host[:i]
	}
	return startsWithMatch(spilledPassword, "://"+host)
}

// passwordSpills reports whether a web address holds a password that ends its
// host part early. Cut apart at a ref or a fragment, such an address would keep
// pieces of the password.
func passwordSpills(address string) bool {
	scheme, rest, found := strings.Cut(strings.TrimSpace(address), "://")
	scheme = strings.ToLower(scheme[strings.LastIndexByte(scheme, '+')+1:])
	return found && (scheme == "http" || scheme == "https") && spills(scheme, strings.TrimLeft(rest, `/\`))
}

// Redact removes credentials from free text, such as what is written to a log.
func Redact(s string) string { return withoutCredentials(s) }

// cleanSpec removes credentials from a value before it is kept, and cuts it.
func cleanSpec(s string) string {
	return bounded(withoutCredentials(s), maxText)
}

func withoutCredentials(s string) string {
	// These go first: what stands before the first "@" would pass for the whole
	// user, and the rest of the password would stay.
	s = emailSpilledPassword.ReplaceAllString(strings.TrimSpace(s), "${1}[redacted]@")
	s = digitSpilledPassword.ReplaceAllString(s, "${1}[redacted]@${2}")
	s = redact.Text(s)
	s = anyUserinfo.ReplaceAllString(s, "${1}[redacted]@")
	s = shortUserinfo.ReplaceAllString(s, "${1}[redacted]@")
	s = spilledPassword.ReplaceAllString(s, "${1}[redacted]@")
	return scpPassword.ReplaceAllString(s, "${1}[redacted]@${2}")
}

var scpAddress = regexp.MustCompile(`^[A-Za-z0-9._\-]+(?::[^/\s@]*)?@([A-Za-z0-9.\-]+):([^\s]*)$`)

// sourceAddress is an address from a repository file as it may be stored and
// shown: without user name, password, query and fragment. An address that
// cannot be read the way a client would read it is not guessed at.
func sourceAddress(raw string) string {
	raw = strings.TrimSpace(raw)
	if raw == "" {
		return ""
	}
	// Text with a space in it is not one address, and a second one after the
	// space could keep its password. A folder may have spaces in its name.
	if strings.IndexFunc(raw, func(r rune) bool { return unicode.IsSpace(r) || unicode.IsControl(r) }) >= 0 {
		if strings.Contains(raw, "@") || strings.Contains(raw, "://") {
			return unreadableAddress
		}
		return cleanSpec(raw)
	}
	raw = strings.TrimPrefix(raw, "git+")
	// "sparse+https://" and "registry+https://" name a protocol after the plus.
	if i := strings.Index(raw, "://"); i > 0 {
		if j := strings.LastIndexByte(raw[:i], '+'); j >= 0 {
			raw = raw[j+1:]
		}
	} else {
		// "https:host/path" is not read the same way by every client.
		if isWebAddress(raw) {
			return unreadableAddress
		}
		m := scpAddress.FindStringSubmatch(raw)
		if m == nil {
			return cleanSpec(raw)
		}
		if strings.Contains(m[2], "@") {
			return unreadableAddress // the path would hold part of a password
		}
		raw = "ssh://" + m[1] + "/" + strings.TrimPrefix(m[2], "/")
	}

	// The user and password are removed before parsing: a variable such as
	// "${PASSWORD}" in them would make the whole address unreadable.
	scheme, rest, _ := strings.Cut(raw, "://")
	scheme = strings.ToLower(scheme)
	web := scheme == "http" || scheme == "https"
	// Web clients skip further slashes to reach the host.
	if web {
		rest = strings.TrimLeft(rest, `/\`)
	}
	end := strings.IndexAny(rest, "/?#")
	if end < 0 {
		end = len(rest)
	}
	authority, tail := rest[:end], rest[end:]
	// Some clients read "\" as "/", which would change what the host is.
	if strings.Contains(authority, `\`) {
		return unreadableAddress
	}
	// Git takes everything up to the first "/" for the host, "?" and "#"
	// included, so an "@" after one of them names another host than the one that
	// would be shown.
	if !web {
		first, _, _ := strings.Cut(rest, "/")
		if i := strings.IndexAny(first, "?#"); i >= 0 && strings.Contains(first[i:], "@") {
			return unreadableAddress
		}
	}
	if spills(scheme, rest) {
		return unreadableAddress
	}
	authority = authority[strings.LastIndexByte(authority, '@')+1:]
	if web && authority == "" {
		return unreadableAddress
	}
	// The query and fragment are not kept, so nothing in them decides whether
	// the rest can be read.
	if i := strings.IndexAny(tail, "?#"); i >= 0 {
		tail = tail[:i]
	}
	// In the path of a web address, some clients read "\" as "/" and go to
	// another folder or package than the address shows.
	if web && strings.Contains(tail, `\`) {
		return unreadableAddress
	}
	// Another address inside the path must not carry a password either.
	if i := strings.Index(tail, "://"); i >= 0 && strings.Contains(tail[i:], "@") {
		return unreadableAddress
	}
	// npm also takes "ssh://git@host:owner/repository".
	if scheme == "ssh" && !strings.HasPrefix(authority, "[") {
		if host, first, found := strings.Cut(authority, ":"); found && strings.Trim(first, "0123456789") != "" {
			// An "@" in the path means that this was a password, not a folder.
			if strings.Contains(first+tail, "@") {
				return unreadableAddress
			}
			authority, tail = host, "/"+first+tail
		}
	}

	u, err := url.Parse(scheme + "://" + authority + escapeStrayPercents(tail))
	if err != nil {
		return unreadableAddress
	}
	u.User = nil
	u.RawQuery = ""
	u.ForceQuery = false
	u.Fragment = ""
	u.RawFragment = ""
	// Git and SSH servers do not resolve dot segments as web clients do, so
	// theirs stay as written, and unreliable reports them.
	if web {
		removeDotSegments(u)
	}
	if u.Host != "" {
		host := strings.TrimSuffix(strings.ToLower(u.Hostname()), ".")
		if strings.Contains(host, ":") {
			host = "[" + host + "]"
		}
		if port := u.Port(); port != "" {
			host += ":" + port
		}
		u.Host = host
	}
	return bounded(redact.Text(u.String()), maxAddress)
}

// escapeStrayPercents writes a "%" that starts no escape as "%25". A client
// sends it as written, and parsing would otherwise fail on the whole address.
func escapeStrayPercents(s string) string {
	const hex = "0123456789abcdefABCDEF"
	var b strings.Builder
	for i := range len(s) {
		b.WriteByte(s[i])
		if s[i] == '%' && (i+2 >= len(s) || strings.IndexByte(hex, s[i+1]) < 0 || strings.IndexByte(hex, s[i+2]) < 0) {
			b.WriteString("25")
		}
	}
	return b.String()
}

// removeDotSegments resolves "." and ".." as clients do before they ask, so
// that an address cannot read as one thing and fetch another. It works on the
// path as written: to a client an escaped "/" does not separate segments, and
// an empty segment is one that ".." removes.
func removeDotSegments(u *url.URL) {
	segments := strings.Split(u.EscapedPath(), "/")
	kept := segments[:1:1] // what stands before the first "/"
	dots := false
	for i := 1; i < len(segments); i++ {
		switch strings.ReplaceAll(strings.ToLower(segments[i]), "%2e", ".") {
		case "..":
			if len(kept) > 1 {
				kept = kept[:len(kept)-1]
			}
		case ".":
		default:
			kept = append(kept, segments[i])
			continue
		}
		dots = true
		if i == len(segments)-1 {
			kept = append(kept, "") // what names a folder still does
		}
	}
	if !dots {
		return
	}
	cleaned := strings.Join(kept, "/")
	if decoded, err := url.PathUnescape(cleaned); err == nil {
		u.Path, u.RawPath = decoded, cleaned
	}
}

// hasDotSegment reports whether dot segments are left in decoded path parts,
// which happens when an escaped "/" hid them.
func hasDotSegment(parts []string) bool {
	return slices.Contains(parts, ".") || slices.Contains(parts, "..")
}

// codeRepository turns an address that a code host serves a repository from,
// such as that of an archive, into the address of the repository.
func codeRepository(address string) (string, bool) {
	u, err := url.Parse(address)
	// What was cut off could lead elsewhere, and a repository's address would
	// no longer show that anything was.
	if err != nil || unreliable(address) {
		return "", false
	}
	host, parts := u.Hostname(), strings.Split(strings.Trim(u.Path, "/"), "/")
	if hasDotSegment(parts) {
		return "", false
	}
	switch host {
	case "api.github.com":
		if len(parts) < 3 || parts[0] != "repos" {
			return "", false
		}
		host, parts = "github.com", parts[1:3]
	case "github.com", "codeload.github.com", "bitbucket.org":
		if len(parts) < 2 {
			return "", false
		}
		if host == "codeload.github.com" {
			host = "github.com"
		}
		parts = parts[:2]
	case "gitlab.com":
		// "/api/v4/projects/group%2Fproject/repository/archive.zip"
		if len(parts) > 4 && parts[0] == "api" && parts[2] == "projects" {
			parts = parts[3:]
			parts = parts[:max(slices.Index(parts, "repository"), 0)]
		} else if i := slices.Index(parts, "-"); i >= 0 {
			parts = parts[:i]
		}
		if len(parts) < 2 {
			return "", false
		}
	default:
		return "", false
	}
	// Fetching without protection, and a port that is not the usual one, stay
	// visible.
	scheme := "https"
	if insecureAddress(address) {
		scheme = u.Scheme
	}
	if _, port, found := strings.Cut(hostPort(u), ":"); found {
		host += ":" + port
	}
	return scheme + "://" + host + "/" + strings.TrimSuffix(strings.Join(parts, "/"), ".git"), true
}

// hostOf returns the host of an address, or "" when it has none. The host is
// taken from the parsed URL, never matched against the text of the address.
func hostOf(address string) string {
	u, err := url.Parse(address)
	if err != nil || u.Scheme == "" {
		return ""
	}
	return strings.TrimSuffix(strings.ToLower(u.Hostname()), ".")
}

// Hosts of the public registries of each ecosystem.
var officialHosts = map[string][]string{
	EcosystemNPM:      {"registry.npmjs.org", "registry.yarnpkg.com", "registry.npmjs.com"},
	EcosystemPip:      {"pypi.org", "files.pythonhosted.org", "pypi.python.org"},
	EcosystemGo:       {"proxy.golang.org"},
	EcosystemMaven:    {"repo.maven.apache.org", "repo1.maven.org", "dl.google.com", "maven.google.com", "plugins.gradle.org"},
	EcosystemNuGet:    {"api.nuget.org", "www.nuget.org", "nuget.org"},
	EcosystemCargo:    {"crates.io", "index.crates.io", "static.crates.io"},
	EcosystemRubyGems: {"rubygems.org"},
	EcosystemComposer: {"repo.packagist.org", "packagist.org"},
}

// defaultRegistry is where a package manager looks when nothing says otherwise.
var defaultRegistry = map[string]string{
	EcosystemNPM:      "https://registry.npmjs.org",
	EcosystemPip:      "https://pypi.org/simple",
	EcosystemMaven:    "https://repo1.maven.org/maven2",
	EcosystemNuGet:    "https://api.nuget.org/v3/index.json",
	EcosystemCargo:    "https://index.crates.io",
	EcosystemRubyGems: "https://rubygems.org",
	EcosystemComposer: "https://repo.packagist.org",
}

// officialAddress reports whether an address is one of the public registry of
// the ecosystem.
func officialAddress(ecosystem, address string) bool {
	u, err := url.Parse(address)
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") {
		return false
	}
	host := strings.TrimSuffix(strings.ToLower(u.Hostname()), ".")
	return slices.Contains(officialHosts[ecosystem], host)
}

// Hosts that keep source repositories.
var codeHosts = []string{"github.com", "gitlab.com", "bitbucket.org"}

// expectedDownload reports whether a package manager normally downloads this
// dependency from an address. Packagist keeps no files itself, so its packages,
// and only those, come from the code hosts.
func expectedDownload(d *Dependency, address string) bool {
	if officialAddress(d.Ecosystem, address) {
		return true
	}
	packagist := d.Ecosystem == EcosystemComposer && d.SourceType == SourceRegistry &&
		(d.SourceURL == "" || officialAddress(d.Ecosystem, d.SourceURL))
	return packagist && slices.Contains(codeHosts, hostOf(address))
}

// insecureAddress reports whether fetching the address is not protected
// against tampering on the way.
func insecureAddress(address string) bool {
	u, err := url.Parse(address)
	return err == nil && (u.Scheme == "http" || u.Scheme == "git")
}

var commitSHA = regexp.MustCompile(`^(?:[0-9a-fA-F]{40}|[0-9a-fA-F]{64})$`)

func isCommitSHA(ref string) bool { return commitSHA.MatchString(ref) }

// gitRef reads the ref from the part of a git address after "#".
func gitRef(fragment string) string {
	ref := ""
	for _, part := range strings.Split(fragment, "&") {
		key, value, found := strings.Cut(part, "=")
		if !found {
			if ref == "" {
				ref = strings.TrimPrefix(part, "semver:")
			}
			continue
		}
		switch key {
		case "commit":
			return bounded(cleanSpec(value), 128)
		case "tag", "head", "branch":
			ref = value
		}
	}
	return bounded(cleanSpec(ref), 128)
}

var shortcutHosts = map[string]string{
	"github:":    "https://github.com/",
	"gitlab:":    "https://gitlab.com/",
	"bitbucket:": "https://bitbucket.org/",
	"gist:":      "https://gist.github.com/",
}

// gitSource reports whether a spec asks for a git repository, and if so which
// one and at which ref.
func gitSource(spec string) (address, ref string, ok bool) {
	base, fragment, _ := strings.Cut(strings.TrimSpace(spec), "#")
	lower := strings.ToLower(base)
	for shortcut, host := range shortcutHosts {
		if strings.HasPrefix(lower, shortcut) {
			return sourceAddress(host + base[len(shortcut):]), gitRef(fragment), true
		}
	}
	switch {
	case strings.HasPrefix(lower, "git+"), strings.HasPrefix(lower, "git://"),
		strings.HasPrefix(lower, "ssh://"), strings.HasPrefix(lower, "git@"):
	case (strings.HasPrefix(lower, "http://") || strings.HasPrefix(lower, "https://")) &&
		(strings.HasSuffix(beforeQuery(lower), ".git") || strings.HasPrefix(fragment, "commit=")):
	default:
		return "", "", false
	}
	// Cut at "#", a password with that sign would leave pieces in both parts.
	if passwordSpills(spec) {
		return unreadableAddress, "", true
	}
	return sourceAddress(base), gitRef(fragment), true
}

func beforeQuery(address string) string {
	before, _, _ := strings.Cut(address, "?")
	return before
}

var archiveExtensions = []string{".tar.gz", ".tar.bz2", ".tar.xz", ".tgz", ".zip", ".tar"}

func trimArchiveExtension(name string) string {
	for _, extension := range archiveExtensions {
		if trimmed, ok := strings.CutSuffix(name, extension); ok {
			return trimmed
		}
	}
	return name
}

// archiveSource reports whether an address downloads a snapshot of a git
// repository, and if so of which one and at which ref.
func archiveSource(address string) (repository, ref string, ok bool) {
	u, err := url.Parse(address)
	if err != nil || (u.Scheme != "https" && u.Scheme != "http") {
		return "", "", false
	}
	removeDotSegments(u)
	host := strings.ToLower(u.Hostname())
	parts := strings.Split(strings.Trim(u.Path, "/"), "/")
	// An address that may lead somewhere else is not read as a repository.
	if hasDotSegment(parts) || strings.Contains(u.Path, `\`) {
		return "", "", false
	}
	switch {
	case host == "codeload.github.com" && len(parts) >= 4:
		return u.Scheme + "://github.com/" + parts[0] + "/" + parts[1], trimArchiveExtension(parts[len(parts)-1]), true
	case host == "github.com" && len(parts) >= 4 && parts[2] == "archive":
		return u.Scheme + "://github.com/" + parts[0] + "/" + parts[1], trimArchiveExtension(parts[len(parts)-1]), true
	}
	if before, after, found := strings.Cut(u.Path, "/-/archive/"); found {
		ref, _, _ := strings.Cut(after, "/")
		u.Path, u.RawPath = before, ""
		return sourceAddress(u.String()), trimArchiveExtension(ref), true
	}
	return "", "", false
}

// registryTarball reports whether an address has the form registries use for
// their downloads.
func registryTarball(address string) bool {
	u, err := url.Parse(address)
	if err != nil {
		return false
	}
	host := strings.ToLower(u.Hostname())
	return officialAddress(EcosystemNPM, address) || host == "npm.pkg.github.com" ||
		(strings.Contains(u.Path, "/-/") && strings.HasSuffix(u.Path, ".tgz"))
}

var driveLetter = regexp.MustCompile(`^[A-Za-z]:`)

// localPath resolves a path written in a file of the repository. It reports
// whether the result is outside the repository.
func localPath(fromFile, p string) (string, bool) {
	p = strings.ReplaceAll(strings.TrimSpace(p), `\`, "/")
	if p == "" {
		return ".", false
	}
	if strings.HasPrefix(p, "/") || strings.HasPrefix(p, "~") || strings.HasPrefix(p, "$") ||
		strings.HasPrefix(p, "%") || driveLetter.MatchString(p) {
		return bounded(p, maxText), true
	}
	joined := path.Join(path.Dir(fromFile), p)
	return bounded(joined, maxText), joined == ".." || strings.HasPrefix(joined, "../")
}

// isPathSpec reports whether a version spec is written as a path.
func isPathSpec(s string) bool {
	return s == "." || s == ".." || strings.HasPrefix(s, "./") || strings.HasPrefix(s, "../") ||
		strings.HasPrefix(s, `.\`) || strings.HasPrefix(s, `..\`) || strings.HasPrefix(s, "/") ||
		strings.HasPrefix(s, "~/") || driveLetter.MatchString(s)
}
