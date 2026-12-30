package deps

import (
	"errors"
	"net/url"
	"path"
	"regexp"
	"slices"
	"strings"
	"time"
)

// Modes of the policy.
const (
	ModeMonitor = "monitor" // report what is risky
	ModeStrict  = "strict"  // report everything that is not explicitly allowed
)

// Actions of a rule.
const (
	ActionAllow = "allow"
	ActionDeny  = "deny"
)

// What the value of a rule is compared with.
const (
	MatchRegistryHost = "registry_host"
	MatchURLPrefix    = "url_prefix"
	MatchGitOwner     = "git_owner"
	MatchPackageExact = "package_exact"
	MatchPackageGlob  = "package_glob"
	// MatchAdvisory is an exception for one advisory about one version.
	MatchAdvisory = "advisory"
)

// MatchTypes lists every match type a rule can have.
var MatchTypes = []string{
	MatchRegistryHost, MatchURLPrefix, MatchGitOwner, MatchPackageExact, MatchPackageGlob, MatchAdvisory,
}

const maxRuleText = 500

// Rule allows or denies dependencies.
type Rule struct {
	ID        int64      `json:"id"`
	Action    string     `json:"action"`
	Ecosystem string     `json:"ecosystem"` // empty: every ecosystem
	MatchType string     `json:"match_type"`
	Value     string     `json:"value"`
	Version   string     `json:"version"`    // empty: every version
	ProjectID int64      `json:"project_id"` // 0: every project
	Reason    string     `json:"reason"`
	CreatedBy string     `json:"created_by"`
	ExpiresAt *time.Time `json:"expires_at"`
	Enabled   bool       `json:"enabled"`
	CreatedAt time.Time  `json:"created_at"`
	// ProjectName is filled in for display.
	ProjectName string `json:"project_name,omitempty"`
}

// Pattern is a name pattern of internal packages, such as "@myorg/*".
type Pattern struct {
	ID        int64     `json:"id"`
	Ecosystem string    `json:"ecosystem"` // empty: every ecosystem
	Pattern   string    `json:"pattern"`
	Note      string    `json:"note"`
	CreatedBy string    `json:"created_by"`
	CreatedAt time.Time `json:"created_at"`
}

// Policy is everything that decides about a dependency.
type Policy struct {
	Mode     string
	Rules    []Rule
	Internal []Pattern
	// TrustedHosts are allowed for every project.
	TrustedHosts []string
	// PrivateHosts are the organisation's own; names on them are never sent out.
	PrivateHosts []string
	Now          time.Time
}

var (
	hostName   = regexp.MustCompile(`^[a-z0-9]([a-z0-9\-]*[a-z0-9])?(\.[a-z0-9]([a-z0-9\-]*[a-z0-9])?)*$`)
	advisoryID = regexp.MustCompile(`^MAL-[A-Za-z0-9\-]+$`)
)

func hasControlCharacter(s string) bool {
	return strings.IndexFunc(s, func(r rune) bool { return r < 0x20 || r == 0x7f }) >= 0
}

// Normalize checks a rule given by a user and brings its value to the form it
// is compared in.
func (r *Rule) Normalize(now time.Time) error {
	r.Value = strings.TrimSpace(r.Value)
	r.Version = strings.TrimSpace(r.Version)
	r.Reason = strings.TrimSpace(r.Reason)
	switch {
	case r.Action != ActionAllow && r.Action != ActionDeny:
		return errors.New("action must be allow or deny")
	case r.Ecosystem != "" && !slices.Contains(Ecosystems, r.Ecosystem):
		return errors.New("unknown ecosystem")
	case !slices.Contains(MatchTypes, r.MatchType):
		return errors.New("unknown match type")
	case r.Value == "" || len(r.Value) > maxRuleText || hasControlCharacter(r.Value):
		return errors.New("a value of at most 500 characters is required")
	case len(r.Version) > 128 || hasControlCharacter(r.Version):
		return errors.New("the version is too long or not text")
	case r.Reason == "" || len(r.Reason) > maxRuleText:
		return errors.New("a reason of at most 500 characters is required")
	case r.ExpiresAt != nil && !r.ExpiresAt.After(now):
		return errors.New("the expiry must be in the future")
	case r.ProjectID < 0:
		return errors.New("invalid project")
	}

	switch r.MatchType {
	case MatchRegistryHost:
		host := strings.TrimSuffix(strings.ToLower(r.Value), ".")
		if !hostName.MatchString(host) {
			return errors.New("the value must be a host name such as registry.example.com")
		}
		r.Value = host
	case MatchURLPrefix:
		u, err := url.Parse(r.Value)
		if err != nil || u.User != nil || u.Host == "" || u.RawQuery != "" || u.Fragment != "" ||
			!slices.Contains([]string{"http", "https", "ssh", "git"}, strings.ToLower(u.Scheme)) {
			return errors.New("the value must be an address such as https://host/path, without user or query")
		}
		if r.Value = sourceAddress(r.Value); unreliable(r.Value) {
			return errors.New("the address cannot be read")
		}
	case MatchGitOwner:
		parts := strings.Split(strings.Trim(r.Value, "/"), "/")
		// "%" too: addresses are compared decoded, so an encoded owner matches nothing.
		if strings.ContainsAny(r.Value, "@?#:*% ") || len(parts) < 2 || slices.Contains(parts, "") ||
			!hostName.MatchString(strings.ToLower(parts[0])) {
			return errors.New("the value must be host/owner, such as github.com/myorg")
		}
		parts[0] = strings.ToLower(parts[0])
		r.Value = strings.Join(parts, "/")
	case MatchPackageExact:
		if strings.ContainsAny(r.Value, "* ") {
			return errors.New("the value must be one package name; use package_glob for a pattern")
		}
	case MatchPackageGlob:
		if !strings.Contains(r.Value, "*") || strings.Trim(r.Value, "*") == "" || strings.Contains(r.Value, " ") {
			return errors.New("the pattern needs a * and part of a name")
		}
	case MatchAdvisory:
		switch {
		case r.Action != ActionAllow:
			return errors.New("a rule about an advisory can only allow")
		case !advisoryID.MatchString(r.Value):
			return errors.New("the value must be an advisory ID starting with MAL-")
		case r.Version == "":
			return errors.New("an exception needs the version it is for")
		}
	}
	return nil
}

// Normalize checks a pattern given by a user.
func (p *Pattern) Normalize() error {
	p.Pattern = strings.TrimSpace(p.Pattern)
	p.Note = strings.TrimSpace(p.Note)
	switch {
	case p.Ecosystem != "" && !slices.Contains(Ecosystems, p.Ecosystem):
		return errors.New("unknown ecosystem")
	case p.Pattern == "" || len(p.Pattern) > 200 || strings.ContainsAny(p.Pattern, " \t\r\n") ||
		hasControlCharacter(p.Pattern) || strings.Trim(p.Pattern, "*") == "":
		return errors.New("a package name or pattern such as @myorg/* is required")
	case len(p.Note) > maxRuleText:
		return errors.New("the note is too long")
	}
	return nil
}

var pipSeparators = regexp.MustCompile(`[-_.]+`)

// canonicalName is the form in which the names of an ecosystem are compared.
func canonicalName(ecosystem, name string) string {
	switch ecosystem {
	case EcosystemPip:
		return pipSeparators.ReplaceAllString(strings.ToLower(name), "-")
	case EcosystemNPM, EcosystemComposer, EcosystemNuGet, EcosystemCargo:
		return strings.ToLower(name)
	}
	return name
}

func normalVersion(ecosystem, version string) string {
	if ecosystem == EcosystemGo {
		return strings.TrimPrefix(version, "v")
	}
	return version
}

// globMatch matches a pattern in which "*" stands for any text.
func globMatch(pattern, value string) bool {
	parts := strings.Split(pattern, "*")
	if len(parts) == 1 {
		return pattern == value
	}
	value, found := strings.CutPrefix(value, parts[0])
	if !found {
		return false
	}
	for _, part := range parts[1 : len(parts)-1] {
		i := strings.Index(value, part)
		if i < 0 {
			return false
		}
		value = value[i+len(part):]
	}
	return strings.HasSuffix(value, parts[len(parts)-1])
}

// hostPort is the host of a URL with its port, unless that is the default one.
func hostPort(u *url.URL) string {
	host := strings.TrimSuffix(strings.ToLower(u.Hostname()), ".")
	switch port := u.Port(); {
	case port == "", port == "443" && u.Scheme == "https", port == "80" && u.Scheme == "http",
		port == "22" && u.Scheme == "ssh":
		return host
	default:
		return host + ":" + port
	}
}

// The path of a rule or an address can be read in two ways: as a client sends
// it, where an escaped "/" stays inside its segment, and decoded, with "." and
// ".." resolved, as some servers do. An allow rule takes the first and only an
// address that means one thing; a deny rule takes either.
func pathAsWritten(u *url.URL) []string {
	var segments []string
	for _, segment := range strings.Split(u.EscapedPath(), "/") {
		if decoded, err := url.PathUnescape(segment); err == nil {
			segment = decoded
		}
		if segment != "" {
			segments = append(segments, segment)
		}
	}
	return segments
}

func pathDecoded(u *url.URL) []string {
	cleaned := strings.Trim(path.Clean("/"+strings.ReplaceAll(u.Path, `\`, "/")), "/")
	if cleaned == "" {
		return nil
	}
	return strings.Split(cleaned, "/")
}

// ambiguousPath reports whether servers may disagree about what a path names:
// it holds "." or "..", or a "\", possibly behind an escape.
func ambiguousPath(u *url.URL) bool {
	return strings.Contains(u.Path, `\`) || hasDotSegment(strings.Split(u.Path, "/"))
}

// below reports whether a path starts with all the segments of another.
func below(have, want []string, same func(a, b string) bool) bool {
	return len(have) >= len(want) && slices.EqualFunc(have[:len(want)], want, same)
}

// sameName compares names as code hosts do.
func sameName(a, b string) bool {
	return strings.EqualFold(strings.TrimSuffix(a, ".git"), strings.TrimSuffix(b, ".git"))
}

// prefixMatch reports whether an address is below another one, in whole path
// segments. Allowing takes the same scheme, host and port. Denying covers every
// way of fetching from the host, and every port unless the rule names one.
func prefixMatch(address, prefix string, deny bool) bool {
	a, errAddress := url.Parse(address)
	p, errPrefix := url.Parse(prefix)
	if errAddress != nil || errPrefix != nil || a.Host == "" {
		return false
	}
	if deny {
		if hostOf(address) != hostOf(prefix) || (hostPort(p) != hostOf(prefix) && hostPort(a) != hostPort(p)) {
			return false
		}
		return below(pathAsWritten(a), pathAsWritten(p), sameName) || below(pathDecoded(a), pathDecoded(p), sameName)
	}
	if !strings.EqualFold(a.Scheme, p.Scheme) || hostPort(a) != hostPort(p) || ambiguousPath(a) {
		return false
	}
	return below(pathAsWritten(a), pathAsWritten(p), func(have, want string) bool { return have == want })
}

// ownerMatch reports whether an address belongs to "host/owner[/group]".
func ownerMatch(address, owner string, deny bool) bool {
	want := strings.Split(owner, "/")
	if hostOf(address) != want[0] {
		return false
	}
	u, err := url.Parse(address)
	if err != nil {
		return false
	}
	if deny {
		return below(pathAsWritten(u), want[1:], sameName) || below(pathDecoded(u), want[1:], sameName)
	}
	return !ambiguousPath(u) && below(pathAsWritten(u), want[1:], sameName)
}

// effectiveURL is where a dependency is fetched from in the first place.
func effectiveURL(d *Dependency) string {
	if d.SourceURL != "" || d.SourceType != SourceRegistry {
		return d.SourceURL
	}
	if d.Ecosystem == EcosystemGo {
		return "https://" + d.Name
	}
	return defaultRegistry[d.Ecosystem]
}

func sources(d *Dependency) []string {
	return append([]string{effectiveURL(d)}, d.ExtraSources...)
}

func (r *Rule) matches(d *Dependency, address string) bool {
	if r.Ecosystem != "" && r.Ecosystem != d.Ecosystem {
		return false
	}
	if r.Version != "" && normalVersion(d.Ecosystem, r.Version) != normalVersion(d.Ecosystem, d.Version) {
		return false
	}
	switch r.MatchType {
	case MatchRegistryHost:
		return hostOf(address) == r.Value
	case MatchURLPrefix:
		return prefixMatch(address, r.Value, r.Action == ActionDeny)
	case MatchGitOwner:
		// Go modules are named after the repository they come from, and some
		// lockfiles record addresses on code hosts for registry packages.
		if d.SourceType == SourceGit || d.SourceType == SourceURL ||
			(d.Ecosystem == EcosystemGo && d.SourceType == SourceRegistry) ||
			slices.Contains(codeHosts, hostOf(address)) {
			return ownerMatch(address, r.Value, r.Action == ActionDeny)
		}
	case MatchPackageExact:
		return canonicalName(d.Ecosystem, d.Name) == canonicalName(d.Ecosystem, r.Value)
	case MatchPackageGlob:
		return globMatch(canonicalName(d.Ecosystem, r.Value), canonicalName(d.Ecosystem, d.Name))
	}
	return false
}

func (p *Policy) active(r *Rule, projectID int64) bool {
	return r.Enabled && (r.ExpiresAt == nil || r.ExpiresAt.After(p.Now)) &&
		(r.ProjectID == 0 || r.ProjectID == projectID)
}

func (p *Policy) deny(d *Dependency, projectID int64) *Rule {
	for i := range p.Rules {
		r := &p.Rules[i]
		if r.Action != ActionDeny || !p.active(r, projectID) {
			continue
		}
		for _, address := range sources(d) {
			if r.matches(d, address) {
				return r
			}
		}
	}
	return nil
}

// allows reports whether some rule approves fetching a dependency from an
// address.
func (p *Policy) allows(d *Dependency, address string, projectID int64) bool {
	for i := range p.Rules {
		r := &p.Rules[i]
		if r.Action == ActionAllow && r.MatchType != MatchAdvisory && p.active(r, projectID) && r.matches(d, address) {
			return true
		}
	}
	return false
}

func (p *Policy) trusted(host string) bool {
	return host != "" && slices.ContainsFunc(p.TrustedHosts, func(trusted string) bool {
		return strings.EqualFold(trusted, host)
	})
}

// approvedExtra reports whether an additional source needs no attention.
func (p *Policy) approvedExtra(d *Dependency, address string, projectID int64) bool {
	return expectedDownload(d, address) || p.trusted(hostOf(address)) || p.allows(d, address, projectID)
}

func (p *Policy) extrasApproved(d *Dependency, projectID int64) bool {
	for _, address := range d.ExtraSources {
		if !p.approvedExtra(d, address, projectID) {
			return false
		}
	}
	return true
}

// allow returns the rule of one scope, 0 for the global one, that approves a
// dependency and all the places it may come from.
func (p *Policy) allow(d *Dependency, scope, projectID int64) *Rule {
	for i := range p.Rules {
		r := &p.Rules[i]
		if r.Action != ActionAllow || r.MatchType == MatchAdvisory || r.ProjectID != scope ||
			!p.active(r, projectID) || !r.matches(d, effectiveURL(d)) {
			continue
		}
		if p.extrasApproved(d, projectID) {
			return r
		}
	}
	return nil
}

// exception returns the rule that suppresses an advisory for the version used.
func (p *Policy) exception(advisory string, d *Dependency, projectID int64) *Rule {
	for i := range p.Rules {
		r := &p.Rules[i]
		if r.Action == ActionAllow && r.MatchType == MatchAdvisory && r.Value == advisory && p.active(r, projectID) &&
			(r.Ecosystem == "" || r.Ecosystem == d.Ecosystem) && r.Version != "" &&
			normalVersion(d.Ecosystem, r.Version) == normalVersion(d.Ecosystem, d.Version) {
			return r
		}
	}
	return nil
}

func (p *Policy) internalName(d *Dependency) *Pattern {
	for i := range p.Internal {
		pattern := &p.Internal[i]
		if (pattern.Ecosystem == "" || pattern.Ecosystem == d.Ecosystem) &&
			globMatch(canonicalName(d.Ecosystem, pattern.Pattern), canonicalName(d.Ecosystem, d.Name)) {
			return pattern
		}
	}
	return nil
}

// fromPublicRegistry reports whether a public registry is searched for a
// dependency.
func fromPublicRegistry(d *Dependency) bool {
	if d.SourceType != SourceRegistry || d.Ecosystem == EcosystemGo || d.Ecosystem == EcosystemGit {
		return false
	}
	official := func(address string) bool { return officialAddress(d.Ecosystem, address) }
	return d.SourceURL == "" || official(d.SourceURL) || slices.ContainsFunc(d.ExtraSources, official)
}

// Evaluate decides about one dependency of a project. The order is: deny rules,
// reports of malicious packages, internal names on public registries, rules of
// the project, global rules and trusted hosts, and then the source itself.
func (p *Policy) Evaluate(d Dependency, projectID int64) Verdict {
	if rule := p.deny(&d, projectID); rule != nil {
		return Verdict{Severity: Critical, Category: CategoryDenied,
			Reason: bounded("Denied by rule: "+rule.Reason, maxText), RuleID: rule.ID}
	}

	var excepted *Rule
	var possible []string
	for _, advisory := range d.Advisories {
		if rule := p.exception(advisory.ID, &d, projectID); rule != nil {
			excepted = rule
			continue
		}
		if advisory.Confirmed {
			reason := "Reported as malicious: " + advisory.ID
			if advisory.Summary != "" {
				reason += " (" + advisory.Summary + ")"
			}
			return Verdict{Severity: Critical, Category: CategoryMalicious, Reason: bounded(reason, maxText)}
		}
		if len(possible) < 5 {
			possible = append(possible, advisory.ID)
		}
	}

	if pattern := p.internalName(&d); pattern != nil && fromPublicRegistry(&d) {
		return Verdict{Severity: Critical, Category: CategoryConfusion,
			Reason: "Internal package (" + pattern.Pattern + ") fetched from a public registry"}
	}

	var rule *Rule
	if projectID != 0 {
		rule = p.allow(&d, projectID, projectID)
	}
	if rule == nil {
		rule = p.allow(&d, 0, projectID)
	}
	var verdict Verdict
	switch {
	case slices.ContainsFunc(sources(&d), unreliable):
		verdict = Verdict{Severity: High, Category: CategoryAmbiguousSource,
			Reason: "An address cannot be read reliably, so nothing can approve it"}
	case rule != nil:
		verdict = Verdict{Severity: Info, Category: CategoryApproved, Reason: "Approved by rule: " + rule.Reason, RuleID: rule.ID}
	case d.SourceType != SourcePath && d.SourceType != SourceWorkspace &&
		p.trusted(hostOf(effectiveURL(&d))) && p.extrasApproved(&d, projectID):
		verdict = Verdict{Severity: Info, Category: CategoryApproved, Reason: "The source is a trusted host"}
	default:
		verdict = p.classify(&d, projectID)
	}

	// Plain HTTP and a ref that can move raise the verdict by one level.
	switch {
	case slices.ContainsFunc(sources(&d), insecureAddress):
		verdict.Severity = verdict.Severity.raise()
		verdict.Reason += "; fetched without encryption"
	case d.SourceType == SourceGit && !d.Pinned:
		verdict.Severity = verdict.Severity.raise()
		verdict.Reason += "; the git ref is not pinned to a full commit"
	}

	if p.Mode == ModeStrict && verdict.Category != CategoryApproved && verdict.Category != CategoryLocal &&
		verdict.Severity < Medium {
		verdict = Verdict{Severity: Medium, Category: CategoryNotAllowed, Reason: "Not explicitly allowed (strict mode)"}
	}
	if len(possible) > 0 {
		reason := "Some versions are reported as malicious (" + strings.Join(possible, ", ") + ") and the version used is not known"
		if verdict.Severity < Medium {
			verdict = Verdict{Severity: Medium, Category: CategoryPossiblyMalicious, Reason: reason}
		} else {
			verdict.Reason += "; " + reason
		}
	}
	if excepted != nil {
		verdict.Reason += "; " + excepted.Value + " is excepted by a rule"
		if verdict.RuleID == 0 {
			verdict.RuleID = excepted.ID
		}
	}
	verdict.Reason = bounded(verdict.Reason, maxText)
	return verdict
}

func hostOrAddress(address string) string {
	if host := hostOf(address); host != "" {
		return host
	}
	return address
}

// classify judges a dependency by its source alone.
func (p *Policy) classify(d *Dependency, projectID int64) Verdict {
	verdict := func(severity Severity, category, reason string) Verdict {
		return Verdict{Severity: severity, Category: category, Reason: reason}
	}
	switch d.SourceType {
	case SourcePath:
		if d.OutsideRepo {
			return verdict(High, CategoryLocalOutside, "Points to a folder outside the repository")
		}
		return verdict(Info, CategoryLocal, "Folder inside the repository")
	case SourceWorkspace:
		return verdict(Info, CategoryLocal, "Part of this repository")
	case SourceGit:
		return verdict(Medium, CategoryDirectSource, "Fetched straight from a git repository")
	case SourceURL:
		return verdict(Medium, CategoryDirectSource, "Downloaded from an address, not from a registry")
	case SourceRegistry:
	default:
		return verdict(Low, CategoryUnknown, "The source could not be determined")
	}
	if d.SourceURL != "" && !officialAddress(d.Ecosystem, d.SourceURL) {
		return verdict(High, CategoryUnapprovedRegistry, "Comes from a registry that is not approved: "+hostOrAddress(d.SourceURL))
	}
	if d.PrivateScope && d.SourceURL != "" {
		return verdict(Critical, CategoryConfusion, "Its scope has a private registry, but it is fetched from a public one")
	}
	for _, address := range d.ExtraSources {
		if !p.approvedExtra(d, address, projectID) {
			return verdict(Medium, CategoryAmbiguousSource, "May also be fetched from "+hostOrAddress(address))
		}
	}
	// A name that is withheld from the public index is never called official.
	switch {
	case d.Replaces != "" && d.Ecosystem == EcosystemGo:
		return verdict(Medium, CategoryDirectSource, "Replaces "+d.Replaces+" with another module")
	case d.Replaces != "":
		return verdict(Medium, CategoryDirectSource, "Installed in place of "+d.Replaces)
	case d.PrivateScope:
		return verdict(Low, CategoryUnknown, "Not checked: its scope has a private registry in this repository")
	case d.OwnPackage && d.SourceURL == "":
		return verdict(Low, CategoryUnknown, "Not checked: the repository itself defines a package of this name")
	case d.Lookup == LookupNotFound:
		return verdict(High, CategoryNotFound, "Not found in the public package index")
	case d.Lookup == LookupUnknown && d.Ecosystem == EcosystemComposer && d.Note != "":
		return verdict(Low, CategoryUnknown, "Not verified: "+d.Note)
	case d.Lookup == LookupUnknown:
		return verdict(Low, CategoryUnknown, "Could not be checked against the public package index")
	case d.Lookup == "":
		return verdict(Info, CategoryOfficial, "From the public registry; not checked against the package index")
	}
	return verdict(Info, CategoryOfficial, "From the public registry")
}

func privateDomain(host string) bool {
	for _, suffix := range []string{".local", ".internal", ".lan", ".corp", ".intranet", ".home.arpa"} {
		if strings.HasSuffix(host, suffix) {
			return true
		}
	}
	return false
}

// Private reports whether the name of a dependency must not be sent to a public
// service: it names something internal, or does not come from a public
// registry.
func (p *Policy) Private(d Dependency) bool {
	switch {
	case d.SourceType != SourceRegistry, d.Ecosystem == EcosystemGit, d.PrivateScope, p.internalName(&d) != nil:
		return true
	case d.OwnPackage && !officialAddress(d.Ecosystem, d.SourceURL), d.Replaces != "" && d.Ecosystem == EcosystemGo:
		return true
	case d.SourceURL != "" && !officialAddress(d.Ecosystem, d.SourceURL):
		return true
	}
	for _, address := range d.ExtraSources {
		if !expectedDownload(&d, address) {
			return true
		}
	}
	if d.Ecosystem == EcosystemGo {
		// A module path starts with the host it is fetched from.
		host, _, _ := strings.Cut(strings.ToLower(d.Name), "/")
		return !strings.Contains(host, ".") || privateDomain(host) || p.trusted(host) ||
			slices.ContainsFunc(p.PrivateHosts, func(private string) bool { return strings.EqualFold(private, host) })
	}
	return false
}
