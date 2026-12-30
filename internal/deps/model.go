// Package deps reads the dependency files of a repository, decides how risky the
// source of each dependency is, and applies the allow and deny policy.
//
// Nothing here runs a package manager or repository code, and no address found
// in a file is ever requested. The only outgoing requests are lookups of public
// package names at deps.dev and OSV.
package deps

// Ecosystems.
const (
	EcosystemNPM      = "npm"
	EcosystemPip      = "pip"
	EcosystemGo       = "go"
	EcosystemMaven    = "maven" // Gradle builds use Maven packages
	EcosystemNuGet    = "nuget"
	EcosystemCargo    = "cargo"
	EcosystemRubyGems = "rubygems"
	EcosystemComposer = "composer"
	EcosystemGit      = "git" // submodules
)

// Ecosystems lists every ecosystem a dependency can belong to.
var Ecosystems = []string{
	EcosystemNPM, EcosystemPip, EcosystemGo, EcosystemMaven, EcosystemNuGet,
	EcosystemCargo, EcosystemRubyGems, EcosystemComposer, EcosystemGit,
}

// Source types: where a dependency comes from.
const (
	SourceRegistry  = "registry"
	SourceGit       = "git"
	SourceURL       = "url"
	SourcePath      = "path"
	SourceWorkspace = "workspace"
	SourceUnknown   = "unknown"
)

// Scopes: what a dependency is used for.
const (
	ScopeRuntime    = "runtime"
	ScopeDev        = "dev"
	ScopeOptional   = "optional"
	ScopePeer       = "peer"
	ScopeBuild      = "build"
	ScopeConstraint = "constraint"
	ScopeOverride   = "override"
	ScopeReplace    = "replace"
	ScopeManaged    = "managed"
	ScopeRepository = "repository"
	ScopeSubmodule  = "submodule"
)

// Answers of the public package index. An empty value means it was not asked.
const (
	LookupFound    = "found"
	LookupNotFound = "not_found"
	LookupUnknown  = "unknown"
)

// Advisory is a report of a malicious package.
type Advisory struct {
	ID      string `json:"id"`
	Summary string `json:"summary,omitempty"`
	// Confirmed says that the report covers the version in use. It is false when
	// that version is not known and only some versions are affected.
	Confirmed bool `json:"confirmed"`
}

// Dependency is one dependency declaration.
type Dependency struct {
	Ecosystem string
	Name      string
	Spec      string // the version or source as written, without credentials
	Version   string // the exact version, when it is known
	// SourceType is one of the Source constants.
	SourceType string
	// SourceURL is the address without user, password, query and fragment. It is
	// empty for the default registry, and a repository path for SourcePath.
	SourceURL string
	File      string
	Line      int
	Direct    bool
	Scope     string

	ExtraSources []string // further places the package may be fetched from
	Replaces     string   // the package or module this one stands in for
	GitRef       string
	Pinned       bool // the git ref is a full commit
	OutsideRepo  bool // the path leaves the repository
	Note         string
	OwnPackage   bool // the repository itself defines a package of this name
	PrivateScope bool // the npm scope has a private registry in the repository

	Lookup     string
	Advisories []Advisory

	owner   string // the workspace folder an npm lockfile entry belongs to
	public  bool   // a lockfile shows that it is on the public registry
	checked bool   // its advisories were looked up successfully
}

// Severity ranks a verdict. A higher value is worse.
type Severity int

const (
	Info Severity = iota
	Low
	Medium
	High
	Critical
)

var severityNames = [...]string{"info", "low", "medium", "high", "critical"}

func (s Severity) String() string {
	if s < Info || s > Critical {
		return "info"
	}
	return severityNames[s]
}

// ParseSeverity returns the severity with the given name.
func ParseSeverity(name string) (Severity, bool) {
	for i, n := range severityNames {
		if n == name {
			return Severity(i), true
		}
	}
	return Info, false
}

func (s Severity) raise() Severity { return min(s+1, Critical) }

// Categories of verdicts.
const (
	CategoryMalicious          = "malicious"
	CategoryDenied             = "denied"
	CategoryConfusion          = "dependency_confusion"
	CategoryUnapprovedRegistry = "unapproved_registry"
	CategoryNotFound           = "not_found"
	CategoryLocalOutside       = "local_outside_repo"
	CategoryDirectSource       = "direct_source"
	CategoryAmbiguousSource    = "ambiguous_source"
	CategoryPossiblyMalicious  = "possibly_malicious"
	CategoryNotAllowed         = "not_allowed"
	CategoryUnknown            = "unknown"
	CategoryOfficial           = "official"
	CategoryApproved           = "approved"
	CategoryLocal              = "local"
)

// Categories lists every category a verdict can have.
var Categories = []string{
	CategoryMalicious, CategoryDenied, CategoryConfusion, CategoryUnapprovedRegistry,
	CategoryNotFound, CategoryLocalOutside, CategoryDirectSource, CategoryAmbiguousSource,
	CategoryPossiblyMalicious, CategoryNotAllowed, CategoryUnknown, CategoryOfficial,
	CategoryApproved, CategoryLocal,
}

// Verdict is what the policy says about a dependency.
type Verdict struct {
	Severity Severity
	Category string
	Reason   string
	RuleID   int64 // the rule that decided, or 0
}
