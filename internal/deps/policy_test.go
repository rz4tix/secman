package deps

import (
	"testing"
	"time"
)

func registryDependency(name string) Dependency {
	return Dependency{Ecosystem: EcosystemNPM, Name: name, Version: "1.0.0", SourceType: SourceRegistry, File: "package.json"}
}

func rule(id int64, action, match, value string) Rule {
	return Rule{ID: id, Action: action, MatchType: match, Value: value, Reason: "because", Enabled: true}
}

func expect(t *testing.T, label string, got Verdict, category string, severity Severity, ruleID int64) {
	t.Helper()
	if got.Category != category || got.Severity != severity || got.RuleID != ruleID {
		t.Errorf("%s: %s %s (rule %d: %s), want %s %s (rule %d)",
			label, got.Severity, got.Category, got.RuleID, got.Reason, severity, category, ruleID)
	}
}

// Hosts are compared as parsed, never as text.
func TestSpoofedHosts(t *testing.T) {
	spoofed := []string{
		"https://registry.npmjs.org.evil.com/x/-/x-1.tgz",
		"https://registry.npmjs.org@evil.com/x/-/x-1.tgz",
		`https://registry.npmjs.org\@evil.com/x/-/x-1.tgz`,
		"https://evil.com/registry.npmjs.org/x/-/x-1.tgz",
		"https://evil.com/?u=https://registry.npmjs.org/",
		"https://notregistry.npmjs.org.attacker.example/x",
	}
	p := &Policy{Now: time.Now(), Rules: []Rule{rule(1, ActionAllow, MatchRegistryHost, "registry.npmjs.org")}}
	for _, address := range spoofed {
		clean := sourceAddress(address)
		if officialAddress(EcosystemNPM, clean) {
			t.Errorf("%s taken for the npm registry", address)
		}
		d := registryDependency("x")
		d.SourceURL = clean
		want := CategoryUnapprovedRegistry
		if clean == unreadableAddress {
			want = CategoryAmbiguousSource
		}
		expect(t, address, p.Evaluate(d, 1), want, High, 0)
	}
	for _, address := range []string{"https://registry.npmjs.org/x", "https://REGISTRY.npmjs.org./x"} {
		if !officialAddress(EcosystemNPM, sourceAddress(address)) {
			t.Errorf("%s not taken for the npm registry", address)
		}
	}

	prefix := rule(2, ActionAllow, MatchURLPrefix, "https://repo.example.com/npm")
	p = &Policy{Now: time.Now(), Rules: []Rule{prefix}}
	for address, allowed := range map[string]bool{
		"https://repo.example.com/npm/x":          true,
		"https://repo.example.com:443/npm/x":      true,
		"https://repo.example.com/npm-evil/x":     false,
		"https://repo.example.com/npm/../other/x": false,
		"http://repo.example.com/npm/x":           false,
		"https://repo.example.com.evil.com/npm/x": false,
	} {
		d := registryDependency("x")
		d.SourceURL = address
		if got := p.Evaluate(d, 1).Category == CategoryApproved; got != allowed {
			t.Errorf("url prefix on %s: allowed %v, want %v", address, got, allowed)
		}
	}
}

func TestPrecedence(t *testing.T) {
	const private = "https://npm.corp.example/"
	internal := Pattern{ID: 1, Pattern: "@myorg/*"}
	projectAllow := rule(10, ActionAllow, MatchPackageExact, "@myorg/lib")
	projectAllow.ProjectID = 7
	globalAllow := rule(11, ActionAllow, MatchPackageGlob, "@myorg/*")
	globalDeny := rule(12, ActionDeny, MatchPackageExact, "@myorg/lib")
	exception := rule(13, ActionAllow, MatchAdvisory, "MAL-2024-1")
	exception.Version = "1.0.0"

	policy := func(rules ...Rule) *Policy {
		return &Policy{Now: time.Now(), Rules: rules, Internal: []Pattern{internal}}
	}
	public := registryDependency("@myorg/lib")
	own := public
	own.SourceURL = private
	malicious := own
	malicious.Advisories = []Advisory{{ID: "MAL-2024-1", Confirmed: true}}

	expect(t, "internal name on the public registry", policy().Evaluate(public, 7), CategoryConfusion, Critical, 0)
	expect(t, "an allow rule does not undo it", policy(projectAllow, globalAllow).Evaluate(public, 7), CategoryConfusion, Critical, 0)
	expect(t, "internal name on its own registry", policy().Evaluate(own, 7), CategoryUnapprovedRegistry, High, 0)
	expect(t, "project allow", policy(projectAllow, globalAllow).Evaluate(own, 7), CategoryApproved, Info, 10)
	expect(t, "global allow", policy(projectAllow, globalAllow).Evaluate(own, 8), CategoryApproved, Info, 11)
	expect(t, "deny wins over allow", policy(projectAllow, globalAllow, globalDeny).Evaluate(own, 7), CategoryDenied, Critical, 12)
	expect(t, "deny wins over malicious", policy(globalDeny).Evaluate(malicious, 7), CategoryDenied, Critical, 12)
	expect(t, "malicious wins over allow", policy(projectAllow, globalAllow).Evaluate(malicious, 7), CategoryMalicious, Critical, 0)
	expect(t, "exception for the advisory and version", policy(exception, globalAllow).Evaluate(malicious, 7), CategoryApproved, Info, 11)

	other := malicious
	other.Version = "1.0.1"
	expect(t, "exception is for one version", policy(exception, globalAllow).Evaluate(other, 7), CategoryMalicious, Critical, 0)

	possible := own
	possible.Version = ""
	possible.Advisories = []Advisory{{ID: "MAL-2024-2"}}
	expect(t, "unknown version of a reported package", policy(globalAllow).Evaluate(possible, 7), CategoryPossiblyMalicious, Medium, 0)
}

func TestClassification(t *testing.T) {
	p := &Policy{Now: time.Now()}
	d := registryDependency("x")
	expect(t, "public registry", p.Evaluate(d, 1), CategoryOfficial, Info, 0)

	d.SourceURL = "http://registry.npmjs.org/x"
	expect(t, "plain http raises", p.Evaluate(d, 1), CategoryOfficial, Low, 0)
	d.SourceURL = "http://npm.corp.example/x"
	expect(t, "plain http private", p.Evaluate(d, 1), CategoryUnapprovedRegistry, Critical, 0)

	git := Dependency{Ecosystem: EcosystemNPM, Name: "x", SourceType: SourceGit, SourceURL: "https://github.com/o/x"}
	expect(t, "ref that can move", p.Evaluate(git, 1), CategoryDirectSource, High, 0)
	git.Pinned = true
	expect(t, "pinned ref", p.Evaluate(git, 1), CategoryDirectSource, Medium, 0)

	d = registryDependency("x")
	d.ExtraSources = []string{"https://other.example.com/"}
	expect(t, "second source", p.Evaluate(d, 1), CategoryAmbiguousSource, Medium, 0)

	d = registryDependency("x")
	d.Lookup = LookupNotFound
	expect(t, "not in the index", p.Evaluate(d, 1), CategoryNotFound, High, 0)
	d.Lookup = LookupUnknown
	expect(t, "lookup failed", p.Evaluate(d, 1), CategoryUnknown, Low, 0)

	path := Dependency{Ecosystem: EcosystemNPM, Name: "x", SourceType: SourcePath, SourceURL: "../x", OutsideRepo: true}
	expect(t, "outside", p.Evaluate(path, 1), CategoryLocalOutside, High, 0)
	path.SourceURL, path.OutsideRepo = "libs/x", false
	expect(t, "inside", p.Evaluate(path, 1), CategoryLocal, Info, 0)

	// Module hosts alone say nothing about a Go module.
	for _, name := range []string{"github.com/o/r", "go.uber.org/zap", "gopkg.in/yaml.v3"} {
		module := Dependency{Ecosystem: EcosystemGo, Name: name, SourceType: SourceRegistry}
		expect(t, name, p.Evaluate(module, 1), CategoryOfficial, Info, 0)
	}

	strict := &Policy{Mode: ModeStrict, Now: time.Now()}
	expect(t, "strict", strict.Evaluate(registryDependency("x"), 1), CategoryNotAllowed, Medium, 0)
	expect(t, "strict keeps local", strict.Evaluate(path, 1), CategoryLocal, Info, 0)
	strict.Rules = []Rule{rule(5, ActionAllow, MatchRegistryHost, "registry.npmjs.org")}
	expect(t, "strict allowed", strict.Evaluate(registryDependency("x"), 1), CategoryApproved, Info, 5)

	trusted := &Policy{Now: time.Now(), TrustedHosts: []string{"code.example.com"}}
	own := Dependency{Ecosystem: EcosystemNPM, Name: "x", SourceType: SourceGit, SourceURL: "https://code.example.com/a/b", Pinned: true}
	expect(t, "trusted host", trusted.Evaluate(own, 1), CategoryApproved, Info, 0)

	owner := &Policy{Now: time.Now(), Rules: []Rule{rule(6, ActionDeny, MatchGitOwner, "github.com/bad")}}
	for name, denied := range map[string]bool{"github.com/bad/x": true, "github.com/BAD/x/v2": true, "github.com/badger/x": false} {
		module := Dependency{Ecosystem: EcosystemGo, Name: name, SourceType: SourceRegistry}
		if got := owner.Evaluate(module, 1).Category == CategoryDenied; got != denied {
			t.Errorf("git owner on %s: denied %v, want %v", name, got, denied)
		}
	}
}

func TestRuleExpiry(t *testing.T) {
	now := time.Now()
	past, future := now.Add(-time.Minute), now.Add(time.Minute)
	deny := rule(1, ActionDeny, MatchPackageExact, "x")

	deny.ExpiresAt = &past
	p := &Policy{Now: now, Rules: []Rule{deny}}
	expect(t, "expired", p.Evaluate(registryDependency("x"), 1), CategoryOfficial, Info, 0)

	deny.ExpiresAt = &future
	p.Rules = []Rule{deny}
	expect(t, "not yet expired", p.Evaluate(registryDependency("x"), 1), CategoryDenied, Critical, 1)

	deny.ExpiresAt, deny.Enabled = nil, false
	p.Rules = []Rule{deny}
	expect(t, "disabled", p.Evaluate(registryDependency("x"), 1), CategoryOfficial, Info, 0)

	other := rule(2, ActionDeny, MatchPackageExact, "x")
	other.ProjectID = 9
	p.Rules = []Rule{other}
	expect(t, "rule of another project", p.Evaluate(registryDependency("x"), 1), CategoryOfficial, Info, 0)
}

func TestRuleValidation(t *testing.T) {
	now := time.Now()
	past := now.Add(-time.Hour)
	advisory := rule(0, ActionAllow, MatchAdvisory, "MAL-2024-1")
	advisory.Version = "1.0.0"
	good := []Rule{
		rule(0, ActionAllow, MatchRegistryHost, "Repo.Example.com."),
		rule(0, ActionDeny, MatchURLPrefix, "https://repo.example.com/npm"),
		rule(0, ActionAllow, MatchGitOwner, "GitHub.com/MyOrg"),
		rule(0, ActionAllow, MatchPackageGlob, "@myorg/*"),
		advisory,
	}
	for _, r := range good {
		if err := r.Normalize(now); err != nil {
			t.Errorf("%s %q: %v", r.MatchType, r.Value, err)
		}
	}
	expired := rule(0, ActionAllow, MatchPackageExact, "x")
	expired.ExpiresAt = &past
	noReason := rule(0, ActionAllow, MatchPackageExact, "x")
	noReason.Reason = " "
	bad := []Rule{
		rule(0, "permit", MatchPackageExact, "x"),
		rule(0, ActionAllow, "regexp", "x"),
		rule(0, ActionAllow, MatchRegistryHost, "https://repo.example.com/"),
		rule(0, ActionAllow, MatchURLPrefix, "https://user:pw@repo.example.com/"),
		rule(0, ActionAllow, MatchGitOwner, "github.com"),
		rule(0, ActionDeny, MatchGitOwner, "github.com/my%20org"),
		rule(0, ActionAllow, MatchPackageGlob, "*"),
		rule(0, ActionDeny, MatchAdvisory, "MAL-2024-1"),
		rule(0, ActionAllow, MatchAdvisory, "MAL-2024-1"),
		expired,
		noReason,
	}
	for _, r := range bad {
		if err := r.Normalize(now); err == nil {
			t.Errorf("%s %s %q accepted", r.Action, r.MatchType, r.Value)
		}
	}
}
