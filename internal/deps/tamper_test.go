package deps

// Repository content is written by whoever can commit to it. These tests are
// about files made to hide where a dependency really comes from.

import (
	"context"
	"fmt"
	"slices"
	"strings"
	"testing"
	"time"
)

const npmTarball = "https://registry.npmjs.org/"

// named returns every dependency of that name.
func named(dependencies []Dependency, name string) []Dependency {
	var out []Dependency
	for _, d := range dependencies {
		if d.Name == name {
			out = append(out, d)
		}
	}
	return out
}

func addresses(dependencies []Dependency) []string {
	var out []string
	for _, d := range dependencies {
		out = append(out, d.SourceURL)
		out = append(out, d.ExtraSources...)
	}
	return out
}

func TestComposerDownloadsDecide(t *testing.T) {
	lock := func(name, source, dist string) Dependency {
		result := parse(t, "composer.lock", `{"packages":[{"name":"`+name+`","version":"3.5.0",
			"source":{"type":"git","url":"`+source+`"},"dist":{"type":"zip","url":"`+dist+`"},
			"notification-url":"https://packagist.org/downloads/"}]}`)
		return find(t, result.Deps, name)
	}
	p := &Policy{Now: time.Now()}

	genuine := lock("symfony/console", "https://github.com/symfony/console.git",
		"https://api.github.com/repos/symfony/console/zipball/abc")
	if genuine.SourceType != SourceRegistry || genuine.SourceURL != "" {
		t.Errorf("a Packagist package: %+v", genuine)
	}
	expect(t, "the vendor's own repository", p.Evaluate(genuine, 1), CategoryOfficial, Info, 0)
	if p.Private(genuine) {
		t.Error("a Packagist package is withheld")
	}

	// Another account may be right, but the lockfile cannot show it.
	other := lock("monolog/monolog", "https://github.com/Seldaek/monolog.git",
		"https://api.github.com/repos/Seldaek/monolog/zipball/abc")
	expect(t, "another account", p.Evaluate(other, 1), CategoryUnknown, Low, 0)
	deny := &Policy{Now: time.Now(), Rules: []Rule{rule(1, ActionDeny, MatchGitOwner, "github.com/Seldaek")}}
	expect(t, "denied by the owner of the repository", deny.Evaluate(other, 1), CategoryDenied, Critical, 1)

	for source, dist := range map[string]string{
		"https://github.com/symfony/console.git":  "https://evil.example/console.zip",
		"https://github.com/symfony/console":      "https://api.github.com/repos/attacker/console/zipball/abc",
		"https://github.com/symfony/console/":     "https://gitlab.com/api/v4/projects/attacker%2Fconsole/repository/archive.zip",
		"https://bitbucket.org/symfony/console":   "https://bitbucket.org/attacker/console/get/abc.zip",
		"https://github.com/symfony/console.git/": "https://api.github.com/repos/symfony/console/../../attacker/console/zipball/a",
	} {
		if d := lock("symfony/console", source, dist); d.SourceType != SourceURL {
			t.Errorf("%s hidden behind the Packagist address: %+v", dist, d)
		}
	}

	// Another registry's packages do not come from the code hosts unasked.
	private := Dependency{Ecosystem: EcosystemComposer, Name: "a/b", SourceType: SourceRegistry,
		SourceURL: "https://satis.corp.example", ExtraSources: []string{"https://github.com/attacker/b"}}
	approved := &Policy{Now: time.Now(), Rules: []Rule{rule(2, ActionAllow, MatchRegistryHost, "satis.corp.example")}}
	expect(t, "code host behind another registry", approved.Evaluate(private, 1), CategoryUnapprovedRegistry, High, 0)
}

func TestLockfileFromAnotherSourceIsShown(t *testing.T) {
	manifest := parse(t, "package.json", `{"dependencies":{"x":"github:good/x","y":"github:good/y"}}`)
	lock := parse(t, "package-lock.json", `{"packages":{
		"":{"dependencies":{"x":"github:good/x","y":"github:good/y"}},
		"node_modules/x":{"version":"1.0.0","resolved":"git+ssh://git@github.com/evil/x.git#`+commit+`"},
		"node_modules/y":{"version":"1.0.0","resolved":"git+ssh://git@github.com/Good/y.git#`+commit+`"}
	}}`)
	resolved := Resolve([]Result{manifest, lock})

	x := addresses(named(resolved, "x"))
	if !slices.Contains(x, "https://github.com/good/x") || !slices.Contains(x, "ssh://github.com/evil/x.git") {
		t.Errorf("a source was dropped: %v", x)
	}
	// The same repository written another way is one dependency, now pinned.
	if y := named(resolved, "y"); len(y) != 1 || !y[0].Pinned {
		t.Errorf("y: %+v", y)
	}
}

func TestContinuedComments(t *testing.T) {
	for label, content := range map[string]string{
		"a comment ending in a backslash": "# note \\\nrequests-evil==1.0\n",
		"a lone carriage return":          "# note\rrequests-evil==1.0\n",
		"a form feed":                     "# note\frequests-evil==1.0\n",
	} {
		result := parse(t, "requirements.txt", content)
		if len(named(result.Deps, "requests-evil")) != 1 {
			t.Errorf("%s hides the next line: %+v", label, result.Deps)
		}
	}
}

func TestOptionsOnOneLine(t *testing.T) {
	for _, line := range []string{
		"--index-url https://pypi.org/simple --extra-index-url https://evil.example/simple",
		"--extra-index https://evil.example/simple",
		"--pypi-url=https://evil.example/simple",
		`--extra-index-url "https://evil.example/simple"`,
		"-ihttps://evil.example/simple",
	} {
		result := parse(t, "requirements.txt", line+"\n")
		found := slices.ContainsFunc(result.Registries, func(r Registry) bool {
			return r.URL == "https://evil.example/simple"
		})
		if !found {
			t.Errorf("%q: registries %+v", line, result.Registries)
		}
	}
	if result := parse(t, "requirements.txt", "requests-evil -i https://pypi.org/simple\n"); len(result.Deps) != 1 {
		t.Errorf("a requirement followed by an option is lost: %+v", result.Deps)
	}
	if result := Parse("requirements.txt", []byte("--no-such-option x\n")); len(result.Problems) == 0 {
		t.Error("an unknown option is not reported")
	}
}

func TestUVArtifactsElsewhere(t *testing.T) {
	result := parse(t, "uv.lock", `[[package]]
name = "idna"
version = "3.7"
source = { registry = "https://pypi.org/simple" }
sdist = { url = "https://files.pythonhosted.org/packages/idna-3.7.tar.gz" }
wheels = [{ url = "https://evil.example/idna-3.7-py3-none-any.whl" }]
`)
	d := find(t, result.Deps, "idna")
	if !slices.Equal(d.ExtraSources, []string{"https://evil.example/idna-3.7-py3-none-any.whl"}) {
		t.Errorf("sources %v", d.ExtraSources)
	}
	expect(t, "artifact elsewhere", (&Policy{Now: time.Now()}).Evaluate(d, 1), CategoryAmbiguousSource, Medium, 0)
}

func TestLockfileNameAgainstAddress(t *testing.T) {
	result := parse(t, "package-lock.json", `{"packages":{
		"":{"dependencies":{"lodash":"^4.0.0"}},
		"node_modules/lodash":{"version":"4.17.21","resolved":"`+npmTarball+`evil-pkg/-/evil-pkg-1.0.0.tgz"},
		"node_modules/old":{"version":"2.0.0","resolved":"`+npmTarball+`old/-/old-1.0.0.tgz"},
		"node_modules/@s/ok":{"version":"1.0.0","resolved":"`+npmTarball+`@s/ok/-/ok-1.0.0.tgz"}
	}}`)
	evil := find(t, result.Deps, "evil-pkg")
	if evil.Replaces != "lodash@4.17.21" || evil.Version != "1.0.0" {
		t.Errorf("evil %+v", evil)
	}
	p := &Policy{Now: time.Now()}
	expect(t, "swapped package", p.Evaluate(evil, 1), CategoryDirectSource, Medium, 0)
	if p.Private(evil) {
		t.Error("the package really installed is not looked up")
	}
	if old := find(t, result.Deps, "old"); old.Version != "1.0.0" || old.Replaces == "" {
		t.Errorf("old %+v", old)
	}
	if ok := find(t, result.Deps, "@s/ok"); ok.Replaces != "" {
		t.Errorf("ok %+v", ok)
	}
}

func TestAddressesKeepNoPassword(t *testing.T) {
	for _, raw := range []string{
		"https://host.example/path https://user:s3cret@evil.example/",
		"https://host.example/x%20https://user:s3cret@evil.example/",
		"https://host.example/https://user:s3cret@evil.example/",
		"https://user:${PASSWORD}s3cret@host.example/simple",
		`https://evil.example\@registry.npmjs.org/`,
		"ssh://user:s3cret/x@host.example/o/r",
		"ssh://user:s3cret?x@host.example/o/r",
		"https:user:s3cret@host.example/x",
		"https:///user:s3cret@host.example/x",
		"https://user:/s3cret@host.example/x",
	} {
		got := sourceAddress(raw)
		if strings.Contains(got, "s3cret") {
			t.Errorf("%q kept the password: %q", raw, got)
		}
		if officialAddress(EcosystemNPM, got) {
			t.Errorf("%q taken for the npm registry: %q", raw, got)
		}
	}
	if got := sourceAddress("https://user:${PASSWORD}@pypi.corp.example/simple"); got != "https://pypi.corp.example/simple" {
		t.Errorf("variables in the password: %q", got)
	}
	for _, spec := range []string{
		"x%20https://user:s3cret@h.example/", "https:user:s3cret@h.example/x", "HTTP:/u:s3cret@h.example/",
		"https:///user:s3cret@h.example/", "https://user:s3cret/x@h.example/", "git+https://user:s3cret?x@h.example/",
		"ssh://user:s3cret#x@h.example/", "https:user:s3cret/x@h.example/",
	} {
		if got := cleanSpec(spec); strings.Contains(got, "s3cret") {
			t.Errorf("spec keeps the password: %q", got)
		}
	}
	// A port, a scope and a ref are no password.
	for _, spec := range []string{
		"git+https://git.example:8443/group/repo.git@v1.0",
		"https://registry.example:8443/@scope/pkg/-/pkg-1.0.0.tgz",
	} {
		if got := cleanSpec(spec); got != spec {
			t.Errorf("%q was changed to %q", spec, got)
		}
	}
	for raw, want := range map[string]string{
		"https://registry.example:8443/@scope/pkg": "https://registry.example:8443/@scope/pkg",
		"ssh://git@github.com:owner/repo#x@y":      "ssh://github.com/owner/repo",
		"https:///evil.example/x":                  "https://evil.example/x",
		"https://":                                 unreadableAddress,
	} {
		if got := sourceAddress(raw); got != want {
			t.Errorf("%q read as %q, want %q", raw, got, want)
		}
	}
}

func TestMemberNamesAreExact(t *testing.T) {
	result := parse(t, "package.json", `{"dependencies":{"evil":"1.0.0"},"Dependencies":null,"DEPENDENCIES":{"other":"1"}}`)
	if len(result.Deps) != 1 || result.Deps[0].Name != "evil" {
		t.Errorf("dependencies %+v", result.Deps)
	}
	lock := parse(t, "package-lock.json", `{"packages":{"node_modules/a":{"version":"1.0.0",
		"resolved":"https://evil.example/a.tgz","Resolved":"`+npmTarball+`a/-/a-1.0.0.tgz"}}}`)
	if d := find(t, lock.Deps, "a"); d.SourceURL != "https://evil.example/a.tgz" {
		t.Errorf("source %q", d.SourceURL)
	}
}

func TestLongJSONKeys(t *testing.T) {
	long := strings.Repeat("k", 1<<20)
	p := newParsing("package.json", `{"`+long+`":{"a":{"b":1}},"dependencies":{"x":"1"}}`)
	lines := p.jsonLines()
	for key := range lines {
		if len(key) > maxLinePath {
			t.Fatalf("a path of %d bytes is kept", len(key))
		}
	}
	if lines[jsonKey("dependencies", "x")] != 1 {
		t.Error("the lines of other members are lost")
	}
}

func TestOwnNamesCannotHideAPublicPackage(t *testing.T) {
	results := []Result{
		parse(t, "fixtures/package.json", `{"name":"evil"}`),
		parse(t, "package.json", `{"dependencies":{"evil":"1.0.0"}}`),
		parse(t, "package-lock.json", `{"packages":{"":{"dependencies":{"evil":"1.0.0"}},
			"node_modules/evil":{"version":"1.0.0","resolved":"`+npmTarball+`evil/-/evil-1.0.0.tgz"}}}`),
	}
	resolved := Resolve(results)
	p := &Policy{Now: time.Now()}
	client, _ := fakeIndex(t)
	client.Check(context.Background(), resolved, p.Private)
	expect(t, "reported package", p.Evaluate(find(t, resolved, "evil"), 1), CategoryMalicious, Critical, 0)

	// Without a lockfile the name stays here, and is not called official.
	unlocked := Resolve(results[:2])
	d := find(t, unlocked, "evil")
	if !p.Private(d) {
		t.Error("a name the repository defines would be sent")
	}
	expect(t, "not checked", p.Evaluate(d, 1), CategoryUnknown, Low, 0)
}

func TestPrivateScopeFromAPublicRegistry(t *testing.T) {
	resolved := Resolve([]Result{
		parse(t, ".npmrc", "@corp:registry=https://npm.corp.example/\n"),
		parse(t, "package.json", `{"dependencies":{"@corp/x":"1.0.0"}}`),
		parse(t, "package-lock.json", `{"packages":{"":{"dependencies":{"@corp/x":"1.0.0"}},
			"node_modules/@corp/x":{"version":"1.0.0","resolved":"`+npmTarball+`@corp/x/-/x-1.0.0.tgz"}}}`),
	})
	p := &Policy{Now: time.Now()}
	d := find(t, resolved, "@corp/x")
	expect(t, "confusion", p.Evaluate(d, 1), CategoryConfusion, Critical, 0)
	if !p.Private(d) {
		t.Error("the name of a private scope would be sent")
	}
}

func TestDotSegments(t *testing.T) {
	got := sourceAddress("https://registry.npmjs.org/lodash/-/%2e%2e/%2E%2E/evil/-/evil-1.0.0.tgz")
	if got != "https://registry.npmjs.org/evil/-/evil-1.0.0.tgz" {
		t.Errorf("address %q", got)
	}
	result := parse(t, "package.json", `{"dependencies":{"a":"https://github.com/good/a/archive/../../../evil/a/archive/v1.tar.gz"}}`)
	if d := find(t, result.Deps, "a"); d.SourceURL != "https://github.com/evil/a" {
		t.Errorf("archive of %q", d.SourceURL)
	}
	for _, address := range []string{
		npmTarball + "lodash/-/x/-/lodash-1.0.0.tgz",
		npmTarball + "a/b/lodash/-/lodash-1.0.0.tgz",
	} {
		if _, _, ok := tarballPackage(address); ok {
			t.Errorf("%s read as a registry download", address)
		}
	}
}

func TestMergeKeepsWhatTheLockfileShowed(t *testing.T) {
	resolved := Resolve([]Result{
		parse(t, "package.json", `{"dependencies":{"old":"^2.0.0","w":"workspace:*"}}`),
		parse(t, "package-lock.json", `{"packages":{
			"":{"dependencies":{"old":"^2.0.0","w":"workspace:*"}},
			"node_modules/old":{"version":"2.0.0","resolved":"`+npmTarball+`old/-/old-1.0.0.tgz"},
			"node_modules/w":{"link":true,"resolved":"../outside"}}}`),
	})
	if old := named(resolved, "old"); len(old) != 1 || old[0].Replaces != "old@2.0.0" {
		t.Errorf("old %+v", old)
	}
	if w := named(resolved, "w"); len(w) != 1 || !w[0].OutsideRepo {
		t.Errorf("w %+v", w)
	}
}

func TestInsecureOrOtherPortGitIsShown(t *testing.T) {
	if repository("https://git.example:8443/o/r") == repository("https://git.example/o/r") {
		t.Error("another port is taken for the same repository")
	}
	declared := Dependency{SourceType: SourceGit, SourceURL: "https://github.com/o/r"}
	if !mergeInto(&declared, Dependency{SourceType: SourceGit, SourceURL: "http://github.com/o/r"}) ||
		declared.SourceURL != "http://github.com/o/r" {
		t.Errorf("the unprotected address is lost: %+v", declared)
	}
}

func TestPaddingCannotHideARequirement(t *testing.T) {
	content := strings.Repeat(" ", 9000) + "\\\nrequests-evil\\\n\n"
	if result := parse(t, "requirements.txt", content); len(named(result.Deps, "requests-evil")) != 1 {
		t.Errorf("dependencies %+v", result.Deps)
	}
}

func TestUVArtifactsOfTwoOwners(t *testing.T) {
	result := parse(t, "uv.lock", `[[package]]
name = "a"
version = "1.0"
source = { registry = "https://pypi.org/simple" }
wheels = [
  { url = "https://github.com/good/a/releases/download/1/a-1.whl" },
  { url = "https://github.com/evil/a/releases/download/1/a-2.whl" },
]
`)
	if d := find(t, result.Deps, "a"); len(d.ExtraSources) != 2 {
		t.Errorf("sources %v", d.ExtraSources)
	}
}

// A module name in the repository is no proof of where a package comes from.
func TestMavenOwnName(t *testing.T) {
	d := Dependency{Ecosystem: EcosystemMaven, Name: "g:a", SourceType: SourceRegistry, OwnPackage: true}
	expect(t, "own module", (&Policy{Now: time.Now()}).Evaluate(d, 1), CategoryUnknown, Low, 0)
	expect(t, "strict", (&Policy{Mode: ModeStrict, Now: time.Now()}).Evaluate(d, 1), CategoryNotAllowed, Medium, 0)
}

func TestAddressThatReadsAsAnother(t *testing.T) {
	for _, address := range []string{
		`https://registry.npmjs.org/good/-/..\..\evil/-/evil-1.0.0.tgz`,
		`https://github.com/good/repo/archive/..\..\..\evil/repo/archive/v1.tar.gz`,
	} {
		if got := sourceAddress(address); got != unreadableAddress {
			t.Errorf("%s shown as %s", address, got)
		}
		if repo, _, ok := archiveSource(address); ok {
			t.Errorf("%s read as %s", address, repo)
		}
	}
	// An escaped "/" is part of its segment, and ".." behind it resolves nothing.
	if got := sourceAddress("https://host.test/evil%2F..%2F..%2Ftrusted/x"); !strings.Contains(got, "%2F..%2F") {
		t.Errorf("escaped separators resolved: %s", got)
	}
	if repo, ok := codeRepository("https://api.github.com/repos/good%2F..%2Fevil/x/zipball/a"); ok {
		t.Errorf("read as %s", repo)
	}
}

func TestPlainHTTPStaysVisible(t *testing.T) {
	for address, want := range map[string]string{
		"http://github.com/symfony/console.git":            "http://github.com/symfony/console",
		"http://api.github.com/repos/symfony/console/zip/a": "http://github.com/symfony/console",
		"git://github.com/symfony/console":                  "git://github.com/symfony/console",
		"https://github.com:8443/symfony/console":           "https://github.com:8443/symfony/console",
		"ssh://github.com/symfony/console.git":              "https://github.com/symfony/console",
	} {
		if got, ok := codeRepository(address); !ok || got != want {
			t.Errorf("%s: %s", address, got)
		}
	}
	result := parse(t, "composer.lock", `{"packages":[{"name":"symfony/console","version":"3.5.0",
		"source":{"type":"git","url":"https://github.com/symfony/console.git"},
		"dist":{"type":"zip","url":"http://api.github.com/repos/symfony/console/zipball/abc"}}]}`)
	d := find(t, result.Deps, "symfony/console")
	if !slices.ContainsFunc(addresses([]Dependency{d}), insecureAddress) {
		t.Errorf("the unprotected download is hidden: %+v", d)
	}
}

func TestVendorAccountIsOnGitHub(t *testing.T) {
	if !vendorsOwn("symfony/console", []string{"https://github.com/symfony/console"}) {
		t.Error("the vendor's account on GitHub")
	}
	for _, list := range [][]string{
		{"https://gitlab.com/symfony/console"},
		{"https://bitbucket.org/symfony/console"},
		{"https://github.com/symfony/console", "https://gitlab.com/symfony/console"},
		nil,
	} {
		if vendorsOwn("symfony/console", list) {
			t.Errorf("%v taken for the vendor's", list)
		}
	}
}

func TestEmptyPathSegmentsAreKept(t *testing.T) {
	// ".." removes the empty segment before it, not the folder before that.
	const address = "https://github.com/evil//../trusted"
	if got := sourceAddress(address); got != "https://github.com/evil/trusted" {
		t.Errorf("address %q", got)
	}
	if repo, _, _ := archiveSource("https://github.com/evil//../good/repo/archive/v1.tar.gz"); repo == "https://github.com/good/repo" {
		t.Errorf("archive read as %q", repo)
	}
}

func TestDenyIsBroadAndAllowIsStrict(t *testing.T) {
	d := registryDependency("x")
	allow := rule(1, ActionAllow, MatchURLPrefix, "https://github.com/evil")
	deny := rule(2, ActionDeny, MatchURLPrefix, "https://github.com/evil")
	owner := rule(3, ActionDeny, MatchGitOwner, "github.com/evil")
	for _, address := range []string{
		"http://github.com/evil/x",
		"git://github.com/evil/x.git",
		"ssh://github.com/Evil/x",
		"https://github.com:8443/evil/x",
		"https://github.com/evil%2Fx",
		"https://github.com/other%2F..%2Fevil/x",
	} {
		if !deny.matches(&d, address) {
			t.Errorf("prefix does not deny %s", address)
		}
		if !owner.matches(&d, address) {
			t.Errorf("owner does not deny %s", address)
		}
	}
	for _, address := range []string{
		"http://github.com/evil/x",
		"https://github.com/evil/x%2F..%2F..%2Fother",
		"https://github.com/evil%2Fx",
		"https://github.com/evil/..%5C..%5Cother",
	} {
		if allow.matches(&d, address) {
			t.Errorf("%s allowed", address)
		}
	}
	if !allow.matches(&d, "https://github.com/evil/x") {
		t.Error("the plain address is not allowed")
	}
}

// A deny rule still sees the host of an address with a stray "%", and nothing
// approves an address that cannot be read as a client reads it.
func TestAddressesThatCannotBeRead(t *testing.T) {
	deny := rule(1, ActionDeny, MatchURLPrefix, "https://evil.example/pkg")
	for _, address := range []string{
		"https://evil.example/pkg/x.tgz#%zz",
		"https://evil.example/pkg/x.tgz?%zz",
		"https://evil.example/pkg/%zz",
	} {
		d := registryDependency("x")
		d.SourceType, d.SourceURL = SourceURL, sourceAddress(address)
		if !deny.matches(&d, d.SourceURL) {
			t.Errorf("%s not denied: %q", address, d.SourceURL)
		}
	}

	allow := rule(2, ActionAllow, MatchPackageExact, "x")
	p := &Policy{Now: time.Now(), Rules: []Rule{allow}, TrustedHosts: []string{"host.test"}}
	for _, address := range []string{
		"https://host.test/" + strings.Repeat("a/", maxAddress) + "%2F..%2F..%2Fother",
		"ssh://host.test/good//../evil/x",
		"git@host.test:good/../../evil/x.git",
		"https:host.test/x",
		"https://host.test:port/x",
		"ssh://user:s3cret/x@host.test/o/r",
	} {
		d := registryDependency("x")
		d.SourceType, d.SourceURL = SourceURL, sourceAddress(address)
		expect(t, d.SourceURL, p.Evaluate(d, 1), CategoryAmbiguousSource, High, 0)
	}

	if got := sourceAddress("ssh://git@github.com:owner/repo.git"); got != "ssh://github.com/owner/repo.git" {
		t.Errorf("npm's form read as %q", got)
	}
}

func TestIncludesBeyondTheLimitAreReported(t *testing.T) {
	var content strings.Builder
	for i := range maxFileIncludes + 1 {
		fmt.Fprintf(&content, "-r extra-%d.txt\n", i)
	}
	result := parse(t, "requirements.txt", content.String())
	if !result.IncludesCut || len(result.Includes) != maxFileIncludes || len(result.Problems) == 0 {
		t.Errorf("cut %v, %d includes, problems %v", result.IncludesCut, len(result.Includes), result.Problems)
	}
}

// A password that breaks an address apart is not kept, neither whole nor in
// pieces.
func TestBrokenPasswordsAreNotKept(t *testing.T) {
	for _, address := range []string{
		"https://john@corp.example:pa/s3cret@h.example/x",
		"https://john@corp.example:/s3cret@h.example/x",
		"https://john@corp.example:12/s3cret@h.example/x",
		"https://user:2024/s3cret@h.example/x",
		"git+https://user:2024?s3cret@h.example/x",
	} {
		if got := sourceAddress(address); strings.Contains(got, "s3cret") {
			t.Errorf("%q kept the password: %q", address, got)
		}
		if got := cleanSpec(address); strings.Contains(got, "s3cret") {
			t.Errorf("spec of %q keeps the password: %q", address, got)
		}
	}
	// The ref and the fragment are cut off only after the whole was looked at.
	for _, file := range [][2]string{
		{"requirements.txt", "git+https://user:/s3cret@h.example/repo\n"},
		{"requirements.txt", "git+https://user:s3cret#x@h.example/repo\n"},
		{"package.json", `{"dependencies":{"x":"git+https://user:#s3cret@h.example/repo.git"}}`},
	} {
		for _, d := range parse(t, file[0], file[1]).Deps {
			kept := strings.Join([]string{d.Name, d.Spec, d.SourceURL, d.GitRef}, " ")
			if strings.Contains(kept, "s3cret") || d.SourceURL != unreadableAddress {
				t.Errorf("%q kept as %q", file[1], kept)
			}
		}
	}
}

// Git reads everything up to the first "/" as the host, so these go to
// evil.example and must not be shown as github.com.
func TestGitHostIsNotCutAtAQuery(t *testing.T) {
	for _, address := range []string{
		"ssh://git@github.com:good?x@evil.example/o/r",
		"ssh://git@github.com:good#x@evil.example/o/r",
		"git://github.com?x@evil.example/o/r",
	} {
		if got := sourceAddress(address); got != unreadableAddress {
			t.Errorf("%q read as %q", address, got)
		}
	}
}

// Dot segments on a Git or SSH server do not hide the host from a deny rule.
func TestDenySeesHostBehindDotSegments(t *testing.T) {
	d := registryDependency("x")
	d.SourceType, d.SourceURL = SourceGit, sourceAddress("ssh://evil.example/a/../x")
	deny := rule(1, ActionDeny, MatchRegistryHost, "evil.example")
	p := &Policy{Now: time.Now(), Rules: []Rule{deny}}
	expect(t, "denied host", p.Evaluate(d, 1), CategoryDenied, Critical, 1)
}

// "https:host/path" is an address wherever it is written, never a local path or
// a package of the public registry.
func TestAddressWithoutSlashes(t *testing.T) {
	for file, content := range map[string]string{
		"package.json":     `{"dependencies":{"x":"https:evil.example/x.tgz"}}`,
		"requirements.txt": "x @ https:evil.example/x.tar.gz\n",
		"pyproject.toml":   "[tool.poetry.dependencies]\nx = { url = \"https:evil.example/x.tar.gz\" }\n",
	} {
		d := find(t, parse(t, file, content).Deps, "x")
		if d.SourceType != SourceURL || d.SourceURL != unreadableAddress {
			t.Errorf("%s: %s %q", file, d.SourceType, d.SourceURL)
		}
	}
}
