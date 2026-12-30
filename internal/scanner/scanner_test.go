package scanner

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"runtime"
	"slices"
	"strings"
	"testing"

	"github.com/rz4tix/secman/internal/database"
	"github.com/rz4tix/secman/internal/models"
)

func noFingerprint(...string) string { return "" }

func TestFindSecrets(t *testing.T) {
	const key = "AKIA" + "QWERTYUIOPASDFGH"
	cases := []struct {
		file, content, want string // want is the finding title, or empty
	}{
		{"a.py", "k = '" + key + "' # sample", "Hardcoded AWS Access Key"},
		{"a.py", "k = '" + "AKIA" + "IOSFODNN7EXAMPLE" + "'", ""},
		{"a.txt.pem", "-----BEGIN ENCRYPTED PRIVATE KEY-----", "Hardcoded Private SSH Key"},
		{"a.pem", "-----BEGIN PGP PRIVATE KEY BLOCK-----", "Hardcoded Private SSH Key"},
		{"a.pem", "-----BEGIN CERTIFICATE-----", ""},
		{"a.js", `db = "postgres://app:s3cr3tpass@db.internal/x"`, "Hardcoded Connection String"},
		{"a.js", `db = "postgres://app:${DB_PASSWORD}@db.internal/x"`, ""},
		{"a.js", `url = "http://localhost:3000/@scope/pkg"`, ""},
		{".env.production", "STRIPE_SECRET=sk_live_4eC39HqLyjWZ", "Hardcoded Unquoted Secret"},
		{".env", "SECRET_FILE=/run/secrets/token", ""},
		{".env", "TOKEN=$OTHER_TOKEN", ""},
		{"a.go", `password := os.Getenv("DB_PASSWORD")`, ""},
		{"a.yml", `password: "changeme123"`, ""},
		{"a.env", "PASSWORD=abc\x00defghijk", ""},
	}
	for _, c := range cases {
		findings, truncated := findSecrets(c.file, []byte(c.content), noFingerprint)
		if truncated {
			t.Errorf("%s %q: reported as truncated", c.file, c.content)
		}
		got := ""
		if len(findings) > 0 {
			got = findings[0].Title
		}
		if got != c.want {
			t.Errorf("%s %q: got %q, want %q", c.file, c.content, got, c.want)
		}
		for _, f := range findings {
			for _, secret := range []string{key[4:], "s3cr3tpass", "4eC39HqLyjWZ"} {
				if strings.Contains(f.Description, secret) {
					t.Errorf("secret in description: %s", f.Description)
				}
			}
		}
	}
	findings, truncated := findSecrets("a.py", []byte(strings.Repeat("k = '"+key+"'\n", 1000)), noFingerprint)
	if len(findings) != maxFindingsPerFile || !truncated {
		t.Errorf("findings from one file: %d, truncated %v", len(findings), truncated)
	}
}

func TestSecretFileNames(t *testing.T) {
	for _, name := range []string{"server.pem", "tls.key", ".env", ".env.local", ".env.production", "prod.env", "App.tsx", "x.jsx", "id_ed25519", "Dockerfile", "terraform.tfvars"} {
		if !shouldScanForSecrets(name) {
			t.Errorf("%s is not checked for secrets", name)
		}
	}
}

func TestExtractPackages(t *testing.T) {
	cases := map[string]struct {
		content string
		want    string
	}{
		"go.mod":               {"module m\ngo 1.22\nrequire a.io/one v1.2.3\nrequire (\n\ta.io/two v0.1.0 // indirect\n)\nreplace a.io/one => ./one\n", "a.io/one@1.2.3 a.io/two@0.1.0"},
		"sub/requirements.txt": {"requests==2.28.1  # pinned\nurllib3[socks]==1.26.0; python_version>'3'\nflask>=1\n", "requests@2.28.1 urllib3@1.26.0"},
		"Gemfile":              {"gem 'rack', '~> 2.2.3'\ngem \"rails\"\n", "rack@2.2.3"},
		"package.json":         {`{"devDependencies":{"a":"latest","b":">=1.0.0 <2"}}`, "b@1.0.0"},
	}
	for file, c := range cases {
		var got []string
		for _, p := range extractPackages(file, []byte(c.content)) {
			got = append(got, p.Name+"@"+p.Version)
		}
		if strings.Join(got, " ") != c.want {
			t.Errorf("%s: got %v, want %s", file, got, c.want)
		}
	}
}

func TestKnownVulnerabilities(t *testing.T) {
	ids := func(ecosystem, name, version string) string {
		var out []string
		for _, v := range matchKnown(packageRef{Ecosystem: ecosystem, Name: name, Version: version}) {
			out = append(out, v.ID)
		}
		return strings.Join(out, " ")
	}
	for _, c := range []struct{ ecosystem, name, version, want string }{
		{"go", "gopkg.in/yaml.v2", "v2.4.0", ""},
		{"go", "gopkg.in/yaml.v2", "2.2.3", "CVE-2019-11254 CVE-2022-3064"},
		{"npm", "minimist", "1.2.5", "CVE-2021-44906"},
		{"npm", "minimist", "1.2.6", ""},
		{"rubygems", "rack", "2.2.3.1", ""},
		{"pip", "urllib3", "2.0.5", "CVE-2023-43804 CVE-2023-45803 CVE-2024-37891"},
	} {
		if got := ids(c.ecosystem, c.name, c.version); got != c.want {
			t.Errorf("%s@%s: got %q, want %q", c.name, c.version, got, c.want)
		}
	}
}

func TestOSVLookup(t *testing.T) {
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		switch r.URL.Path {
		case "/v1/querybatch":
			body, _ := io.ReadAll(r.Body)
			var request struct{ Queries []osvQuery }
			json.Unmarshal(body, &request)
			if len(request.Queries) != 2 || request.Queries[0].Package.Ecosystem != "PyPI" {
				t.Errorf("query: %s", body)
			}
			io.WriteString(w, `{"results":[{"vulns":[{"id":"GHSA-1"},{"id":"PYSEC-1"}]},{}]}`)
		case "/v1/vulns/GHSA-1", "/v1/vulns/PYSEC-1":
			io.WriteString(w, `{"id":"`+r.URL.Path[len("/v1/vulns/"):]+`","summary":"bad","aliases":["CVE-2030-1"],
				"database_specific":{"severity":"MODERATE"},
				"affected":[{"package":{"name":"p","ecosystem":"PyPI"},"ranges":[{"events":[{"introduced":"0"},{"fixed":"3.0"},{"fixed":"2.0"}]}]}]}`)
		default:
			w.WriteHeader(404)
		}
	}))
	defer server.Close()

	got, err := newOSVClient(server.URL).lookup(context.Background(), []packageRef{
		{Ecosystem: "pip", Name: "p", Version: "1.0"}, {Ecosystem: "npm", Name: "q", Version: "1.0"},
	})
	if err != nil {
		t.Fatal(err)
	}
	want := vulnerability{ID: "CVE-2030-1", Summary: "bad", Severity: "medium", Fixed: "2.0"}
	if len(got) != 2 || len(got[0]) != 1 || got[0][0] != want || len(got[1]) != 0 {
		t.Errorf("got %+v", got)
	}
}

// Repository content is controlled by whoever can commit to it, so no input may
// crash a parser.
func FuzzParsers(f *testing.F) {
	for _, seed := range []string{
		"import ,\n", "from  import x\n", "import a,,b\n", "require (\n", "import (\n\"\n)\n", "use \\;\n",
		"<dependency>\n<version>\n", "<package id=\n", `<PackageReference Include=" />`, "gem \n", "a ==\n",
		"const x = require(\n", "import x from '", "import(", "implementation '::'\n", "[dependencies]\n=\n",
	} {
		f.Add(seed)
	}
	files := []string{
		"a.py", "a.js", "a.go", "a.java", "a.rb", "a.rs", "a.php", "package.json", "composer.json", "go.mod",
		"requirements.txt", "Gemfile", "pom.xml", "build.gradle", "Cargo.toml", "a.csproj", "go.sum", ".env",
	}
	deps := NewDependencyScanner(nil)
	f.Fuzz(func(t *testing.T, content string) {
		for _, file := range files {
			deps.ScanFile(1, 1, file, []byte(content))
			extractPackages(file, []byte(content))
			findSecrets(file, []byte(content), noFingerprint)
		}
	})
}

// A very long line must not hide the dependencies that follow it.
func TestLongLines(t *testing.T) {
	long := strings.Repeat("x", 2<<20)
	deps := NewDependencyScanner(nil)
	for file, content := range map[string]string{
		"requirements.txt": "# " + long + "\nrequests==2.28.1\n",
		"go.mod":           "// " + long + "\nrequire golang.org/x/text v0.3.0\n",
		"Gemfile":          "# " + long + "\ngem 'rack', '2.2.3'\n",
	} {
		if got := extractPackages(file, []byte(content)); len(got) != 1 {
			t.Errorf("%s: %d packages after a long line", file, len(got))
		}
	}
	// The parsers for suspicious dependencies read line by line too.
	for file, line := range map[string]string{
		"requirements.txt": "git+http://example.test/a.git",
		"go.mod":           "github.com/someone/tool v0.0.1",
		"Gemfile":          "gem 'rails', git: 'http://example.test/rails.git'",
		"build.gradle":     "implementation 'a:b:+'",
		"Cargo.toml":       "[dependencies]\nreqeusts = \"*\"",
		"go.sum":           "github.com/someone/tool v0.0.1",
	} {
		comment := "# "
		if file == "go.mod" || file == "build.gradle" {
			comment = "// "
		}
		without := len(deps.ScanFile(1, 1, file, []byte(line+"\n")))
		with := len(deps.ScanFile(1, 1, file, []byte(comment+long+"\n"+line+"\n")))
		if without == 0 {
			t.Logf("%s: the sample produces no finding", file)
		}
		if with < without {
			t.Errorf("%s: %d findings after a long line, %d without it", file, with, without)
		}
	}
}

// A limit that cuts a check short is recorded, so that earlier results are kept.
func TestScanLimits(t *testing.T) {
	box, err := database.NewSecretBox(strings.Repeat("k", 40))
	if err != nil {
		t.Fatal(err)
	}
	s := New(&database.DB{Secrets: box}, nil, 0)
	deps := NewDependencyScanner(s.db)

	r := newScanResult()
	r.findings = make([]models.Finding, maxFindingsPerScan)
	r.dependencies = make([]models.DependencyFinding, maxDependenciesScan)
	if err := s.examine(r, deps, 1, 1, "app.env", []byte("A=1")); err != nil {
		t.Fatal(err)
	}
	if err := s.examine(r, deps, 1, 1, "package.json", []byte("{}")); err != nil {
		t.Fatal(err)
	}
	if !r.secretsCut["app.env"] || !r.dependenciesCut["package.json"] {
		t.Errorf("secrets cut: %v, dependencies cut: %v", r.secretsCut, r.dependenciesCut)
	}

	// Vulnerabilities have their own limit: secrets cannot use it up.
	r = newScanResult()
	r.findings = make([]models.Finding, maxFindingsPerScan)
	lodash := packageRef{Ecosystem: "npm", Name: "lodash", Version: "4.17.20", File: "package.json"}
	r.packages = []packageRef{lodash}
	s.addVulnerabilities(context.Background(), r)
	if len(r.findings) == maxFindingsPerScan || r.keepVulnerabilities {
		t.Errorf("secrets used up the limit for vulnerabilities")
	}

	r = newScanResult()
	r.packages = slices.Repeat([]packageRef{lodash}, maxFindingsPerScan+1)
	s.addVulnerabilities(context.Background(), r)
	if len(r.findings) != maxFindingsPerScan || !r.keepVulnerabilities || len(r.notes) != 1 {
		t.Errorf("findings %d, keep %v, notes %v", len(r.findings), r.keepVulnerabilities, r.notes)
	}
}

// A huge name in a repository file must not take memory far beyond its size.
func TestLongNames(t *testing.T) {
	long := strings.Repeat("x", 1<<20)
	deps := NewDependencyScanner(nil)

	var before, after runtime.MemStats
	runtime.ReadMemStats(&before)
	found := deps.ScanFile(1, 1, "requirements.txt", []byte("backdoor"+long+"==1.0\n"))
	runtime.ReadMemStats(&after)
	if used := after.TotalAlloc - before.TotalAlloc; used > 64<<20 {
		t.Errorf("a 1 MB name took %d MB to analyse", used>>20)
	}
	if len(found) != 1 || len(found[0].DependencyName) > maxDependencyText {
		t.Errorf("findings for a long name: %d", len(found))
	}

	// Cutting a URL must not leave part of its password unmasked.
	secret := strings.Repeat("s", 2*maxDependencyText)
	found = deps.ScanFile(1, 1, "package.json",
		[]byte(`{"dependencies":{"a":"git+https://bot:`+secret+`@host.test/r.git"}}`))
	if len(found) == 0 {
		t.Fatal("no finding for a dependency from a URL")
	}
	for _, f := range found {
		if strings.Contains(f.VersionSpecified, "ssss") {
			t.Errorf("part of a password is kept: %s", f.VersionSpecified)
		}
	}

	// A long name is not looked up, and does not hide the packages after it.
	if got := extractPackages("requirements.txt", []byte(long+"==1.0\nrequests==2.28.1\n")); len(got) != 1 {
		t.Errorf("packages: %d", len(got))
	}
	got := extractPackages("requirements.txt", []byte("requests==2.28.1"+long+"\n"))
	if len(got) != 1 || len(got[0].Version) > maxDependencyText || len(got[0].Declared) > maxDependencyText {
		t.Errorf("a long version is not cut")
	}
}
