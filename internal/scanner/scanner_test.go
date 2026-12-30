package scanner

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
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
		findings := findSecrets(c.file, []byte(c.content), noFingerprint)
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
	if n := len(findSecrets("a.py", []byte(strings.Repeat("k = '"+key+"'\n", 1000)), noFingerprint)); n != maxFindingsPerFile {
		t.Errorf("findings from one file: %d", n)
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
