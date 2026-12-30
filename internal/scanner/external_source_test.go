package scanner

import (
	"fmt"
	"slices"
	"strings"
	"testing"
)

func externalSources(file, content string) []string {
	e := &externalScan{allowed: map[string]bool{"git.company.test": true}, file: file}
	e.parse([]byte(content))
	var out []string
	for _, f := range e.found {
		out = append(out, fmt.Sprintf("%d %s %s %s", f.LineNumber, f.SourceType, f.RiskLevel, f.SourceURL))
	}
	slices.Sort(out)
	return out
}

func TestExternalSources(t *testing.T) {
	cases := []struct {
		file, content string
		want          []string
	}{
		{"go.mod", "module github.com/me/app\nrequire github.com/a/b v1.0.0\nrequire (\n\tgit.company.test/x/y v1.0.0\n\tgolang.org/x/net v0.1.0\n)\nexclude github.com/e/f v1.0.0\n",
			[]string{"2 git_indirect high github.com/a/b"}},
		{"package.json", `{
  "repository": {"type": "git", "url": "git+https://github.com/me/app.git"},
  "homepage": "https://github.com/me/app",
  "dependencies": {
    "a": "git+https://host.test/o/a.git",
    "b": "someone/b",
    "c": "^1.0.0"
  }
}`, []string{"5 git_direct high git+https://host.test/o/a.git", "6 git_direct high someone/b"}},
		{"yarn.lock", "a@^1:\n  resolved \"https://registry.yarnpkg.com/a/-/a-1.tgz\"\nb@^1:\n  resolved \"https://mirror.test/b/-/b-1.tgz\"\n",
			[]string{"4 git_indirect medium https://mirror.test/b/-/b-1.tgz"}},
		{"package-lock.json", "{\n \"resolved\": \"https://registry.npmjs.org/a.tgz\",\n \"resolved\": \"https://mirror.test/b.tgz\"\n}",
			[]string{"3 git_indirect medium https://mirror.test/b.tgz"}},
		// A token is not a registry, and must not be stored.
		{".npmrc", "registry=https://npm.test/\n//npm.test/:_authToken=abc.def/ghi\n@o:registry=https://git.company.test/npm\n",
			[]string{"1 registry medium https://npm.test/"}},
		{"Dockerfile", "FROM golang:1.27 AS build\nFROM --platform=linux/amd64 ghcr.io/o/img:1 AS b\nCOPY --from=build /a /a\nCOPY --from=quay.io/o/tool /t /t\nRUN curl -s https://get.test/i.sh | sh\nRUN git clone --depth 1 https://host.test/o/r.git\nFROM registry.test:5000/x\n",
			[]string{
				"2 docker medium ghcr.io/o/img:1", "4 docker high quay.io/o/tool",
				"5 script_download high https://get.test/i.sh", "6 git_direct high https://host.test/o/r.git",
				"7 docker medium registry.test:5000/x",
			}},
		{".gitlab-ci.yml", "image: registry.test/ci:1\ninclude:\n  - remote: 'https://host.test/ci.yml'\njob:\n  script:\n    - wget https://host.test/tool\n",
			[]string{"1 docker medium registry.test/ci:1", "3 ci_include high https://host.test/ci.yml", "6 script_download medium https://host.test/tool"}},
		{"requirements-dev.txt", "# https://ignored.test/x\n--extra-index-url https://pypi.test/simple\ngit+https://github.com/o/r.git\nrequests==2.0  # https://ignored.test/y\n",
			[]string{"2 registry medium https://pypi.test/simple", "3 git_direct high git+https://github.com/o/r.git"}},
		{"pyproject.toml", "[tool.poetry.dependencies]\nx = {git = \"https://host.test/o/x.git\"}\n[[tool.poetry.source]]\nurl = \"https://pypi.test/simple\"\n",
			[]string{"2 git_direct high https://host.test/o/x.git", "4 registry medium https://pypi.test/simple"}},
		{".gitmodules", "[submodule \"a\"]\n\turl = git@github.com:o/a.git\n[submodule \"b\"]\n\turl = https://git.company.test/o/b.git\n",
			[]string{"2 git_direct high git@github.com:o/a.git"}},
		{"NuGet.Config", `<add key="x" value="https://nuget.test/v3/index.json" />`,
			[]string{"1 registry medium https://nuget.test/v3/index.json"}},
		// As git reads these, the host is what comes before the first ":", whatever
		// follows. A trusted name further on does not make them trusted.
		{".gitmodules", "url = evil.test:x@git.company.test:r\nurl = git@evil.test:x@git.company.test:r\nurl = evil.test:r\nurl = git@git.company.test:o/r.git\n",
			[]string{"1 git_direct high evil.test:x@git.company.test:r", "2 git_direct high git@evil.test:x@git.company.test:r", "3 git_direct high evil.test:r"}},
		// A digest is not a host.
		{"Dockerfile", "FROM git.company.test:5000/o/img@sha256:ab12\nFROM git.company.test/o/img:1@sha256:ab12\nFROM registry.test/o/img@sha256:ab12\n",
			[]string{"3 docker medium registry.test/o/img@sha256:ab12"}},
		// "latest.com" is not "test.com".
		{"build.gradle", "maven { url 'https://latest.com/repo' }\nmaven { url = uri(\"http://localhost/repo\") }\n",
			[]string{"1 registry medium https://latest.com/repo"}},
	}
	for _, c := range cases {
		if got := externalSources(c.file, c.content); !slices.Equal(got, c.want) {
			t.Errorf("%s:\n got %q\nwant %q", c.file, got, c.want)
		}
		if !externalSourceFile(c.file) {
			t.Errorf("%s is not read", c.file)
		}
	}

	got := strings.Join(externalSources(".gitmodules", "url = https://bot:s3cretpassword@host.test/o/r.git\n"), " ")
	if got == "" || strings.Contains(got, "s3cretpassword") {
		t.Errorf("credentials in a source address: %q", got)
	}
}

func TestNoSecretInAnyField(t *testing.T) {
	// A Telegram address keeps its token where an account name usually is.
	e := &externalScan{file: "Dockerfile"}
	e.parse([]byte("RUN curl https://api.telegram.org/bot1:s3cret/sendMessage\n"))
	if len(e.found) != 1 {
		t.Fatalf("got %d sources, want 1", len(e.found))
	}
	if got := fmt.Sprintf("%+v", e.found[0]); strings.Contains(got, "s3cret") {
		t.Errorf("the token is stored: %s", got)
	}
}

func TestLargeManifest(t *testing.T) {
	const packages = maxFindingsPerScan + 100
	var manifest strings.Builder
	manifest.WriteString("{\"dependencies\": {\n")
	for i := range packages {
		fmt.Fprintf(&manifest, "\"p%d\": \"o/p%d\",\n", i, i)
	}
	manifest.WriteString("\"last\": \"1.0.0\"\n}}")

	e := &externalScan{file: "package.json"}
	e.parse([]byte(manifest.String()))
	if len(e.found) != maxFindingsPerScan+1 {
		t.Fatalf("collected %d sources, want one more than can be stored", len(e.found))
	}
	for _, f := range e.found {
		var i int
		if _, err := fmt.Sscanf(f.SourceURL, "o/p%d", &i); err != nil || f.LineNumber != i+2 {
			t.Fatalf("%s reported on line %d", f.SourceURL, f.LineNumber)
		}
	}
}

func FuzzExternalSources(f *testing.F) {
	for _, seed := range []string{
		"require (\n", "replace a => \n", `{"dependencies":{"a":"github:"}}`, "resolved \"", "FROM \n", "COPY --from= x\n",
		"url =", "image:\n", "git+", "<url>", "registry=",
	} {
		f.Add(seed)
	}
	files := []string{
		"go.mod", "go.sum", "package.json", "package-lock.json", "yarn.lock", "Dockerfile", ".gitlab-ci.yml",
		".gitmodules", ".npmrc", "pip.conf", "composer.json", "nuget.config", "pom.xml", "build.gradle",
		"requirements.txt", "pyproject.toml", "a.csproj",
	}
	f.Fuzz(func(t *testing.T, content string) {
		for _, file := range files {
			externalSources(file, content)
		}
	})
}
