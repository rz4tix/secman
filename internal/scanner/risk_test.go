package scanner

import (
	"fmt"
	"slices"
	"strings"
	"testing"
)

func TestDependencyRisk(t *testing.T) {
	deps := NewDependencyScanner(nil)
	// want: "" for no finding, "malicious", or a word of the reason
	for _, c := range []struct{ ecosystem, name, version, want string }{
		// Containing a listed name does not make a package that one.
		{"pip", "urllib3", "1.26.0", ""},
		{"pip", "beautifulsoup4", "", ""},
		{"npm", "parcel", "^2", ""},
		{"npm", "source-map", "", ""},
		{"npm", "picocolors", "", ""},
		{"npm", "@faker-js/faker", "", ""},
		{"npm", "rc", "1.2.9", "malicious"},
		{"npm", "crossenv", "", "malicious"},
		{"pip", "Korean_Keyboard", "", "malicious"},
		{"go", "github.com/crypto-miner/x", "", "malicious"},

		// Short names are close to each other by chance.
		{"npm", "fs", "", ""},
		{"npm", "ws", "", ""},
		{"npm", "net", "", ""},
		{"npm", "vite", "", ""},
		{"npm", "preact", "", ""},
		{"npm", "nuxt", "", ""},
		{"pip", "scapy", "", ""},
		{"pip", "fastai", "", ""},
		{"go", "golang.org/x/term", "", ""},
		{"go", "github.com/go-chi/chi/v5", "v5.1.0", ""},
		{"npm", "lodsah", "", "Typosquatting"},
		{"npm", "axois", "", "Typosquatting"},
		{"npm", "expres", "", "Typosquatting"},
		{"pip", "reqeusts", "", "Typosquatting"},
		{"go", "github.com/gorila/mux", "v1.8.0", "Typosquatting"},

		// Short words only count on their own.
		{"pip", "magic-wormhole", "", ""},
		{"npm", "antispam", "", ""},
		{"npm", "http-worm", "", "Malware"},
		{"npm", "tokenstealer", "", "Data theft"},

		// Digits and unlucky substrings are not signs of a personal package.
		{"npm", "s3-client", "", ""},
		{"npm", "minio", "", ""},
		{"npm", "python-gitlab", "", ""},
		{"npm", "webpack-dev-server", "", ""},
		{"npm", "@testing-library/react", "", ""},
		{"go", "gopkg.in/yaml.v3", "v3.0.1", ""},
		{"npm", "johns-utils", "", "personal"},
		{"go", "github.com/someone/my-lib/v2", "v2.0.0", "personal"},
		{"npm", "a-thing", "git+https://host.test/a.git", "source repository"},
		{"npm", "a-thing", "someone/a-thing#v1", "source repository"},
		{"npm", "a-thing", "^1.0.0", ""},
	} {
		got := deps.analyzeDependency(1, 1, "f", c.name, c.version, c.ecosystem)
		ok := len(got) == 0 && c.want == ""
		if len(got) == 1 && c.want != "" {
			ok = strings.Contains(got[0].RiskReason, c.want) || (c.want == "malicious" && got[0].IsMalicious)
		}
		if !ok {
			t.Errorf("%s %s@%s: want %q, got %+v", c.ecosystem, c.name, c.version, c.want, got)
		}
	}
}

func flagged(file, content string) []string {
	var out []string
	for _, f := range NewDependencyScanner(nil).ScanFile(1, 1, file, []byte(content)) {
		out = append(out, fmt.Sprintf("%s:%d", f.DependencyName, f.LineNumber))
	}
	slices.Sort(out)
	return out
}

func TestSourceImports(t *testing.T) {
	for file, c := range map[string]struct{ content, want string }{
		// The language's own modules and the project's own paths are not dependencies.
		"a.py": {"import os, sys\nimport urllib.request\nfrom . import x\nimport json, reqeusts\n", "reqeusts:4"},
		"a.js": {"import fs from 'fs'\nimport a from './a'\nimport b from '@/b'\nconst w = require('node:worker_threads')\nimport d from 'lodash/debounce'\nimport e from 'axois/x'\n", "axois:6"},
		"a.go": {"import (\n\t\"encoding/base64\"\n\t\"net/http\"\n\t\"github.com/gorila/mux/sub\"\n)\n", "github.com/gorila/mux:4"},
		"a.rs": {"use std::io;\nuse crate::x;\nuse serde::Serialize;\n", ""},
	} {
		if got := strings.Join(flagged(file, c.content), " "); got != c.want {
			t.Errorf("%s: got %q, want %q", file, got, c.want)
		}
	}
}

func TestManifests(t *testing.T) {
	for file, c := range map[string]struct{ content, want string }{
		"go.mod": {"module github.com/me/app-test\ngo 1.22\ntoolchain go1.22.1\nrequire github.com/x/a-utils v1.0.0\nrequire (\n\tgithub.com/x/b-lib v0.1.0 // indirect\n)\nreplace github.com/x/c-dev => ./c\n",
			"github.com/x/a-utils:0 github.com/x/b-lib:0"},
		// Each module is listed twice, and the hash is not its version.
		"go.sum": {"github.com/x/a-utils v1.0.0 h1:abc=\ngithub.com/x/a-utils v1.0.0/go.mod h1:def=\n", "github.com/x/a-utils:0"},
		// A constraint is not part of the name.
		"requirements.txt": {"django<4  # comment\nflask~=2.0\nrequests[socks]>=2\nmylib @ git+https://host.test/r.git\n", "mylib:0"},
		"Gemfile":          {"gem 'rails'\ngem 'thing', git: 'https://host.test/thing.git'\n", "thing:0"},
	} {
		if got := strings.Join(flagged(file, c.content), " "); got != c.want {
			t.Errorf("%s: got %q, want %q", file, got, c.want)
		}
	}
}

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

func TestRequirementURLNames(t *testing.T) {
	// A name taken from a URL must not carry its token or password along.
	for line, want := range map[string]string{
		"https://host.test/dl/pkg.tar.gz?token=s3cret":    "pkg.tar.gz",
		"https://bot:s3cret@host.test":                    "host.test",
		"git+https://bot:s3cret@host.test/o/r.git":        "r",
		"https://host.test/dl/x.whl?key=s3cret#egg=mylib": "mylib",
	} {
		got := NewDependencyScanner(nil).ScanFile(1, 1, "requirements.txt", []byte(line+"\n"))
		if len(got) != 1 || got[0].DependencyName != want {
			t.Errorf("%s: want a finding named %q, got %+v", line, want, got)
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
