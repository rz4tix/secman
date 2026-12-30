package deps

import (
	"fmt"
	"slices"
	"strings"
	"testing"
)

const commit = "0123456789012345678901234567890123456789"

func find(t *testing.T, dependencies []Dependency, name string) Dependency {
	t.Helper()
	for _, d := range dependencies {
		if d.Name == name {
			return d
		}
	}
	t.Errorf("no dependency %q in %+v", name, dependencies)
	return Dependency{}
}

type want struct {
	name, source, url, version string
}

func check(t *testing.T, dependencies []Dependency, wanted ...want) {
	t.Helper()
	for _, w := range wanted {
		d := find(t, dependencies, w.name)
		if d.SourceType != w.source || d.SourceURL != w.url || d.Version != w.version {
			t.Errorf("%s: got source %q url %q version %q, want %q %q %q",
				w.name, d.SourceType, d.SourceURL, d.Version, w.source, w.url, w.version)
		}
	}
}

func parse(t *testing.T, file, content string) Result {
	t.Helper()
	result := Parse(file, []byte(content))
	if len(result.Problems) > 0 {
		t.Errorf("%s: %v", file, result.Problems)
	}
	return result
}

func TestPackageJSON(t *testing.T) {
	result := parse(t, "package.json", `{
  "name": "app",
  "dependencies": {
    "lodash": "4.17.21",
    "alias": "npm:real-pkg@^2.0.0",
    "local": "file:../outside",
    "inside": "link:./libs/inside",
    "ws": "workspace:*",
    "short": "owner/repo#v1",
    "tar": "https://example.com/pkg.tgz",
    "git": "git+ssh://git@github.com/org/repo.git#`+commit+`"
  },
  "overrides": {"a": {"b": "1.0.0"}},
  "resolutions": {"**/c": "2.0.0"}
}`)
	check(t, result.Deps,
		want{"lodash", SourceRegistry, "", "4.17.21"},
		want{"real-pkg", SourceRegistry, "", ""},
		want{"local", SourcePath, "../outside", ""},
		want{"inside", SourcePath, "libs/inside", ""},
		want{"ws", SourceWorkspace, "", ""},
		want{"short", SourceGit, "https://github.com/owner/repo", ""},
		want{"tar", SourceURL, "https://example.com/pkg.tgz", ""},
		want{"git", SourceGit, "ssh://github.com/org/repo.git", ""},
		want{"b", SourceRegistry, "", "1.0.0"},
		want{"c", SourceRegistry, "", "2.0.0"},
	)
	if d := find(t, result.Deps, "local"); !d.OutsideRepo {
		t.Error("a path above the repository is not marked")
	}
	if d := find(t, result.Deps, "git"); !d.Pinned {
		t.Error("a full commit is not taken as pinned")
	}
	if d := find(t, result.Deps, "short"); d.Pinned || d.GitRef != "v1" {
		t.Errorf("tag taken as pinned: %+v", d)
	}
	if d := find(t, result.Deps, "lodash"); d.Line != 4 || !d.Direct {
		t.Errorf("line %d, direct %v", d.Line, d.Direct)
	}
}

func TestNPMLockfiles(t *testing.T) {
	result := parse(t, "package-lock.json", `{"name":"app","lockfileVersion":3,"packages":{
 "":{"name":"app","dependencies":{"lodash":"^4.0.0","priv":"^1.0.0"}},
 "node_modules/lodash":{"version":"4.17.21","resolved":"https://registry.npmjs.org/lodash/-/lodash-4.17.21.tgz"},
 "node_modules/priv":{"version":"1.0.0","resolved":"https://npm.corp.example/priv/-/priv-1.0.0.tgz"},
 "node_modules/priv/node_modules/dep":{"version":"2.0.0","resolved":"git+ssh://git@github.com/o/r.git#`+commit+`"}
}}`)
	check(t, result.Deps,
		want{"lodash", SourceRegistry, "https://registry.npmjs.org/lodash/-/lodash-4.17.21.tgz", "4.17.21"},
		want{"priv", SourceRegistry, "https://npm.corp.example/priv/-/priv-1.0.0.tgz", "1.0.0"},
		want{"dep", SourceGit, "ssh://github.com/o/r.git", "2.0.0"},
	)
	if !find(t, result.Deps, "lodash").Direct || find(t, result.Deps, "dep").Direct {
		t.Error("direct and transitive entries are mixed up")
	}

	classic := parse(t, "yarn.lock", `# yarn lockfile v1

"@scope/a@^1.0.0", "@scope/a@^1.1.0":
  version "1.2.0"
  resolved "https://registry.yarnpkg.com/@scope/a/-/a-1.2.0.tgz#abc"

b@https://codeload.github.com/o/b/tar.gz/`+commit+`:
  version "0.1.0"
  resolved "https://codeload.github.com/o/b/tar.gz/`+commit+`"
`)
	check(t, classic.Deps,
		want{"@scope/a", SourceRegistry, "https://registry.yarnpkg.com/@scope/a/-/a-1.2.0.tgz", "1.2.0"},
		want{"b", SourceGit, "https://github.com/o/b", "0.1.0"},
	)

	berry := parse(t, "yarn.lock", `__metadata:
  version: 6

"a@npm:^1.0.0":
  version: 1.0.1
  resolution: "a@npm:1.0.1"

"app@workspace:.":
  version: 0.0.0-use.local
  resolution: "app@workspace:."

"g@https://github.com/o/g.git#commit=`+commit+`":
  version: 1.0.0
  resolution: "g@https://github.com/o/g.git#commit=`+commit+`"
`)
	check(t, berry.Deps,
		want{"a", SourceRegistry, "", "1.0.1"},
		want{"g", SourceGit, "https://github.com/o/g.git", "1.0.0"},
	)

	pnpm := parse(t, "pnpm-lock.yaml", `lockfileVersion: '9.0'
importers:
  .:
    dependencies:
      a:
        specifier: ^1.0.0
        version: 1.0.0
packages:
  a@1.0.0:
    resolution: {integrity: sha512-x}
  '@s/t@2.0.0':
    resolution: {tarball: https://files.example.com/t.tgz}
`)
	check(t, pnpm.Deps,
		want{"a", SourceRegistry, "", "1.0.0"},
		want{"@s/t", SourceURL, "https://files.example.com/t.tgz", "2.0.0"},
	)
}

func TestPythonFiles(t *testing.T) {
	requirements := parse(t, "requirements.txt", `-i https://user:s3cret@pypi.corp.example/simple
--extra-index-url https://pypi.org/simple
-r base.txt
requests==2.31.0 \
  --hash=sha256:abc
flask>=2.0 ; python_version > "3.8"
mylib @ https://example.com/mylib-1.0.tar.gz
-e git+https://tok@github.com/org/tool.git@main#egg=tool
./libs/local
`)
	check(t, requirements.Deps,
		want{"requests", SourceRegistry, "", "2.31.0"},
		want{"flask", SourceRegistry, "", ""},
		want{"mylib", SourceURL, "https://example.com/mylib-1.0.tar.gz", ""},
		want{"tool", SourceGit, "https://github.com/org/tool.git", ""},
		want{"local", SourcePath, "libs/local", ""},
	)
	if len(requirements.Includes) != 1 || requirements.Includes[0].Path != "base.txt" {
		t.Errorf("includes %+v", requirements.Includes)
	}
	if d := find(t, requirements.Deps, "tool"); d.GitRef != "main" {
		t.Errorf("ref %q", d.GitRef)
	}

	resolved := Resolve([]Result{requirements})
	d := find(t, resolved, "requests")
	if d.SourceURL != "https://pypi.corp.example/simple" || !slices.Contains(d.ExtraSources, "https://pypi.org/simple") {
		t.Errorf("index options not applied: %+v", d)
	}

	poetry := parse(t, "pyproject.toml", `[project]
name = "app"
dependencies = ["httpx==0.27.0"]

[tool.poetry.dependencies]
python = "^3.11"
django = "5.0.0"
private = { version = "^1", source = "corp" }
forked = { git = "https://github.com/o/forked.git", rev = "`+commit+`" }

[[tool.poetry.source]]
name = "corp"
url = "https://pypi.corp.example/simple"
priority = "explicit"
`)
	check(t, poetry.Deps,
		want{"httpx", SourceRegistry, "", "0.27.0"},
		want{"django", SourceRegistry, "", "5.0.0"},
		want{"private", SourceRegistry, "https://pypi.corp.example/simple", ""},
		want{"forked", SourceGit, "https://github.com/o/forked.git", ""},
	)

	setup := parse(t, "setup.cfg", "[options]\ninstall_requires =\n    attrs==23.1.0\n    six\n")
	check(t, setup.Deps, want{"attrs", SourceRegistry, "", "23.1.0"}, want{"six", SourceRegistry, "", ""})

	locked := parse(t, "uv.lock", `version = 1

[[package]]
name = "app"
version = "0.1.0"
source = { editable = "." }

[[package]]
name = "idna"
version = "3.7"
source = { registry = "https://pypi.org/simple" }
`)
	check(t, locked.Deps, want{"idna", SourceRegistry, "https://pypi.org/simple", "3.7"})
}

func TestGoModules(t *testing.T) {
	result := parse(t, "go.mod", `module example.com/app

go 1.22

require (
	github.com/gin-gonic/gin v1.9.1
	golang.org/x/text v0.3.0 // indirect
)

require example.com/lib v1.0.0

replace github.com/gin-gonic/gin => github.com/fork/gin v1.9.2
replace example.com/lib => ../lib
`)
	check(t, result.Deps,
		want{"github.com/fork/gin", SourceRegistry, "", "v1.9.2"},
		want{"golang.org/x/text", SourceRegistry, "", "v0.3.0"},
		want{"example.com/lib", SourcePath, "../lib", "v1.0.0"},
	)
	if find(t, result.Deps, "golang.org/x/text").Direct {
		t.Error("// indirect ignored")
	}
	if d := find(t, result.Deps, "github.com/fork/gin"); d.Replaces != "github.com/gin-gonic/gin" {
		t.Errorf("replaces %q", d.Replaces)
	}
	if !find(t, result.Deps, "example.com/lib").OutsideRepo {
		t.Error("a replacement outside the repository is not marked")
	}
	// The same folder is inside the repository for a module further down.
	nested := parse(t, "tools/go.mod", "require a.example/b v1.0.0\nreplace a.example/b => ../lib\n")
	if d := find(t, nested.Deps, "a.example/b"); d.OutsideRepo || d.SourceURL != "lib" {
		t.Errorf("nested replacement %+v", d)
	}
}

func TestJavaFiles(t *testing.T) {
	pom := parse(t, "pom.xml", `<?xml version="1.0"?>
<project>
  <groupId>com.example</groupId><artifactId>app</artifactId><version>1.0</version>
  <properties><junit.version>5.10.0</junit.version></properties>
  <dependencies>
    <dependency><groupId>org.junit.jupiter</groupId><artifactId>junit-jupiter</artifactId>
      <version>${junit.version}</version><scope>test</scope></dependency>
    <dependency><groupId>local</groupId><artifactId>jar</artifactId><version>1</version>
      <scope>system</scope><systemPath>${project.basedir}/lib/a.jar</systemPath></dependency>
  </dependencies>
  <repositories><repository><id>corp</id><url>https://repo.corp.example/maven</url></repository></repositories>
</project>`)
	check(t, pom.Deps,
		want{"org.junit.jupiter:junit-jupiter", SourceRegistry, "", "5.10.0"},
		want{"local:jar", SourcePath, "lib/a.jar", "1"},
	)
	if len(pom.Registries) != 1 || !pom.Registries[0].Additional {
		t.Errorf("repositories %+v", pom.Registries)
	}

	gradle := parse(t, "app/build.gradle.kts", `plugins { java }
repositories {
    mavenCentral()
    maven { url = uri("http://repo.corp.example/releases") }
}
dependencies {
    implementation("com.google.guava:guava:32.0.0-jre")
    testImplementation(group = "junit", name = "junit", version = "4.13.2")
    implementation(project(":lib"))
}
`)
	check(t, gradle.Deps,
		want{"com.google.guava:guava", SourceRegistry, "", "32.0.0-jre"},
		want{"junit:junit", SourceRegistry, "", "4.13.2"},
	)
	if len(gradle.Registries) != 1 || gradle.Registries[0].URL != "http://repo.corp.example/releases" {
		t.Errorf("repositories %+v", gradle.Registries)
	}

	catalog := parse(t, "gradle/libs.versions.toml", `[versions]
okhttp = "4.12.0"

[libraries]
okhttp = { module = "com.squareup.okhttp3:okhttp", version.ref = "okhttp" }
`)
	check(t, catalog.Deps, want{"com.squareup.okhttp3:okhttp", SourceRegistry, "", "4.12.0"})
}

func TestOtherEcosystems(t *testing.T) {
	csproj := parse(t, "src/App/App.csproj", `<Project><ItemGroup>
<PackageReference Include="Newtonsoft.Json" Version="13.0.3" />
<PackageReference Include="Serilog"><Version>3.1.1</Version></PackageReference>
<ProjectReference Include="..\Lib\Lib.csproj" />
</ItemGroup></Project>`)
	check(t, csproj.Deps,
		want{"Newtonsoft.Json", SourceRegistry, "", "13.0.3"},
		want{"Serilog", SourceRegistry, "", "3.1.1"},
		want{"Lib", SourceWorkspace, "src/Lib/Lib.csproj", ""},
	)

	cargo := parse(t, "Cargo.toml", `[package]
name = "app"

[dependencies]
serde = "=1.0.200"
fork = { git = "https://github.com/o/fork", branch = "main" }
near = { path = "crates/near" }
corp = { version = "1", registry = "corp" }
`)
	check(t, cargo.Deps,
		want{"serde", SourceRegistry, "", "1.0.200"},
		want{"fork", SourceGit, "https://github.com/o/fork", ""},
		want{"near", SourcePath, "crates/near", ""},
		want{"corp", SourceRegistry, "cargo-registry:corp", ""},
	)

	gemfile := parse(t, "Gemfile", `source "https://rubygems.org"
gem "rails", "7.1.0"
gem 'forked', git: 'https://github.com/o/forked.git', tag: 'v1'
source "https://gems.corp.example" do
  gem "private"
end
group :test do
  gem "rspec", "~> 3.0"
end
`)
	check(t, gemfile.Deps,
		want{"rails", SourceRegistry, "", "7.1.0"},
		want{"forked", SourceGit, "https://github.com/o/forked.git", ""},
		want{"private", SourceRegistry, "https://gems.corp.example", ""},
		want{"rspec", SourceRegistry, "", ""},
	)

	composer := parse(t, "composer.json", `{"require":{"php":">=8.1","ext-json":"*","monolog/monolog":"3.5.0"},
"repositories":[{"type":"vcs","url":"https://github.com/o/fork"}]}`)
	check(t, composer.Deps,
		want{"monolog/monolog", SourceRegistry, "", "3.5.0"},
		want{"fork", SourceGit, "https://github.com/o/fork", ""},
	)
	if len(composer.Deps) != 2 {
		t.Errorf("platform requirements listed: %+v", composer.Deps)
	}

	modules := parse(t, ".gitmodules", "[submodule \"lib\"]\n\tpath = vendor/lib\n\turl = git@github.com:o/lib.git\n")
	check(t, modules.Deps, want{"vendor/lib", SourceGit, "ssh://github.com/o/lib.git", ""})
}

func TestUnreadableFiles(t *testing.T) {
	for _, file := range []string{"setup.py", "x.gemspec", "bun.lockb"} {
		if result := Parse(file, []byte("x")); len(result.Problems) != 1 {
			t.Errorf("%s is not reported as unsupported: %+v", file, result)
		}
	}
	for _, file := range []string{"package.json", "package-lock.json", "pyproject.toml", "pnpm-lock.yaml", "pom.xml"} {
		if result := Parse(file, []byte("{[<:")); len(result.Problems) == 0 {
			t.Errorf("broken %s is not reported", file)
		}
	}
	if Kind("README.md") != NotDependencyFile || Kind("requirements/base.txt") != Manifest ||
		Kind("web/.npmrc") != Config {
		t.Error("files are not told apart")
	}
}

// No value taken from a file keeps the password or token of an address.
func TestCredentialsAreRemoved(t *testing.T) {
	const secret = "s3cretvalue"
	files := map[string]string{
		"package.json": `{"dependencies":{"a":"git+https://user:` + secret + `@git.example.com/a.git","b":"https://` + secret +
			`@example.com/b.tgz?token=` + secret + `"}}`,
		".npmrc":                "registry=https://user:" + secret + "@npm.example.com/\n//npm.example.com/:_authToken=" + secret + "\n",
		"requirements.txt":      "--index-url https://u:" + secret + "@pypi.example.com/simple\nc @ https://u:" + secret + "@example.com/c.whl\ngit+" + "u:" + secret + "@host.example.com:repo\nd\n",
		"pip.conf":              "[global]\nindex-url = https://u:" + secret + "@pypi.example.com/simple\n",
		".gitmodules":           "[submodule \"m\"]\npath = m\nurl = https://oauth2:" + secret + "@gitlab.example.com/m.git\n",
		"Gemfile":               "gem 'e', git: 'https://u:" + secret + "@example.com/e.git'\n",
		"sub/composer.json":     `{"repositories":[{"type":"composer","url":"https://u:` + secret + `@repo.example.com"}],"require":{"v/p":"1.0.0"}}`,
		"nuget.config":          `<configuration><packageSources><add key="x" value="https://u:` + secret + `@nuget.example.com/index.json"/></packageSources></configuration>`,
		"other/build.gradle":    "repositories { maven { url 'https://u:" + secret + "@repo.example.com/m2' } }\ndependencies { implementation 'g:a:1' }\n",
		"scp/requirements.txt":  "git+git@github.com:o/r.git@v1\n",
		"third/pyproject.toml":  "[project]\ndependencies = [\"f @ git+https://" + secret + "@example.com/f\"]\n",
		"fourth/Cargo.toml":     "[dependencies]\ng = { git = \"https://" + secret + "@example.com/g\" }\n",
		"fifth/package.json":    `{"dependencies":{"h":"u:` + secret + `@example.com:o/h.git","k":"git@u:` + secret + `@example.com:o/k.git"}}`,
		"sixth/.yarnrc.yml":     "npmRegistryServer: https://u:" + secret + "@npm.example.com\n",
		"seventh/composer.lock": `{"packages":[{"name":"i/j","version":"1","dist":{"type":"zip","url":"https://u:` + secret + `@example.com/j.zip"}}]}`,
	}
	var results []Result
	for file, content := range files {
		results = append(results, Parse(file, []byte(content)))
	}
	everything := fmt.Sprintf("%+v %+v", results, Resolve(results))
	if i := strings.Index(everything, secret); i >= 0 {
		t.Errorf("secret kept: %s", everything[max(0, i-200):i+len(secret)])
	}
}

func FuzzParse(f *testing.F) {
	names := []string{
		"package.json", "package-lock.json", "yarn.lock", "pnpm-lock.yaml", ".npmrc", ".yarnrc.yml",
		"requirements.txt", "pyproject.toml", "Pipfile", "Pipfile.lock", "poetry.lock", "uv.lock", "setup.cfg",
		"go.mod", "go.work", "pom.xml", "build.gradle", "libs.versions.toml", "App.csproj", "nuget.config",
		"packages.lock.json", "Cargo.toml", "Cargo.lock", "Gemfile", "Gemfile.lock", "composer.json",
		"composer.lock", ".gitmodules",
	}
	for i := range names {
		f.Add(i, `{"dependencies":{"a":"1"}}`)
		f.Add(i, "a @ https://u:p@h/\n[[package]]\nname='x'\n<project><dependency/></project>")
	}
	f.Fuzz(func(t *testing.T, i int, content string) {
		if i < 0 {
			i = -(i + 1)
		}
		Resolve([]Result{Parse(names[i%len(names)], []byte(content))})
	})
}
