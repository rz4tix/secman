package deps

import (
	"encoding/json"
	"errors"
	"fmt"
	"maps"
	"path"
	"reflect"
	"slices"
	"sort"
	"strconv"
	"strings"

	"github.com/rz4tix/secman/internal/redact"
)

// FileKind says what a file of a repository means for dependency analysis.
type FileKind int

const (
	NotDependencyFile FileKind = iota
	Manifest                   // declares dependencies
	Config                     // only says where packages come from
	Unsupported                // declares dependencies in a form that is not read
)

const (
	maxFileDependencies = 20000
	maxFileProblems     = 10
	maxJSONDepth        = 64
	maxLinePath         = 1024    // bytes of one JSON member path whose line is kept
	maxLineBytes        = 8 << 20 // of all the kept paths of a file
)

// Registry is a package source that a file sets for dependencies.
type Registry struct {
	Ecosystem string
	File      string
	Scope     string // an npm scope such as "@myorg"
	URL       string
	// Additional sources are searched next to the default one, not instead of it.
	Additional bool
	// Dir settings apply to all files below their folder, not only their own.
	Dir bool
}

// Include is a file that a requirements file reads.
type Include struct {
	Path       string
	Constraint bool
}

// PackageName is a package the repository itself defines.
type PackageName struct {
	Ecosystem, Name string
}

// Result is what one file says.
type Result struct {
	File       string
	Deps       []Dependency
	Registries []Registry
	Includes   []Include
	LocalNames []PackageName
	Problems   []string
	// Locked files record what was installed.
	Locked bool
	// Workspaces says that the file links the packages of the repository.
	Workspaces bool
	// IncludesCut says that more files are included than were kept.
	IncludesCut bool
}

type parsing struct {
	file    string
	content string
	starts  []int // offset of the start of each line
	out     Result
	cursor  int // where textLine searches from
	misses  int
	keys    map[string]int // built by keyLine
	full    bool
}

// keyLine returns the line on which a TOML key or table is set, or 0.
func (p *parsing) keyLine(key string) int {
	if p.keys == nil {
		p.keys = map[string]int{}
		for i, line := range p.lines() {
			line = strings.TrimSpace(line)
			name := ""
			if strings.HasPrefix(line, "[") {
				name = strings.Trim(line, "[] ")
				name = name[strings.LastIndexByte(name, '.')+1:]
			} else if before, _, found := strings.Cut(line, "="); found {
				name = before
			}
			name = unquote(name)
			if _, seen := p.keys[name]; !seen && name != "" {
				p.keys[name] = i + 1
			}
		}
	}
	return p.keys[key]
}

// unquote removes the quotes around a value.
func unquote(s string) string {
	s = strings.TrimSpace(s)
	if len(s) >= 2 && (s[0] == '"' || s[0] == '\'') && s[len(s)-1] == s[0] {
		return s[1 : len(s)-1]
	}
	return s
}

func sortedKeys[V any](m map[string]V) []string {
	return slices.Sorted(maps.Keys(m))
}

func newParsing(file, content string) *parsing {
	p := &parsing{file: file, content: content, starts: []int{0}, out: Result{File: file}}
	for i := 0; i < len(content); i++ {
		if content[i] == '\n' {
			p.starts = append(p.starts, i+1)
		}
	}
	return p
}

// line returns the line number of an offset in the file.
func (p *parsing) line(offset int) int {
	return sort.Search(len(p.starts), func(i int) bool { return p.starts[i] > offset })
}

// textLine returns the line of the next occurrence of a text, or 0.
func (p *parsing) textLine(text string) int {
	if text == "" || p.misses > 50 {
		return 0
	}
	if i := strings.Index(p.content[p.cursor:], text); i >= 0 {
		p.cursor += i
		return p.line(p.cursor)
	}
	if i := strings.Index(p.content, text); i >= 0 {
		p.cursor = i
		return p.line(i)
	}
	p.misses++
	return 0
}

// lines returns the lines of the file without line ends.
func (p *parsing) lines() []string {
	lines := strings.Split(p.content, "\n")
	for i := range lines {
		lines[i] = strings.TrimSuffix(lines[i], "\r")
	}
	return lines
}

func (p *parsing) add(d Dependency) {
	if len(p.out.Deps) >= maxFileDependencies {
		if !p.full {
			p.problem("more than %d dependencies; the rest were not read", maxFileDependencies)
			p.full = true
		}
		return
	}
	d.Name = bounded(redact.Text(strings.TrimSpace(d.Name)), maxName)
	if d.Name == "" {
		return
	}
	d.Spec = cleanSpec(d.Spec)
	d.Version = bounded(cleanSpec(d.Version), maxName)
	d.Replaces = bounded(redact.Text(d.Replaces), maxName)
	d.Note = bounded(redact.Text(d.Note), maxText)
	d.File = p.file
	if d.SourceType == "" {
		d.SourceType = SourceRegistry
	}
	if d.Scope == "" {
		d.Scope = ScopeRuntime
	}
	p.out.Deps = append(p.out.Deps, d)
}

func (p *parsing) problem(format string, args ...any) {
	if len(p.out.Problems) >= maxFileProblems {
		return
	}
	message := bounded(redact.Text(fmt.Sprintf(format, args...)), maxText)
	if !slices.Contains(p.out.Problems, message) {
		p.out.Problems = append(p.out.Problems, message)
	}
}

func (p *parsing) registry(r Registry) {
	r.File = p.file
	if r.URL != "" && len(p.out.Registries) < 100 {
		p.out.Registries = append(p.out.Registries, r)
	}
}

func (p *parsing) local(ecosystem, name string) {
	if name = strings.TrimSpace(name); name != "" && len(p.out.LocalNames) < 1000 {
		p.out.LocalNames = append(p.out.LocalNames, PackageName{ecosystem, bounded(name, maxName)})
	}
}

// setPath records that a dependency is a folder or file, not a package.
func (p *parsing) setPath(d *Dependency, value string) {
	d.SourceType = SourcePath
	resolved, outside := localPath(p.file, value)
	d.SourceURL, d.OutsideRepo = cleanSpec(resolved), outside
}

func setGit(d *Dependency, address, ref string) {
	d.SourceType = SourceGit
	d.SourceURL = address
	d.GitRef = ref
	d.Pinned = isCommitSHA(ref)
}

// decodeJSON reads the file into v. Member names are compared exactly, as the
// package managers do: encoding/json alone lets "Dependencies" stand in for
// "dependencies", which would hide them. Values of an unexpected type are
// skipped and reported; a file that is not JSON is reported and not read.
func (p *parsing) decodeJSON(v any) bool {
	invalid := func() bool {
		p.problem("not valid JSON")
		return false
	}
	if !json.Valid([]byte(p.content)) {
		return invalid()
	}
	decoder := json.NewDecoder(strings.NewReader(p.content))
	decoder.UseNumber()
	var document any
	if err := decoder.Decode(&document); err != nil {
		return invalid()
	}
	exact, err := json.Marshal(exactMembers(document, reflect.TypeOf(v)))
	if err != nil {
		return invalid()
	}
	err = json.Unmarshal(exact, v)
	if err == nil {
		return true
	}
	var mismatch *json.UnmarshalTypeError
	if errors.As(err, &mismatch) {
		p.problem("unexpected value for %q; some entries were not read", mismatch.Field)
		return true
	}
	return invalid()
}

var rawJSON = reflect.TypeOf(json.RawMessage(nil))

// exactMembers drops the members of a decoded document that no field of t has
// exactly the name of.
func exactMembers(value any, t reflect.Type) any {
	for t.Kind() == reflect.Pointer {
		t = t.Elem()
	}
	if t == rawJSON {
		return value
	}
	switch t.Kind() {
	case reflect.Struct:
		members, ok := value.(map[string]any)
		if !ok {
			return value
		}
		kept := map[string]any{}
		for i := range t.NumField() {
			field := t.Field(i)
			name, _, _ := strings.Cut(field.Tag.Get("json"), ",")
			if name == "" {
				name = field.Name
			}
			if member, ok := members[name]; ok {
				kept[name] = exactMembers(member, field.Type)
			}
		}
		return kept
	case reflect.Map:
		if members, ok := value.(map[string]any); ok {
			for key, member := range members {
				members[key] = exactMembers(member, t.Elem())
			}
		}
	case reflect.Slice:
		if items, ok := value.([]any); ok {
			for i, item := range items {
				items[i] = exactMembers(item, t.Elem())
			}
		}
	}
	return value
}

// jsonKey joins the path of a member of a JSON document.
func jsonKey(parts ...string) string { return strings.Join(parts, "\x00") }

// jsonLines maps the path of the object members of the file to their lines.
// Very long paths are left out, so that a crafted file cannot use up memory.
func (p *parsing) jsonLines() map[string]int {
	lines := map[string]int{}
	decoder := json.NewDecoder(strings.NewReader(p.content))
	tooDeep := errors.New("too deep")
	kept := 0
	// prefix is the path of the value being read. record turns false below a
	// path that is too long to keep.
	var walk func(prefix string, depth int, record bool) error
	walk = func(prefix string, depth int, record bool) error {
		token, err := decoder.Token()
		if err != nil {
			return err
		}
		delim, ok := token.(json.Delim)
		if !ok {
			return nil
		}
		if depth > maxJSONDepth {
			return tooDeep
		}
		child := func(key string) (string, bool) {
			if !record || len(prefix)+len(key) >= maxLinePath {
				return "", false
			}
			if depth == 0 {
				return key, true
			}
			return jsonKey(prefix, key), true
		}
		switch delim {
		case '{':
			for decoder.More() {
				keyToken, err := decoder.Token()
				if err != nil {
					return err
				}
				key, _ := keyToken.(string)
				at, keep := child(key)
				if keep && kept < maxLineBytes {
					lines[at] = p.line(int(decoder.InputOffset()))
					kept += len(at)
				}
				if err := walk(at, depth+1, keep); err != nil {
					return err
				}
			}
		case '[':
			for i := 0; decoder.More(); i++ {
				at, keep := child(strconv.Itoa(i))
				if err := walk(at, depth+1, keep); err != nil {
					return err
				}
			}
		}
		_, err = decoder.Token()
		return err
	}
	_ = walk("", 0, true) // lines that were not reached stay 0
	return lines
}

// Dependency files in formats that cannot be read without running them.
var unsupportedFiles = []string{
	"setup.py", "build.sbt", "package.swift", "pubspec.yaml", "mix.exs", "bun.lock", "bun.lockb",
	"conanfile.txt", "conanfile.py", "paket.dependencies", "deps.edn", "project.clj", "cpanfile",
	"podfile", "cartfile",
}

func isRequirementsFile(file string) bool {
	lower := strings.ToLower(path.Base(file))
	switch {
	case strings.HasSuffix(lower, ".txt"):
		return strings.HasPrefix(lower, "requirements") || strings.HasSuffix(lower, "requirements.txt") ||
			strings.HasPrefix(lower, "constraints") || strings.EqualFold(path.Base(path.Dir(file)), "requirements")
	case strings.HasSuffix(lower, ".in"):
		return strings.HasPrefix(lower, "requirements")
	}
	return false
}

func parserFor(file string) (func(*parsing), FileKind) {
	lower := strings.ToLower(path.Base(file))
	switch lower {
	case "package.json":
		return parsePackageJSON, Manifest
	case "package-lock.json", "npm-shrinkwrap.json":
		return parseNPMLock, Manifest
	case "yarn.lock":
		return parseYarnLock, Manifest
	case "pnpm-lock.yaml":
		return parsePNPMLock, Manifest
	case ".npmrc":
		return parseNPMRC, Config
	case ".yarnrc":
		return parseYarnRC, Config
	case ".yarnrc.yml":
		return parseYarnRCYML, Config
	case "pyproject.toml":
		return parsePyproject, Manifest
	case "pipfile":
		return parsePipfile, Manifest
	case "pipfile.lock":
		return parsePipfileLock, Manifest
	case "poetry.lock":
		return parsePoetryLock, Manifest
	case "uv.lock":
		return parseUVLock, Manifest
	case "setup.cfg":
		return parseSetupCfg, Manifest
	case "pip.conf", "pip.ini":
		return parsePipConf, Config
	case "go.mod":
		return parseGoMod, Manifest
	case "go.work":
		return parseGoWork, Manifest
	case "libs.versions.toml":
		return parseVersionCatalog, Manifest
	case "packages.config":
		return parsePackagesConfig, Manifest
	case "packages.lock.json":
		return parseNuGetLock, Manifest
	case "directory.packages.props", "directory.build.props":
		return parseMSBuild, Manifest
	case "nuget.config":
		return parseNuGetConfig, Config
	case "cargo.toml":
		return parseCargoTOML, Manifest
	case "cargo.lock":
		return parseCargoLock, Manifest
	case "gemfile", "gems.rb":
		return parseGemfile, Manifest
	case "gemfile.lock", "gems.locked":
		return parseGemfileLock, Manifest
	case "composer.json":
		return parseComposerJSON, Manifest
	case "composer.lock":
		return parseComposerLock, Manifest
	case ".gitmodules":
		return parseGitModules, Manifest
	}
	switch {
	case slices.Contains(unsupportedFiles, lower), strings.HasSuffix(lower, ".gemspec"):
		return nil, Unsupported
	case isRequirementsFile(file):
		return parseRequirementsFile, Manifest
	case lower == "pom.xml" || strings.HasSuffix(lower, ".pom.xml") || strings.HasSuffix(lower, "-pom.xml"):
		return parsePOM, Manifest
	case strings.HasSuffix(lower, ".gradle"), strings.HasSuffix(lower, ".gradle.kts"):
		return parseGradle, Manifest
	case strings.HasSuffix(lower, ".csproj"), strings.HasSuffix(lower, ".fsproj"), strings.HasSuffix(lower, ".vbproj"):
		return parseMSBuild, Manifest
	}
	return nil, NotDependencyFile
}

// Kind reports what a file means for dependency analysis, judged by its path.
func Kind(file string) FileKind {
	_, kind := parserFor(file)
	return kind
}

// Parse reads one dependency file. A file that cannot be read reliably is
// reported in the problems of the result.
func Parse(file string, content []byte) Result {
	parse, kind := parserFor(file)
	switch kind {
	case NotDependencyFile:
		return Result{File: file}
	case Unsupported:
		return Result{File: file, Problems: []string{"this dependency file format is not supported"}}
	}
	return run(file, content, parse)
}

// ParseIncluded reads a file that a requirements file includes, whatever its
// name is.
func ParseIncluded(file string, content []byte, constraint bool) Result {
	return run(file, content, func(p *parsing) { parseRequirements(p, constraint) })
}

func run(file string, content []byte, parse func(*parsing)) (result Result) {
	text := strings.TrimPrefix(string(content), "\ufeff")
	if strings.IndexByte(text, 0) >= 0 {
		return Result{File: file, Problems: []string{"not a UTF-8 text file"}}
	}
	p := newParsing(file, text)
	defer func() {
		if recover() != nil {
			p.problem("could not be parsed")
		}
		result = p.out
	}()
	parse(p)
	return p.out
}
