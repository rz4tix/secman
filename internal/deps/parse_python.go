package deps

import (
	"path"
	"regexp"
	"slices"
	"strings"
	"unicode"
	"unicode/utf8"

	"github.com/pelletier/go-toml/v2"
)

const maxRequirement = 8192

var (
	directReference  = regexp.MustCompile(`^([A-Za-z0-9][A-Za-z0-9._\-]*)\s*(?:\[[^\]]*\])?\s*@\s*(\S+)`)
	namedRequirement = regexp.MustCompile(`^([A-Za-z0-9][A-Za-z0-9._\-]*)\s*(?:\[[^\]]*\])?\s*(.*)$`)
	exactPin         = regexp.MustCompile(`^={2,3}\s*([^,\s*;]+)$`)
)

// pinnedVersion is the exact version a Python or Poetry version spec asks for,
// or "".
func pinnedVersion(spec string) string {
	spec = strings.TrimSpace(spec)
	if pin := exactPin.FindStringSubmatch(spec); pin != nil {
		return pin[1]
	}
	if m := exactVersion.FindStringSubmatch(spec); m != nil {
		return m[1]
	}
	return ""
}

func requirementScope(file string, constraint bool) string {
	lower := strings.ToLower(path.Base(file))
	switch {
	case constraint:
		return ScopeConstraint
	case strings.Contains(lower, "dev") || strings.Contains(lower, "test"):
		return ScopeDev
	}
	return ScopeRuntime
}

func parseRequirementsFile(p *parsing) {
	parseRequirements(p, strings.HasPrefix(strings.ToLower(path.Base(p.file)), "constraints"))
}

// stripComment removes a "#" comment. A "#" inside an address is not one.
func stripComment(line string) string {
	line = strings.TrimSpace(line)
	if strings.HasPrefix(line, "#") {
		return ""
	}
	for _, marker := range []string{" #", "\t#"} {
		if i := strings.Index(line, marker); i >= 0 {
			line = line[:i]
		}
	}
	return strings.TrimSpace(line)
}

// The long options pip accepts in a requirements file, and whether each takes a
// value.
var pipLongOptions = map[string]bool{
	"index-url": true, "pypi-url": true, "extra-index-url": true, "find-links": true,
	"requirement": true, "constraint": true, "editable": true, "trusted-host": true,
	"no-binary": true, "only-binary": true, "use-feature": true, "config-settings": true,
	"global-option": true, "install-option": true, "hash": true, "all-releases": true, "only-final": true,
	"no-index": false, "prefer-binary": false, "require-hashes": false, "pre": false,
}

var pipShortOptions = map[byte]string{'i': "index-url", 'f': "find-links", 'r': "requirement", 'c': "constraint", 'e': "editable"}

// pipOption reads one word that sets an option. attached is a value written in
// the same word, as in "-rx" and "--requirement=x".
func pipOption(word string) (name, attached string, hasValue, ok bool) {
	long, isLong := strings.CutPrefix(word, "--")
	if !isLong {
		if len(word) < 2 {
			return "", "", false, false
		}
		name, ok = pipShortOptions[word[1]]
		return name, word[2:], len(word) > 2, ok
	}
	long, attached, hasValue = strings.Cut(long, "=")
	name = long
	if _, exact := pipLongOptions[name]; !exact {
		// pip takes a beginning that only one option has for the whole name.
		name = ""
		for full := range pipLongOptions {
			if long != "" && strings.HasPrefix(full, long) {
				if name != "" {
					return "", "", false, false
				}
				name = full
			}
		}
	}
	if name == "pypi-url" {
		name = "index-url"
	}
	return name, attached, hasValue, name != ""
}

// shellWords splits a line as Python's shlex does, which pip uses for options.
func shellWords(line string) ([]string, bool) {
	var words []string
	var word strings.Builder
	quote, started, escaped := rune(0), false, false
	for _, c := range line {
		switch {
		case escaped:
			// Inside double quotes only a quote or a backslash can be escaped.
			if quote == '"' && c != '"' && c != '\\' {
				word.WriteByte('\\')
			}
			word.WriteRune(c)
			escaped = false
		case c == quote:
			quote = 0
		case quote == '\'':
			word.WriteRune(c)
		case c == '\\':
			escaped, started = true, true
		case quote == '"':
			word.WriteRune(c)
		case c == '"' || c == '\'':
			quote, started = c, true
		case c == ' ' || c == '\t':
			if started {
				words = append(words, word.String())
				word.Reset()
				started = false
			}
		default:
			word.WriteRune(c)
			started = true
		}
	}
	if quote != 0 || escaped {
		return nil, false
	}
	if started {
		words = append(words, word.String())
	}
	return words, true
}

// pythonLines splits text where Python's str.splitlines does, so that no line
// pip sees is taken for part of another.
func pythonLines(content string) []string {
	var lines []string
	start := 0
	for i, c := range content {
		switch c {
		case '\n', '\r', '\v', '\f', 0x1c, 0x1d, 0x1e, 0x85, 0x2028, 0x2029:
			if i < start { // the "\n" of "\r\n"
				continue
			}
			lines = append(lines, content[start:i])
			start = i + utf8.RuneLen(c)
			if c == '\r' && strings.HasPrefix(content[start:], "\n") {
				start++
			}
		}
	}
	return append(lines, content[start:])
}

type logicalLine struct {
	number int
	text   string
}

// joinLines joins lines ending in "\" as pip does: a line that is a comment
// never continues onto the next one.
func joinLines(lines []string) []logicalLine {
	var joined []logicalLine
	var pending strings.Builder
	start := 0
	for i, line := range lines {
		comment := strings.HasPrefix(strings.TrimLeftFunc(line, unicode.IsSpace), "#")
		if strings.HasSuffix(line, `\`) && !comment {
			if start == 0 {
				start = i + 1
			}
			// All of it is kept: a requirement may follow much padding.
			pending.WriteString(strings.Trim(line, `\`))
			continue
		}
		if comment {
			line = " " + line
		}
		if start == 0 {
			joined = append(joined, logicalLine{i + 1, line})
			continue
		}
		pending.WriteString(line)
		joined = append(joined, logicalLine{start, pending.String()})
		pending.Reset()
		start = 0
	}
	if start != 0 {
		joined = append(joined, logicalLine{start, pending.String()})
	}
	return joined
}

func parseRequirements(p *parsing, constraint bool) {
	scope := requirementScope(p.file, constraint)
	for _, logical := range joinLines(pythonLines(p.content)) {
		number, line := logical.number, stripComment(logical.text)
		if line == "" {
			continue
		}
		// As pip does: what comes before the first word starting with "-" is
		// the requirement, and the rest are options.
		words := strings.Split(line, " ")
		options := slices.IndexFunc(words, func(word string) bool { return strings.HasPrefix(word, "-") })
		switch {
		case options != 0:
			// The options of a requirement, such as --hash, change no source.
			if options > 0 {
				line = strings.Join(words[:options], " ")
			}
			if len(line) > maxRequirement {
				p.problem("line %d is too long to be read", number)
				continue
			}
			p.requirement(line, number, scope, !constraint)
		case len(line) > maxRequirement:
			p.problem("line %d is too long to be read", number)
		default:
			p.pipOptions(line, number, scope, constraint)
		}
	}
}

// pipOptions reads a line of options; all of them apply.
func (p *parsing) pipOptions(line string, number int, scope string, constraint bool) {
	words, ok := shellWords(line)
	if !ok {
		p.problem("line %d could not be read", number)
		return
	}
	for i := 0; i < len(words); i++ {
		if !strings.HasPrefix(words[i], "-") {
			continue // pip ignores it
		}
		name, value, hasValue, ok := pipOption(words[i])
		if !ok {
			p.problem("line %d has an option that is not recognised", number)
			continue
		}
		if !hasValue && pipLongOptions[name] && i+1 < len(words) {
			i++
			value = words[i]
		}
		switch name {
		case "requirement":
			p.include(value, constraint)
		case "constraint":
			p.include(value, true)
		case "editable":
			p.requirement(value, number, scope, !constraint)
		case "index-url":
			p.pipIndex(value, false)
		case "extra-index-url":
			p.pipIndex(value, true)
		case "find-links":
			p.pipFindLinks(value)
		}
	}
}

// How many other files one file may include.
const maxFileIncludes = 50

// include records a requirements or constraints file to be read as well. A
// file named by an address is never fetched.
func (p *parsing) include(value string, constraint bool) {
	if value == "" {
		return
	}
	if isAddress(value) {
		p.problem("includes a file by URL, which is not fetched")
		return
	}
	target, outside := localPath(p.file, value)
	if outside {
		p.problem("includes a file outside the repository")
		return
	}
	if len(p.out.Includes) >= maxFileIncludes {
		p.out.IncludesCut = true
		p.problem("includes more than %d files, the others are not read", maxFileIncludes)
		return
	}
	p.out.Includes = append(p.out.Includes, Include{Path: target, Constraint: constraint})
}

func (p *parsing) pipIndex(value string, additional bool) {
	if value != "" {
		p.registry(Registry{Ecosystem: EcosystemPip, URL: sourceAddress(value), Additional: additional})
	}
}

// pipFindLinks reads --find-links. A folder of the repository is not a problem;
// an address or a folder elsewhere is another source of packages.
func (p *parsing) pipFindLinks(value string) {
	if isAddress(value) {
		p.pipIndex(value, true)
		return
	}
	if target, outside := localPath(p.file, value); outside && value != "" {
		p.registry(Registry{Ecosystem: EcosystemPip, URL: cleanSpec(target), Additional: true})
	}
}

func isArchiveName(name string) bool {
	lower := strings.ToLower(name)
	return strings.HasSuffix(lower, ".whl") || trimArchiveExtension(lower) != lower
}

// lastSegment names a dependency that is given only as an address or a path.
func lastSegment(address string) string {
	address = cleanSpec(address)
	address, _, _ = strings.Cut(address, "#")
	address, _, _ = strings.Cut(address, "?")
	address = strings.TrimRight(strings.ReplaceAll(address, `\`, "/"), "/")
	address = address[strings.LastIndexByte(address, '/')+1:]
	if rest, ok := strings.CutPrefix(address, "[redacted]@"); ok {
		address = rest
	} else if i := strings.LastIndexByte(address, '@'); i > 0 {
		address = address[:i] // "repository@ref"
	}
	address = strings.TrimSuffix(trimArchiveExtension(address), ".git")
	if address == "" || address == "." || address == ".." {
		return "local package"
	}
	return address
}

func eggName(fragment string) string {
	for _, part := range strings.Split(fragment, "&") {
		if name, ok := strings.CutPrefix(part, "egg="); ok {
			name, _, _ = strings.Cut(name, "[")
			return name
		}
	}
	return ""
}

// requirement reads one requirement: "name>=1", "name @ address", an address
// or a path.
func (p *parsing) requirement(text string, line int, scope string, direct bool) {
	text = strings.TrimSpace(text)
	if text == "" {
		return
	}
	d := Dependency{Ecosystem: EcosystemPip, Line: line, Scope: scope, Direct: direct}
	lower := strings.ToLower(text)
	// "git@host:path" looks like "name @ address" but is an address.
	if !strings.HasPrefix(lower, "git@") {
		if m := directReference.FindStringSubmatch(text); m != nil {
			d.Name, d.Spec = m[1], m[2]
			p.pythonAddress(&d, m[2])
			p.add(d)
			return
		}
	}
	token, _, _ := strings.Cut(text, " ")
	token, _, _ = strings.Cut(token, ";")
	if strings.ContainsAny(token, `/\`) || strings.HasPrefix(lower, "git@") || strings.HasPrefix(lower, "file:") ||
		isPathSpec(token) || isArchiveName(token) {
		if i := strings.IndexByte(token, '['); i > 0 && !strings.Contains(token, "://") {
			token = token[:i] // "./folder[extra]"
		}
		_, fragment, _ := strings.Cut(token, "#")
		if d.Name = eggName(fragment); d.Name == "" {
			// The whole of it: a "#" may stand inside a password.
			d.Name = lastSegment(token)
		}
		d.Spec = token
		p.pythonAddress(&d, token)
		p.add(d)
		return
	}
	m := namedRequirement.FindStringSubmatch(text)
	if m == nil {
		p.problem("line %d could not be read", line)
		return
	}
	specifier, _, _ := strings.Cut(m[2], ";")
	specifier = strings.TrimSpace(strings.Trim(strings.TrimSpace(specifier), "()"))
	if specifier != "" && !strings.ContainsAny(specifier[:1], "=<>!~") {
		p.problem("line %d could not be read", line)
		return
	}
	d.Name, d.Spec = m[1], specifier
	if pin := exactPin.FindStringSubmatch(specifier); pin != nil {
		d.Version = pin[1]
	}
	p.add(d)
}

// refSeparator finds the "@ref" pip allows at the end of a git address.
func refSeparator(address string) int {
	start := 0
	if i := strings.Index(address, "://"); i >= 0 {
		slash := strings.IndexByte(address[i+3:], '/')
		if slash < 0 {
			return -1
		}
		start = i + 3 + slash
	} else if i := strings.IndexByte(address, ':'); i >= 0 {
		start = i
	} else {
		return -1
	}
	at := strings.LastIndexByte(address[start:], '@')
	if at < 0 {
		return -1
	}
	return start + at
}

// pythonAddress reads the address of a requirement that does not come from an
// index.
func (p *parsing) pythonAddress(d *Dependency, address string) {
	bare, _, _ := strings.Cut(address, "#")
	lower := strings.ToLower(bare)
	// Cut at "@" or "#", such a password would leave pieces of itself.
	if passwordSpills(address) {
		d.SourceType, d.SourceURL = SourceURL, unreadableAddress
		if strings.HasPrefix(lower, "git+") {
			d.SourceType = SourceGit
		}
		return
	}
	switch {
	case strings.HasPrefix(lower, "git+"), strings.HasPrefix(lower, "git://"), strings.HasPrefix(lower, "git@"):
		ref := ""
		if i := refSeparator(bare); i >= 0 {
			bare, ref = bare[:i], bare[i+1:]
		}
		setGit(d, sourceAddress(bare), bounded(cleanSpec(ref), 128))
	case strings.HasPrefix(lower, "hg+"), strings.HasPrefix(lower, "svn+"), strings.HasPrefix(lower, "bzr+"):
		d.SourceType, d.SourceURL = SourceURL, sourceAddress(bare)
	case strings.HasPrefix(lower, "file:"):
		p.setPath(d, strings.TrimPrefix(bare[len("file:"):], "//"))
	case isAddress(lower):
		if repository, ref, ok := archiveSource(bare); ok {
			setGit(d, repository, ref)
		} else {
			d.SourceType, d.SourceURL = SourceURL, sourceAddress(bare)
		}
	default:
		p.setPath(d, bare)
	}
}

// Helpers for decoded TOML.

func (p *parsing) decodeTOML(v any) bool {
	if err := toml.Unmarshal([]byte(p.content), v); err != nil {
		p.problem("not valid TOML")
		return false
	}
	return true
}

func table(v any) map[string]any {
	m, _ := v.(map[string]any)
	return m
}

func list(v any) []any {
	l, _ := v.([]any)
	return l
}

func text(v any) string {
	s, _ := v.(string)
	return s
}

// tableSource reads the git, url, path and file keys that Poetry, uv, Pipfile
// and Cargo use.
func (p *parsing) tableSource(d *Dependency, source map[string]any) {
	if repository := text(source["git"]); repository != "" {
		ref := ""
		for _, key := range []string{"rev", "ref", "tag", "branch"} {
			if ref = text(source[key]); ref != "" {
				break
			}
		}
		if d.Spec == "" {
			d.Spec = cleanSpec("git " + repository)
		}
		setGit(d, sourceAddress(repository), bounded(cleanSpec(ref), 128))
		return
	}
	address := text(source["url"])
	if address == "" {
		address = text(source["file"])
	}
	switch {
	case address == "":
		if folder := text(source["path"]); folder != "" {
			p.setPath(d, folder)
		}
	case isAddress(address):
		if repository, ref, ok := archiveSource(address); ok {
			setGit(d, repository, ref)
		} else {
			d.SourceType, d.SourceURL = SourceURL, sourceAddress(address)
		}
		if d.Spec == "" {
			d.Spec = cleanSpec(address)
		}
	default:
		p.setPath(d, address)
	}
}

func parsePyproject(p *parsing) {
	var document map[string]any
	if !p.decodeTOML(&document) {
		return
	}
	add := func(items any, scope string) {
		for _, item := range list(items) {
			// A dependency group may include another group by a table.
			if requirement, ok := item.(string); ok {
				p.requirement(requirement, p.textLine(requirement), scope, true)
			}
		}
	}
	project := table(document["project"])
	p.local(EcosystemPip, text(project["name"]))
	add(project["dependencies"], ScopeRuntime)
	optional := table(project["optional-dependencies"])
	for _, group := range sortedKeys(optional) {
		add(optional[group], ScopeOptional)
	}
	add(table(document["build-system"])["requires"], ScopeBuild)
	groups := table(document["dependency-groups"])
	for _, group := range sortedKeys(groups) {
		add(groups[group], ScopeDev)
	}
	tool := table(document["tool"])
	p.poetry(table(tool["poetry"]))
	p.uv(table(tool["uv"]))
	for _, item := range list(table(tool["pdm"])["source"]) {
		p.pipIndex(text(table(item)["url"]), true)
	}
}

func (p *parsing) poetry(poetry map[string]any) {
	if poetry == nil {
		return
	}
	p.local(EcosystemPip, text(poetry["name"]))
	sources := map[string]string{}
	for _, item := range list(poetry["source"]) {
		source := table(item)
		address := sourceAddress(text(source["url"]))
		if address == "" {
			continue
		}
		sources[text(source["name"])] = address
		priority := text(source["priority"])
		secondary, _ := source["secondary"].(bool)
		switch {
		case priority == "explicit": // only for the dependencies that name it
		case priority == "supplemental" || priority == "secondary" || secondary:
			p.registry(Registry{Ecosystem: EcosystemPip, URL: address, Additional: true})
		default:
			p.registry(Registry{Ecosystem: EcosystemPip, URL: address})
		}
	}
	add := func(section map[string]any, scope string) {
		for _, name := range sortedKeys(section) {
			if !strings.EqualFold(name, "python") {
				p.poetryDependency(name, section[name], scope, sources)
			}
		}
	}
	add(table(poetry["dependencies"]), ScopeRuntime)
	add(table(poetry["dev-dependencies"]), ScopeDev)
	groups := table(poetry["group"])
	for _, group := range sortedKeys(groups) {
		scope := ScopeDev
		if group == "main" {
			scope = ScopeRuntime
		}
		add(table(table(groups[group])["dependencies"]), scope)
	}
}

func (p *parsing) poetryDependency(name string, value any, scope string, sources map[string]string) {
	// A list gives one requirement per environment.
	if items := list(value); items != nil {
		for _, item := range items {
			p.poetryDependency(name, item, scope, sources)
		}
		return
	}
	d := Dependency{Ecosystem: EcosystemPip, Name: name, Scope: scope, Direct: true, Line: p.keyLine(name)}
	switch v := value.(type) {
	case string:
		d.Spec, d.Version = v, pinnedVersion(v)
	case map[string]any:
		d.Spec = text(v["version"])
		d.Version = pinnedVersion(d.Spec)
		p.tableSource(&d, v)
		if source := text(v["source"]); source != "" {
			if address, ok := sources[source]; ok {
				d.SourceURL = address
			} else if !strings.EqualFold(source, "pypi") {
				d.SourceType, d.Note = SourceUnknown, "from the source "+source
			}
		}
	}
	p.add(d)
}

func (p *parsing) uv(uv map[string]any) {
	if uv == nil {
		return
	}
	indexes := map[string]string{}
	for _, item := range list(uv["index"]) {
		index := table(item)
		address := sourceAddress(text(index["url"]))
		if name := text(index["name"]); name != "" {
			indexes[name] = address
		}
		explicit, _ := index["explicit"].(bool)
		isDefault, _ := index["default"].(bool)
		if !explicit {
			p.registry(Registry{Ecosystem: EcosystemPip, URL: address, Additional: !isDefault})
		}
	}
	p.pipIndex(text(uv["index-url"]), false)
	for _, item := range list(uv["extra-index-url"]) {
		p.pipIndex(text(item), true)
	}
	for _, item := range list(uv["find-links"]) {
		p.pipFindLinks(text(item))
	}

	// "sources" says where dependencies declared elsewhere in the file come from.
	sources := map[string]any{}
	for name, source := range table(uv["sources"]) {
		sources[canonicalName(EcosystemPip, name)] = source
	}
	apply := func(d *Dependency, entry map[string]any) {
		if workspace, _ := entry["workspace"].(bool); workspace {
			d.SourceType = SourceWorkspace
			return
		}
		if index := text(entry["index"]); index != "" {
			if address, ok := indexes[index]; ok {
				d.SourceURL = address
			} else {
				d.SourceType, d.Note = SourceUnknown, "from the index "+cleanSpec(index)
			}
			return
		}
		p.tableSource(d, entry)
	}
	var further []Dependency
	for i := range p.out.Deps {
		d := &p.out.Deps[i]
		source, ok := sources[canonicalName(EcosystemPip, d.Name)]
		if !ok {
			continue
		}
		entries := list(source)
		if entries == nil {
			entries = []any{source}
		}
		original := *d
		for n, entry := range entries {
			if n == 0 {
				apply(d, table(entry))
				continue
			}
			other := original
			other.ExtraSources = slices.Clone(original.ExtraSources)
			apply(&other, table(entry))
			further = append(further, other)
		}
	}
	for _, d := range further {
		p.add(d)
	}
}

// iniValue and iniEntry are the parts of pip.conf and setup.cfg.
type iniValue struct {
	text string
	line int
}

type iniEntry struct {
	section, key string
	values       []iniValue
}

// readINI reads "key = value" entries. Indented lines continue the value above.
func readINI(content string) []iniEntry {
	var entries []iniEntry
	section, current := "", -1
	for i, line := range strings.Split(content, "\n") {
		line = strings.TrimRight(line, "\r")
		trimmed := strings.TrimSpace(line)
		switch {
		case trimmed == "" || trimmed[0] == '#' || trimmed[0] == ';':
		case (line[0] == ' ' || line[0] == '\t') && current >= 0:
			entries[current].values = append(entries[current].values, iniValue{trimmed, i + 1})
		case trimmed[0] == '[':
			section, current = strings.Trim(trimmed, "[] \t"), -1
		default:
			separator := strings.IndexAny(trimmed, "=:")
			if separator < 0 {
				current = -1
				continue
			}
			entry := iniEntry{section: section, key: strings.ToLower(strings.TrimSpace(trimmed[:separator]))}
			if value := strings.TrimSpace(trimmed[separator+1:]); value != "" {
				entry.values = []iniValue{{value, i + 1}}
			}
			entries = append(entries, entry)
			current = len(entries) - 1
		}
	}
	return entries
}

func parsePipConf(p *parsing) {
	for _, entry := range readINI(p.content) {
		for _, value := range entry.values {
			for _, field := range strings.Fields(value.text) {
				switch entry.key {
				case "index-url":
					p.registry(Registry{Ecosystem: EcosystemPip, URL: sourceAddress(field), Dir: true})
				case "extra-index-url":
					p.registry(Registry{Ecosystem: EcosystemPip, URL: sourceAddress(field), Additional: true, Dir: true})
				case "find-links":
					if isAddress(field) {
						p.registry(Registry{Ecosystem: EcosystemPip, URL: sourceAddress(field), Additional: true, Dir: true})
					}
				}
			}
		}
	}
}

func parseSetupCfg(p *parsing) {
	for _, entry := range readINI(p.content) {
		scope := ""
		switch {
		case entry.section == "metadata" && entry.key == "name" && len(entry.values) > 0:
			p.local(EcosystemPip, entry.values[0].text)
		case entry.section == "options" && entry.key == "install_requires":
			scope = ScopeRuntime
		case entry.section == "options" && entry.key == "setup_requires":
			scope = ScopeBuild
		case entry.section == "options" && entry.key == "tests_require":
			scope = ScopeDev
		case entry.section == "options.extras_require":
			scope = ScopeOptional
		case entry.section == "options" && entry.key == "dependency_links":
			for _, value := range entry.values {
				if isAddress(value.text) {
					p.pipIndex(value.text, true)
				}
			}
		}
		if scope == "" {
			continue
		}
		for _, value := range entry.values {
			switch {
			case strings.HasPrefix(value.text, "file:") || strings.HasPrefix(value.text, "attr:"):
				p.problem("dependencies read from another file were not analyzed")
			case len(value.text) <= maxRequirement:
				p.requirement(value.text, value.line, scope, true)
			}
		}
	}
}

func parsePipfile(p *parsing) {
	var document map[string]any
	if !p.decodeTOML(&document) {
		return
	}
	sources := map[string]string{}
	for i, item := range list(document["source"]) {
		source := table(item)
		address := sourceAddress(text(source["url"]))
		sources[text(source["name"])] = address
		// The first source is the default; the others serve only the
		// dependencies that name them.
		if i == 0 {
			p.registry(Registry{Ecosystem: EcosystemPip, URL: address})
		}
	}
	for _, section := range []struct{ name, scope string }{{"packages", ScopeRuntime}, {"dev-packages", ScopeDev}} {
		packages := table(document[section.name])
		for _, name := range sortedKeys(packages) {
			d := Dependency{Ecosystem: EcosystemPip, Name: name, Scope: section.scope, Direct: true, Line: p.keyLine(name)}
			switch v := packages[name].(type) {
			case string:
				d.Spec, d.Version = v, pinnedVersion(v)
			case map[string]any:
				d.Spec = text(v["version"])
				d.Version = pinnedVersion(d.Spec)
				p.tableSource(&d, v)
				if index := text(v["index"]); index != "" {
					if address, ok := sources[index]; ok {
						d.SourceURL = address
					} else {
						d.SourceType, d.Note = SourceUnknown, "from the index "+cleanSpec(index)
					}
				}
			}
			p.add(d)
		}
	}
}

func parsePipfileLock(p *parsing) {
	p.out.Locked = true
	var lock struct {
		Meta struct {
			Sources []struct {
				Name string `json:"name"`
				URL  string `json:"url"`
			} `json:"sources"`
		} `json:"_meta"`
		Default map[string]map[string]any `json:"default"`
		Develop map[string]map[string]any `json:"develop"`
	}
	if !p.decodeJSON(&lock) {
		return
	}
	sources := map[string]string{}
	first := ""
	for i, source := range lock.Meta.Sources {
		sources[source.Name] = sourceAddress(source.URL)
		if i == 0 {
			first = sources[source.Name]
		}
	}
	lines := p.jsonLines()
	for _, section := range []struct {
		name, scope string
		packages    map[string]map[string]any
	}{{"default", ScopeRuntime, lock.Default}, {"develop", ScopeDev, lock.Develop}} {
		for _, name := range sortedKeys(section.packages) {
			entry := section.packages[name]
			d := Dependency{Ecosystem: EcosystemPip, Name: name, Scope: section.scope,
				Spec: text(entry["version"]), Version: pinnedVersion(text(entry["version"])),
				Line: lines[jsonKey(section.name, name)]}
			p.tableSource(&d, entry)
			if d.SourceType == "" {
				if index := text(entry["index"]); index != "" {
					d.SourceURL = sources[index]
				} else {
					d.SourceURL = first
				}
			}
			p.add(d)
		}
	}
}

func parsePoetryLock(p *parsing) {
	p.out.Locked = true
	var document map[string]any
	if !p.decodeTOML(&document) {
		return
	}
	for _, item := range list(document["package"]) {
		entry := table(item)
		name, version := text(entry["name"]), text(entry["version"])
		d := Dependency{Ecosystem: EcosystemPip, Name: name, Version: version, Spec: version,
			Line: p.textLine(`name = "` + name + `"`)}
		if text(entry["category"]) == "dev" {
			d.Scope = ScopeDev
		}
		source := table(entry["source"])
		address := text(source["url"])
		d.public = source == nil // Poetry records every source but PyPI
		switch text(source["type"]) {
		case "git":
			ref := text(source["resolved_reference"])
			if ref == "" {
				ref = text(source["reference"])
			}
			setGit(&d, sourceAddress(address), bounded(cleanSpec(ref), 128))
		case "url":
			d.SourceType, d.SourceURL = SourceURL, sourceAddress(address)
		case "directory", "file":
			p.setPath(&d, address)
		case "legacy":
			d.SourceURL = sourceAddress(address)
		}
		p.add(d)
	}
}

func parseUVLock(p *parsing) {
	p.out.Locked = true
	var document map[string]any
	if !p.decodeTOML(&document) {
		return
	}
	for _, item := range list(document["package"]) {
		entry := table(item)
		name, version := text(entry["name"]), text(entry["version"])
		source := table(entry["source"])
		if text(source["editable"]) == "." || text(source["virtual"]) == "." {
			p.local(EcosystemPip, name) // the project itself
			continue
		}
		d := Dependency{Ecosystem: EcosystemPip, Name: name, Version: version, Spec: version,
			Line: p.textLine(`name = "` + name + `"`)}
		switch {
		case text(source["registry"]) != "":
			if registry := text(source["registry"]); isAddress(registry) {
				d.SourceURL = sourceAddress(registry)
				p.uvArtifacts(&d, entry)
			} else {
				p.setPath(&d, registry)
			}
		case text(source["git"]) != "":
			// "…?rev=main#<commit>"
			repository, commit, _ := strings.Cut(text(source["git"]), "#")
			if passwordSpills(text(source["git"])) {
				repository, commit = unreadableAddress, ""
			}
			setGit(&d, sourceAddress(repository), bounded(cleanSpec(commit), 128))
		case text(source["url"]) != "":
			d.SourceType, d.SourceURL = SourceURL, sourceAddress(text(source["url"]))
		default:
			for _, key := range []string{"editable", "virtual", "directory", "path"} {
				if folder := text(source[key]); folder != "" {
					p.setPath(&d, folder)
					break
				}
			}
		}
		p.add(d)
	}
}

// uvArtifacts records where uv downloads the files of a package from, when that
// is not the registry the entry names.
func (p *parsing) uvArtifacts(d *Dependency, entry map[string]any) {
	registry := hostOf(d.SourceURL)
	seen := map[string]bool{}
	for _, item := range append(slices.Clone(list(entry["wheels"])), entry["sdist"]) {
		address := text(table(item)["url"])
		if address == "" {
			continue
		}
		address = sourceAddress(address)
		host := hostOf(address)
		if host == registry || officialAddress(EcosystemPip, address) {
			continue
		}
		// One address for each owner of a host is listed: those of one release
		// differ in their file names only, but two owners are two sources.
		parts := strings.SplitN(address, "/", 6)
		key := strings.Join(parts[:min(len(parts), 5)], "/")
		if seen[key] {
			continue
		}
		seen[key] = true
		if !addSource(d, address) {
			p.problem("%s is downloaded from too many addresses to list", d.Name)
			return
		}
	}
}
