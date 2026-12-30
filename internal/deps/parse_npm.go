package deps

import (
	"errors"
	"io"
	"net/url"
	"regexp"
	"strings"

	"go.yaml.in/yaml/v3"
)

var (
	exactVersion   = regexp.MustCompile(`^[=v]?(\d+\.\d+\.\d+(?:[-+][0-9A-Za-z.+\-]*)?)$`)
	githubShortcut = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9\-]*/[A-Za-z0-9._\-]+(?:#\S*)?$`)
	versionRange   = regexp.MustCompile(`^(?:$|\*|[\^~<>=]|v?\d|[xX](?:$|\.)|latest$|next$)`)
	pnpmChild      = regexp.MustCompile(`>(@?[A-Za-z][^>]*)$`)
)

// splitDescriptor splits "name@range", where the name may start with "@".
func splitDescriptor(s string) (name, version string) {
	if len(s) < 2 {
		return s, ""
	}
	i := strings.IndexByte(s[1:], '@')
	if i < 0 {
		return s, ""
	}
	return s[:i+1], s[i+2:]
}

// npmSpec reads what a version spec of package.json or of an npm lockfile asks
// for.
func (p *parsing) npmSpec(d *Dependency, spec string, depth int) {
	s := strings.TrimSpace(spec)
	lower := strings.ToLower(s)
	switch {
	case depth > 3:
		d.SourceType = SourceUnknown
	case strings.HasPrefix(lower, "npm:"):
		rest := s[len("npm:"):]
		if versionRange.MatchString(rest) {
			p.npmSpec(d, rest, depth+1)
			return
		}
		// An alias: another package is installed under this name.
		name, version := splitDescriptor(rest)
		if name != d.Name {
			d.Note = "declared as " + d.Name
			d.Name = name
		}
		p.npmSpec(d, version, depth+1)
	case strings.HasPrefix(lower, "workspace:"):
		d.SourceType = SourceWorkspace
	case strings.HasPrefix(lower, "file:"), strings.HasPrefix(lower, "link:"), strings.HasPrefix(lower, "portal:"):
		_, value, _ := strings.Cut(s, ":")
		value, _, _ = strings.Cut(value, "::")
		p.setPath(d, strings.TrimPrefix(value, "//"))
	case strings.HasPrefix(lower, "patch:"):
		target, _, _ := strings.Cut(s[len("patch:"):], "#")
		if decoded, err := url.PathUnescape(target); err == nil {
			target = decoded
		}
		_, version := splitDescriptor(target)
		d.Note = "patched"
		p.npmSpec(d, version, depth+1)
	case strings.HasPrefix(lower, "jsr:"):
		d.SourceType = SourceUnknown
	case isPathSpec(s):
		p.setPath(d, s)
	default:
		p.npmAddress(d, s)
	}
}

func (p *parsing) npmAddress(d *Dependency, s string) {
	if address, ref, ok := gitSource(s); ok {
		setGit(d, address, ref)
		return
	}
	lower := strings.ToLower(s)
	switch {
	case strings.HasPrefix(lower, "http://"), strings.HasPrefix(lower, "https://"):
		if repository, ref, ok := archiveSource(s); ok {
			setGit(d, repository, ref)
			return
		}
		d.SourceType, d.SourceURL = SourceURL, sourceAddress(s)
	case githubShortcut.MatchString(s):
		base, fragment, _ := strings.Cut(s, "#")
		setGit(d, "https://github.com/"+strings.TrimSuffix(base, ".git"), gitRef(fragment))
	case strings.Contains(s, "://"):
		d.SourceType, d.SourceURL = SourceUnknown, sourceAddress(s)
	default:
		if m := exactVersion.FindStringSubmatch(s); m != nil {
			d.Version = m[1]
		}
	}
}

// npmResolved reads where a lockfile says a package was downloaded from.
func (p *parsing) npmResolved(d *Dependency, resolved string) {
	if resolved == "" {
		return
	}
	if strings.HasPrefix(strings.ToLower(resolved), "file:") || isPathSpec(resolved) {
		p.setPath(d, strings.TrimPrefix(resolved, "file:"))
		return
	}
	if address, ref, ok := gitSource(resolved); ok {
		setGit(d, address, ref)
		return
	}
	if repository, ref, ok := archiveSource(resolved); ok {
		setGit(d, repository, ref)
		return
	}
	d.SourceURL = sourceAddress(resolved)
	if !registryTarball(resolved) {
		d.SourceType = SourceURL
		return
	}
	// The address says what is installed, whatever the entry calls it.
	name, version, ok := tarballPackage(d.SourceURL)
	if !ok {
		if officialAddress(EcosystemNPM, d.SourceURL) {
			d.SourceType = SourceURL // not a form the registry serves
		}
		return
	}
	declared, _, _ := strings.Cut(d.Version, "+")
	otherVersion := exactVersion.MatchString(d.Version) && version != d.Version && version != declared
	if strings.EqualFold(name, d.Name) && !otherVersion {
		return
	}
	d.Replaces = d.Name
	if otherVersion {
		d.Replaces += "@" + d.Version
		d.Version = version
	}
	d.Name = name
}

// tarballPackage reads the package and version from the address of a registry
// download.
func tarballPackage(address string) (name, version string, ok bool) {
	u, err := url.Parse(address)
	if err != nil {
		return "", "", false
	}
	if strings.Count(u.Path, "/-/") > 1 {
		return "", "", false
	}
	before, file, found := strings.Cut(u.Path, "/-/")
	if !found {
		// GitHub Packages: /download/@owner/name/version/hash
		parts := strings.Split(strings.Trim(u.Path, "/"), "/")
		if u.Hostname() == "npm.pkg.github.com" && len(parts) >= 4 && parts[0] == "download" && strings.HasPrefix(parts[1], "@") {
			return parts[1] + "/" + parts[2], parts[3], true
		}
		return "", "", false
	}
	segments := strings.Split(strings.Trim(before, "/"), "/")
	n := len(segments)
	name = segments[n-1]
	if name == "" {
		return "", "", false
	}
	// The public registry has nothing in front of the name.
	if officialAddress(EcosystemNPM, address) && n > 1 && (n > 2 || !strings.HasPrefix(segments[0], "@")) {
		return "", "", false
	}
	// "name-1.2.3.tgz", which some registries put below the scope again.
	file = file[strings.LastIndexByte(file, '/')+1:]
	prefix, suffix := len(name)+1, len(".tgz")
	if len(file) <= prefix+suffix || !strings.EqualFold(file[:prefix], name+"-") ||
		!strings.EqualFold(file[len(file)-suffix:], ".tgz") {
		return "", "", false
	}
	if n >= 2 && strings.HasPrefix(segments[n-2], "@") {
		name = segments[n-2] + "/" + name
	}
	return name, file[prefix : len(file)-suffix], true
}

type packageJSON struct {
	Name                 string         `json:"name"`
	Dependencies         map[string]any `json:"dependencies"`
	DevDependencies      map[string]any `json:"devDependencies"`
	OptionalDependencies map[string]any `json:"optionalDependencies"`
	PeerDependencies     map[string]any `json:"peerDependencies"`
	Overrides            map[string]any `json:"overrides"`
	Resolutions          map[string]any `json:"resolutions"`
	PNPM                 struct {
		Overrides map[string]any `json:"overrides"`
	} `json:"pnpm"`
	Workspaces any `json:"workspaces"`
}

func parsePackageJSON(p *parsing) {
	var manifest packageJSON
	if !p.decodeJSON(&manifest) {
		return
	}
	p.local(EcosystemNPM, manifest.Name)
	p.out.Workspaces = manifest.Workspaces != nil
	lines := p.jsonLines()
	sections := []struct {
		key, scope string
		entries    map[string]any
	}{
		{"dependencies", ScopeRuntime, manifest.Dependencies},
		{"devDependencies", ScopeDev, manifest.DevDependencies},
		{"optionalDependencies", ScopeOptional, manifest.OptionalDependencies},
		{"peerDependencies", ScopePeer, manifest.PeerDependencies},
	}
	for _, section := range sections {
		for _, name := range sortedKeys(section.entries) {
			spec, ok := section.entries[name].(string)
			if !ok {
				p.problem("%s: the version of a package is not text", section.key)
				continue
			}
			d := Dependency{Ecosystem: EcosystemNPM, Name: name, Spec: spec, Scope: section.scope,
				Direct: true, Line: lines[jsonKey(section.key, name)]}
			p.npmSpec(&d, spec, 0)
			p.add(d)
		}
	}
	p.npmOverrides(manifest.Overrides, []string{"overrides"}, "", lines)
	p.npmOverrides(manifest.PNPM.Overrides, []string{"pnpm", "overrides"}, "", lines)
	for _, key := range sortedKeys(manifest.Resolutions) {
		spec, ok := manifest.Resolutions[key].(string)
		if !ok {
			continue
		}
		d := Dependency{Ecosystem: EcosystemNPM, Name: resolutionTarget(key), Spec: spec, Scope: ScopeOverride,
			Line: lines[jsonKey("resolutions", key)]}
		p.npmSpec(&d, spec, 0)
		p.add(d)
	}
}

// npmOverrides reads "overrides": each value is a version, or an object with
// further overrides for the dependencies of that package.
func (p *parsing) npmOverrides(overrides map[string]any, at []string, parent string, lines map[string]int) {
	for _, key := range sortedKeys(overrides) {
		name := parent
		if key != "." {
			target := key
			if m := pnpmChild.FindStringSubmatch(target); m != nil {
				target = m[1]
			}
			name, _ = splitDescriptor(target)
		}
		here := append(at[:len(at):len(at)], key)
		switch value := overrides[key].(type) {
		case string:
			// "$name" repeats the version of a direct dependency.
			if strings.HasPrefix(value, "$") || name == "" {
				continue
			}
			d := Dependency{Ecosystem: EcosystemNPM, Name: name, Spec: value, Scope: ScopeOverride,
				Line: lines[jsonKey(here...)]}
			p.npmSpec(&d, value, 0)
			p.add(d)
		case map[string]any:
			p.npmOverrides(value, here, name, lines)
		}
	}
}

// resolutionTarget is the package a key of "resolutions" is about, such as "c"
// in "**/a/c" or "@s/c" in "a/@s/c".
func resolutionTarget(key string) string {
	parts := strings.Split(key, "/")
	n := len(parts)
	name := parts[n-1]
	if n >= 2 && strings.HasPrefix(parts[n-2], "@") {
		name = parts[n-2] + "/" + name
	}
	name, _ = splitDescriptor(name)
	return name
}

type npmLockPackage struct {
	Name                 string         `json:"name"`
	Version              string         `json:"version"`
	Resolved             string         `json:"resolved"`
	Link                 bool           `json:"link"`
	Dev                  bool           `json:"dev"`
	Optional             bool           `json:"optional"`
	Peer                 bool           `json:"peer"`
	Dependencies         map[string]any `json:"dependencies"`
	DevDependencies      map[string]any `json:"devDependencies"`
	OptionalDependencies map[string]any `json:"optionalDependencies"`
	PeerDependencies     map[string]any `json:"peerDependencies"`
}

// npmLockEntry is an entry of the first lockfile format.
type npmLockEntry struct {
	Version      string                   `json:"version"`
	Resolved     string                   `json:"resolved"`
	Dev          bool                     `json:"dev"`
	Optional     bool                     `json:"optional"`
	Dependencies map[string]*npmLockEntry `json:"dependencies"`
}

func parseNPMLock(p *parsing) {
	p.out.Locked = true
	var lock struct {
		Name         string                    `json:"name"`
		Packages     map[string]npmLockPackage `json:"packages"`
		Dependencies map[string]*npmLockEntry  `json:"dependencies"`
	}
	if !p.decodeJSON(&lock) {
		return
	}
	p.local(EcosystemNPM, lock.Name)
	lines := p.jsonLines()
	if len(lock.Packages) > 0 {
		p.npmLockPackages(lock.Packages, lines)
		return
	}
	p.npmLockTree(lock.Dependencies, []string{"dependencies"}, lines, 0)
}

func lockScope(dev, optional, peer bool) string {
	switch {
	case dev:
		return ScopeDev
	case optional:
		return ScopeOptional
	case peer:
		return ScopePeer
	}
	return ScopeRuntime
}

func (p *parsing) npmLockPackages(packages map[string]npmLockPackage, lines map[string]int) {
	const marker = "node_modules/"
	// The entries outside node_modules are the packages of the repository.
	declared := map[string]map[string]bool{} // their folder → what they ask for
	anywhere := map[string]bool{}
	for key, entry := range packages {
		if strings.Contains(key, marker) {
			continue
		}
		names := map[string]bool{}
		for _, section := range []map[string]any{entry.Dependencies, entry.DevDependencies, entry.OptionalDependencies, entry.PeerDependencies} {
			for name := range section {
				names[name] = true
				anywhere[name] = true
			}
		}
		declared[key] = names
		p.local(EcosystemNPM, entry.Name)
	}
	for _, key := range sortedKeys(packages) {
		i := strings.LastIndex(key, marker)
		if i < 0 {
			continue
		}
		entry := packages[key]
		name := key[i+len(marker):]
		owner := strings.TrimSuffix(key[:i], "/")
		d := Dependency{Ecosystem: EcosystemNPM, Name: name, Spec: entry.Version, Version: entry.Version,
			Direct: declared[owner][name] || (owner == "" && anywhere[name]),
			Scope:  lockScope(entry.Dev, entry.Optional, entry.Peer),
			Line:   lines[jsonKey("packages", key)], owner: owner}
		if entry.Name != "" && entry.Name != name {
			d.Name, d.Note = entry.Name, "installed as "+name
		}
		if entry.Link {
			folder, outside := localPath(p.file, entry.Resolved)
			d.SourceType, d.SourceURL, d.OutsideRepo = SourceWorkspace, cleanSpec(folder), outside
			if outside {
				d.SourceType = SourcePath
			}
			d.Version = packages[entry.Resolved].Version
		} else {
			p.npmResolved(&d, entry.Resolved)
		}
		p.add(d)
	}
}

func (p *parsing) npmLockTree(entries map[string]*npmLockEntry, at []string, lines map[string]int, depth int) {
	if depth > maxJSONDepth {
		return
	}
	for _, name := range sortedKeys(entries) {
		entry := entries[name]
		if entry == nil {
			continue
		}
		here := append(at[:len(at):len(at)], name)
		d := Dependency{Ecosystem: EcosystemNPM, Name: name, Spec: entry.Version,
			Scope: lockScope(entry.Dev, entry.Optional, false), Line: lines[jsonKey(here...)]}
		// The version of a git, file, URL or aliased package is its spec.
		if strings.Contains(entry.Version, ":") || strings.Contains(entry.Version, "/") {
			p.npmSpec(&d, entry.Version, 0)
		} else {
			d.Version = entry.Version
		}
		if d.SourceType == "" {
			p.npmResolved(&d, entry.Resolved)
		}
		p.add(d)
		p.npmLockTree(entry.Dependencies, append(here, "dependencies"), lines, depth+1)
	}
}

// yamlDocuments returns the root of every document in the file.
func (p *parsing) yamlDocuments() []*yaml.Node {
	decoder := yaml.NewDecoder(strings.NewReader(p.content))
	var roots []*yaml.Node
	for len(roots) < 4 {
		var document yaml.Node
		if err := decoder.Decode(&document); err != nil {
			if !errors.Is(err, io.EOF) {
				p.problem("not valid YAML")
			}
			break
		}
		if len(document.Content) > 0 {
			roots = append(roots, document.Content[0])
		}
	}
	return roots
}

type yamlEntry struct {
	key, value *yaml.Node
}

func yamlEntries(n *yaml.Node) []yamlEntry {
	if n == nil || n.Kind != yaml.MappingNode {
		return nil
	}
	entries := make([]yamlEntry, 0, len(n.Content)/2)
	for i := 0; i+1 < len(n.Content); i += 2 {
		entries = append(entries, yamlEntry{n.Content[i], n.Content[i+1]})
	}
	return entries
}

func yamlGet(n *yaml.Node, key string) *yaml.Node {
	if n == nil || n.Kind != yaml.MappingNode {
		return nil
	}
	for i := 0; i+1 < len(n.Content); i += 2 {
		if n.Content[i].Value == key {
			return n.Content[i+1]
		}
	}
	return nil
}

func yamlString(n *yaml.Node, key string) string {
	if value := yamlGet(n, key); value != nil && value.Kind == yaml.ScalarNode {
		return value.Value
	}
	return ""
}

func parseYarnLock(p *parsing) {
	p.out.Locked = true
	if strings.HasPrefix(p.content, "__metadata:") || strings.Contains(p.content, "\n__metadata:") {
		p.yarnBerry()
		return
	}
	p.yarnClassic()
}

func (p *parsing) yarnClassic() {
	var descriptor, version, resolved string
	start := 0
	flush := func() {
		if descriptor == "" {
			return
		}
		name, spec := splitDescriptor(descriptor)
		d := Dependency{Ecosystem: EcosystemNPM, Name: name, Spec: spec, Version: version, Line: start}
		if strings.ContainsAny(spec, ":/") || isPathSpec(spec) {
			p.npmSpec(&d, spec, 0)
		}
		if d.SourceType != SourcePath && d.SourceType != SourceWorkspace {
			p.npmResolved(&d, resolved)
		}
		p.add(d)
		descriptor = ""
	}
	for i, line := range p.lines() {
		trimmed := strings.TrimSpace(line)
		switch {
		case trimmed == "" || strings.HasPrefix(trimmed, "#"):
		case !strings.HasPrefix(line, " "):
			flush()
			first, _, _ := strings.Cut(strings.TrimSuffix(trimmed, ":"), ", ")
			descriptor, version, resolved, start = unquote(first), "", "", i+1
		case strings.HasPrefix(line, "  ") && !strings.HasPrefix(line, "    "):
			key, value, _ := strings.Cut(trimmed, " ")
			switch key {
			case "version":
				version = unquote(value)
			case "resolved":
				resolved = unquote(value)
			}
		}
	}
	flush()
}

// yarnBerry reads the lockfile of Yarn 2 and later.
func (p *parsing) yarnBerry() {
	for _, root := range p.yamlDocuments() {
		for _, entry := range yamlEntries(root) {
			if entry.key.Value == "__metadata" {
				continue
			}
			first, _, _ := strings.Cut(entry.key.Value, ", ")
			name, spec := splitDescriptor(first)
			realName, target := splitDescriptor(yamlString(entry.value, "resolution"))
			if target == "" {
				realName, target = name, spec
			}
			if strings.HasPrefix(target, "workspace:") {
				p.local(EcosystemNPM, realName)
				continue
			}
			d := Dependency{Ecosystem: EcosystemNPM, Name: name, Spec: strings.TrimPrefix(spec, "npm:"),
				Version: yamlString(entry.value, "version"), Line: entry.key.Line}
			if realName != name {
				d.Name, d.Note = realName, "installed as "+name
			}
			if rest, ok := strings.CutPrefix(target, "npm:"); ok {
				if _, archive, found := strings.Cut(rest, "::__archiveUrl="); found {
					if decoded, err := url.QueryUnescape(archive); err == nil {
						p.npmResolved(&d, decoded)
					}
				}
			} else {
				bare, _, _ := strings.Cut(target, "::")
				p.npmSpec(&d, bare, 0)
			}
			p.add(d)
		}
	}
}

func parsePNPMLock(p *parsing) {
	p.out.Locked = true
	for _, root := range p.yamlDocuments() {
		p.pnpmDocument(root)
	}
}

func (p *parsing) pnpmDocument(root *yaml.Node) {
	// The names the packages of the repository ask for themselves.
	direct := map[string]bool{}
	importers := yamlEntries(yamlGet(root, "importers"))
	if len(importers) > 1 {
		p.out.Workspaces = true
	}
	sections := []*yaml.Node{root}
	for _, importer := range importers {
		sections = append(sections, importer.value)
	}
	for _, section := range sections {
		for _, kind := range []string{"dependencies", "devDependencies", "optionalDependencies"} {
			for _, entry := range yamlEntries(yamlGet(section, kind)) {
				direct[entry.key.Value] = true
				version := entry.value.Value
				if version == "" {
					version = yamlString(entry.value, "version")
				}
				version, _, _ = strings.Cut(version, "(")
				if alias, rest := splitDescriptor(version); rest != "" {
					direct[alias] = true
				}
			}
		}
	}

	old := strings.HasPrefix(yamlString(root, "lockfileVersion"), "5")
	for _, entry := range yamlEntries(yamlGet(root, "packages")) {
		key := strings.TrimPrefix(entry.key.Value, "/")
		key, _, _ = strings.Cut(key, "(")
		name, version := splitDescriptor(key)
		if old || version == "" {
			// "name/1.0.0_peer@1" of the older formats
			if i := strings.LastIndexByte(key, '/'); i > 0 {
				name = key[:i]
				version, _, _ = strings.Cut(key[i+1:], "_")
			}
		}
		source := version
		if n := yamlString(entry.value, "name"); n != "" {
			name = n
		}
		if v := yamlString(entry.value, "version"); v != "" {
			version = v
		}
		d := Dependency{Ecosystem: EcosystemNPM, Name: name, Spec: source, Direct: direct[name], Line: entry.key.Line}
		if yamlString(entry.value, "dev") == "true" {
			d.Scope = ScopeDev
		}
		if strings.Contains(source, ":") {
			p.npmSpec(&d, source, 0)
		}
		d.Version = ""
		if m := exactVersion.FindStringSubmatch(version); m != nil {
			d.Version = m[1]
		}
		resolution := yamlGet(entry.value, "resolution")
		if tarball := yamlString(resolution, "tarball"); tarball != "" {
			p.npmResolved(&d, tarball)
		}
		if repository := yamlString(resolution, "repo"); repository != "" {
			setGit(&d, sourceAddress(repository), cleanSpec(yamlString(resolution, "commit")))
		}
		if folder := yamlString(resolution, "directory"); folder != "" {
			p.setPath(&d, folder)
		}
		p.add(d)
	}
}

// registryKey reports whether a setting of npm or Yarn chooses a registry, and
// for which scope.
func registryKey(key string) (string, bool) {
	if key == "registry" {
		return "", true
	}
	if scope, ok := strings.CutSuffix(key, ":registry"); ok && strings.HasPrefix(scope, "@") {
		return scope, true
	}
	return "", false
}

// parseNPMRC reads only which registries are used; tokens and other settings
// are never read.
func parseNPMRC(p *parsing) {
	for _, line := range p.lines() {
		line = strings.TrimSpace(line)
		if line == "" || line[0] == '#' || line[0] == ';' {
			continue
		}
		key, value, found := strings.Cut(line, "=")
		if !found {
			continue
		}
		if scope, ok := registryKey(unquote(key)); ok {
			p.registry(Registry{Ecosystem: EcosystemNPM, Scope: scope, URL: sourceAddress(unquote(value)), Dir: true})
		}
	}
}

func parseYarnRC(p *parsing) {
	for _, line := range p.lines() {
		fields := strings.Fields(line)
		if len(fields) != 2 || strings.HasPrefix(fields[0], "#") {
			continue
		}
		if scope, ok := registryKey(unquote(fields[0])); ok {
			p.registry(Registry{Ecosystem: EcosystemNPM, Scope: scope, URL: sourceAddress(unquote(fields[1])), Dir: true})
		}
	}
}

func parseYarnRCYML(p *parsing) {
	for _, root := range p.yamlDocuments() {
		if server := yamlString(root, "npmRegistryServer"); server != "" {
			p.registry(Registry{Ecosystem: EcosystemNPM, URL: sourceAddress(server), Dir: true})
		}
		for _, scope := range yamlEntries(yamlGet(root, "npmScopes")) {
			if server := yamlString(scope.value, "npmRegistryServer"); server != "" {
				p.registry(Registry{Ecosystem: EcosystemNPM, Scope: "@" + scope.key.Value, URL: sourceAddress(server), Dir: true})
			}
		}
	}
}
