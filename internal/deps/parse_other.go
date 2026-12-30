package deps

import (
	"encoding/json"
	"regexp"
	"slices"
	"strconv"
	"strings"
)

// Cargo

// cargoVersion is the version a Cargo requirement fixes: only "=1.2.3" does.
func cargoVersion(spec string) string {
	if rest, ok := strings.CutPrefix(strings.TrimSpace(spec), "="); ok {
		return pinnedVersion(strings.TrimSpace(rest))
	}
	return ""
}

func parseCargoTOML(p *parsing) {
	var document map[string]any
	if !p.decodeTOML(&document) {
		return
	}
	p.local(EcosystemCargo, text(table(document["package"])["name"]))
	add := func(section map[string]any) {
		p.cargoDependencies(table(section["dependencies"]), ScopeRuntime)
		p.cargoDependencies(table(section["dev-dependencies"]), ScopeDev)
		p.cargoDependencies(table(section["build-dependencies"]), ScopeBuild)
	}
	add(document)
	targets := table(document["target"])
	for _, target := range sortedKeys(targets) {
		add(table(targets[target]))
	}
	p.cargoDependencies(table(table(document["workspace"])["dependencies"]), ScopeRuntime)
	patches := table(document["patch"])
	for _, registry := range sortedKeys(patches) {
		p.cargoDependencies(table(patches[registry]), ScopeOverride)
	}
	p.cargoDependencies(table(document["replace"]), ScopeReplace)
}

func (p *parsing) cargoDependencies(section map[string]any, scope string) {
	for _, key := range sortedKeys(section) {
		name := key
		if scope == ScopeReplace {
			name, _, _ = strings.Cut(key, ":") // "name:version"
		}
		d := Dependency{Ecosystem: EcosystemCargo, Name: name, Scope: scope, Direct: true, Line: p.keyLine(key)}
		switch v := section[key].(type) {
		case string:
			d.Spec, d.Version = v, cargoVersion(v)
		case map[string]any:
			// "workspace = true" repeats an entry of workspace.dependencies.
			if workspace, _ := v["workspace"].(bool); workspace {
				continue
			}
			if renamed := text(v["package"]); renamed != "" {
				d.Name, d.Note = renamed, "declared as "+name
			}
			d.Spec = text(v["version"])
			d.Version = cargoVersion(d.Spec)
			p.tableSource(&d, v)
			if registry := text(v["registry"]); registry != "" {
				d.SourceURL = cleanSpec("cargo-registry:" + registry)
			}
			if index := text(v["registry-index"]); index != "" {
				d.SourceURL = sourceAddress(index)
			}
		}
		p.add(d)
	}
}

func cratesIO(address string) bool {
	return officialAddress(EcosystemCargo, address) ||
		strings.TrimSuffix(address, "/") == "https://github.com/rust-lang/crates.io-index"
}

func parseCargoLock(p *parsing) {
	p.out.Locked = true
	var document map[string]any
	if !p.decodeTOML(&document) {
		return
	}
	for _, item := range list(document["package"]) {
		entry := table(item)
		name, version, source := text(entry["name"]), text(entry["version"]), text(entry["source"])
		if source == "" { // a package of the workspace
			p.local(EcosystemCargo, name)
			continue
		}
		d := Dependency{Ecosystem: EcosystemCargo, Name: name, Version: version, Spec: version,
			Line: p.textLine(`name = "` + name + `"`)}
		kind, address, _ := strings.Cut(source, "+")
		switch kind {
		case "git":
			repository, commit, _ := strings.Cut(address, "#")
			if passwordSpills(address) {
				repository, commit = unreadableAddress, ""
			}
			setGit(&d, sourceAddress(repository), bounded(cleanSpec(commit), 128))
		case "registry", "sparse":
			if registry := sourceAddress(address); cratesIO(registry) {
				d.public = true
			} else {
				d.SourceURL = registry
			}
		default:
			d.SourceType, d.SourceURL = SourceUnknown, sourceAddress(source)
		}
		p.add(d)
	}
}

// RubyGems

var (
	gemLine        = regexp.MustCompile(`^gem[\s(]+["']([^"']+)["'](.*)$`)
	gemRequirement = regexp.MustCompile(`^\s*,\s*["']([^"']*)["']`)
	gemOption      = regexp.MustCompile(`(?:\b([a-z_]+):|:([a-z_]+)\s*=>)\s*["']([^"']*)["']`)
	rubySource     = regexp.MustCompile(`^(source|git|path|github)[\s(]+["']([^"']+)["']`)
	rubyBlock      = regexp.MustCompile(`(?:\bdo(?:\s*\|[^|]*\|)?\s*$)|^(?:if|unless|case|while|until|begin|def)\b`)
)

func stripRubyComment(line string) string {
	quote := rune(0)
	for i, c := range line {
		switch {
		case quote != 0:
			if c == quote {
				quote = 0
			}
		case c == '"' || c == '\'':
			quote = c
		case c == '#':
			return line[:i]
		}
	}
	return line
}

// gemVersion is the version a gem requirement fixes, or "".
func gemVersion(requirement string) string {
	requirement = strings.TrimSpace(strings.TrimPrefix(strings.TrimSpace(requirement), "="))
	if requirement == "" || requirement[0] < '0' || requirement[0] > '9' {
		return ""
	}
	return requirement
}

func parseGemfile(p *parsing) {
	type block struct{ kind, value string }
	var blocks []block
	sources := 0
	for i, line := range p.lines() {
		line = strings.TrimSpace(stripRubyComment(line))
		if line == "" || len(line) > maxRequirement {
			continue
		}
		if line == "end" || strings.HasPrefix(line, "end ") || strings.HasPrefix(line, "end.") {
			if len(blocks) > 0 {
				blocks = blocks[:len(blocks)-1]
			}
			continue
		}
		opens := rubyBlock.MatchString(line)
		if m := rubySource.FindStringSubmatch(line); m != nil {
			switch {
			case opens:
				if len(blocks) < maxXMLDepth {
					blocks = append(blocks, block{m[1], m[2]})
				}
			case m[1] == "source" && len(blocks) == 0:
				p.registry(Registry{Ecosystem: EcosystemRubyGems, URL: sourceAddress(m[2]), Additional: sources > 0})
				sources++
			}
			continue
		}
		if opens {
			if len(blocks) < maxXMLDepth {
				blocks = append(blocks, block{})
			}
			continue
		}
		if line == "gemspec" || strings.HasPrefix(line, "gemspec ") {
			p.problem("dependencies declared in a gemspec are not read")
			continue
		}
		m := gemLine.FindStringSubmatch(line)
		if m == nil {
			continue
		}
		d := Dependency{Ecosystem: EcosystemRubyGems, Name: m[1], Direct: true, Line: i + 1}
		rest := m[2]
		var requirements []string
		for {
			r := gemRequirement.FindStringSubmatch(rest)
			if r == nil {
				break
			}
			requirements = append(requirements, r[1])
			rest = rest[len(r[0]):]
		}
		d.Spec = strings.Join(requirements, ", ")
		if len(requirements) == 1 {
			d.Version = gemVersion(requirements[0])
		}
		options := map[string]string{}
		for _, o := range gemOption.FindAllStringSubmatch(rest, -1) {
			options[o[1]+o[2]] = o[3]
		}
		// Without a source of its own, a gem takes that of its block.
		if options["git"] == "" && options["github"] == "" && options["path"] == "" && options["source"] == "" {
			for j := len(blocks) - 1; j >= 0; j-- {
				if blocks[j].kind != "" {
					options[blocks[j].kind] = blocks[j].value
					break
				}
			}
		}
		ref := options["ref"]
		if ref == "" {
			ref = options["tag"]
		}
		if ref == "" {
			ref = options["branch"]
		}
		ref = bounded(cleanSpec(ref), 128)
		switch {
		case options["git"] != "":
			setGit(&d, sourceAddress(options["git"]), ref)
		case options["github"] != "":
			repository := options["github"]
			if !strings.Contains(repository, "/") {
				repository += "/" + repository
			}
			setGit(&d, sourceAddress("https://github.com/"+repository), ref)
		case options["gitlab"] != "":
			setGit(&d, sourceAddress("https://gitlab.com/"+options["gitlab"]), ref)
		case options["path"] != "":
			p.setPath(&d, options["path"])
		case options["source"] != "":
			d.SourceURL = sourceAddress(options["source"])
		}
		p.add(d)
	}
}

func parseGemfileLock(p *parsing) {
	p.out.Locked = true
	section, revision := "", ""
	var remotes []string
	var specs []Dependency
	direct := map[string]bool{}
	seen := map[string]bool{}
	for i, line := range p.lines() {
		trimmed := strings.TrimSpace(line)
		if trimmed == "" {
			continue
		}
		if !strings.HasPrefix(line, " ") {
			section, revision, remotes = trimmed, "", nil
			continue
		}
		spec := strings.HasPrefix(line, "    ") && !strings.HasPrefix(line, "     ")
		switch {
		case section == "DEPENDENCIES":
			name, _, _ := strings.Cut(trimmed, " ")
			direct[strings.TrimSuffix(name, "!")] = true
		case strings.HasPrefix(trimmed, "remote:"):
			if len(remotes) < 10 {
				remotes = append(remotes, strings.TrimSpace(trimmed[len("remote:"):]))
			}
		case strings.HasPrefix(trimmed, "revision:"):
			revision = strings.TrimSpace(trimmed[len("revision:"):])
		case spec && len(remotes) > 0 && len(specs) < maxFileDependencies:
			name, version, _ := strings.Cut(trimmed, " ")
			version = strings.Trim(version, "()")
			version, _, _ = strings.Cut(version, "-") // the platform
			if seen[name+"@"+version] {
				continue
			}
			seen[name+"@"+version] = true
			d := Dependency{Ecosystem: EcosystemRubyGems, Name: name, Version: version, Spec: version, Line: i + 1}
			switch section {
			case "GIT":
				setGit(&d, sourceAddress(remotes[0]), bounded(cleanSpec(revision), 128))
			case "PATH":
				if remotes[0] == "." {
					p.local(EcosystemRubyGems, name)
					continue
				}
				p.setPath(&d, remotes[0])
			default:
				d.SourceURL = sourceAddress(remotes[0])
				for _, remote := range remotes[1:] {
					d.ExtraSources = append(d.ExtraSources, sourceAddress(remote))
				}
			}
			specs = append(specs, d)
		}
	}
	for _, d := range specs {
		d.Direct = direct[d.Name]
		p.add(d)
	}
}

// Composer

var repositoryTypes = []string{"vcs", "git", "github", "gitlab", "bitbucket", "git-bitbucket", "hg", "svn", "fossil"}

// platformPackage reports whether a requirement is for PHP or an extension
// rather than a package, which always has a vendor in its name.
func platformPackage(name string) bool { return !strings.Contains(name, "/") }

func parseComposerJSON(p *parsing) {
	var manifest struct {
		Name         string          `json:"name"`
		Require      map[string]any  `json:"require"`
		RequireDev   map[string]any  `json:"require-dev"`
		Repositories json.RawMessage `json:"repositories"`
	}
	if !p.decodeJSON(&manifest) {
		return
	}
	p.local(EcosystemComposer, manifest.Name)
	lines := p.jsonLines()
	for _, section := range []struct {
		key, scope string
		entries    map[string]any
	}{{"require", ScopeRuntime, manifest.Require}, {"require-dev", ScopeDev, manifest.RequireDev}} {
		for _, name := range sortedKeys(section.entries) {
			spec, ok := section.entries[name].(string)
			if !ok || platformPackage(name) {
				continue
			}
			p.add(Dependency{Ecosystem: EcosystemComposer, Name: name, Spec: spec, Version: pinnedVersion(spec),
				Scope: section.scope, Direct: true, Line: lines[jsonKey(section.key, name)]})
		}
	}
	p.composerRepositories(manifest.Repositories)
}

// composerRepositories reads the places Composer is told to look, which may be
// written as a list or as an object.
func (p *parsing) composerRepositories(raw json.RawMessage) {
	if len(raw) == 0 {
		return
	}
	var value any
	if err := json.Unmarshal(raw, &value); err != nil {
		return
	}
	var entries []map[string]any
	packagist := true
	collect := func(key string, item any) {
		if enabled, ok := item.(bool); ok && !enabled && strings.HasPrefix(key, "packagist") {
			packagist = false
			return
		}
		entry := table(item)
		for k, v := range entry {
			if enabled, ok := v.(bool); ok && !enabled && strings.HasPrefix(k, "packagist") {
				packagist = false
				return
			}
		}
		if entry != nil && len(entries) < 100 {
			entries = append(entries, entry)
		}
	}
	switch v := value.(type) {
	case []any:
		for _, item := range v {
			collect("", item)
		}
	case map[string]any:
		for _, key := range sortedKeys(v) {
			collect(key, v[key])
		}
	}
	for _, entry := range entries {
		kind, address := text(entry["type"]), text(entry["url"])
		line := p.textLine(address)
		switch {
		case kind == "composer":
			p.registry(Registry{Ecosystem: EcosystemComposer, URL: sourceAddress(address), Additional: packagist})
		case kind == "path" || kind == "artifact":
			d := Dependency{Ecosystem: EcosystemComposer, Name: lastSegment(address), Spec: address,
				Scope: ScopeRepository, Direct: true, Line: line}
			p.setPath(&d, address)
			p.add(d)
		case kind == "package":
			p.composerInline(entry["package"])
		default:
			for _, known := range repositoryTypes {
				if kind == known {
					d := Dependency{Ecosystem: EcosystemComposer, Name: lastSegment(address), Spec: address,
						Scope: ScopeRepository, Direct: true, Line: line}
					setGit(&d, sourceAddress(address), "")
					// The commit in use is recorded in composer.lock, not here.
					d.Pinned = true
					p.add(d)
				}
			}
		}
	}
}

// composerInline reads a package described inside composer.json.
func (p *parsing) composerInline(value any) {
	if items := list(value); items != nil {
		for _, item := range items {
			p.composerInline(item)
		}
		return
	}
	entry := table(value)
	address := text(table(entry["dist"])["url"])
	if address == "" {
		address = text(table(entry["source"])["url"])
	}
	if address == "" {
		return
	}
	p.add(Dependency{Ecosystem: EcosystemComposer, Name: text(entry["name"]), Spec: address,
		Version: pinnedVersion(text(entry["version"])), SourceType: SourceURL, SourceURL: sourceAddress(address),
		Scope: ScopeRepository, Direct: true, Line: p.textLine(address)})
}

type composerPackage struct {
	Name    string `json:"name"`
	Version string `json:"version"`
	Source  struct {
		Type      string `json:"type"`
		URL       string `json:"url"`
		Reference string `json:"reference"`
	} `json:"source"`
	Dist struct {
		Type string `json:"type"`
		URL  string `json:"url"`
	} `json:"dist"`
	NotificationURL string `json:"notification-url"`
}

// composerDownloads lists where Composer fetches a package from, in the form
// rules are written for: the repository behind each address.
func composerDownloads(pkg *composerPackage) []string {
	var addresses []string
	for _, raw := range []string{pkg.Source.URL, pkg.Dist.URL} {
		address := sourceAddress(raw)
		if repo, ok := codeRepository(address); ok {
			address = repo
		}
		if address != "" && !slices.Contains(addresses, address) {
			addresses = append(addresses, address)
		}
	}
	return addresses
}

// unlikePackagist returns the download address that a package from Packagist
// would not have, or "": one away from the code hosts, or one of a second
// repository.
func unlikePackagist(addresses []string) string {
	first := ""
	for _, address := range addresses {
		if !slices.Contains(codeHosts, hostOf(address)) && !officialAddress(EcosystemComposer, address) {
			return address
		}
		if first == "" {
			first = repository(address)
		} else if first != repository(address) {
			return address
		}
	}
	return ""
}

// vendorsOwn reports whether every download is from the GitHub account that has
// the name of the package's vendor. That is a sign, not proof, that the
// repository is the vendor's. An account of this name on another host may be
// anybody's.
func vendorsOwn(name string, addresses []string) bool {
	vendor, _, _ := strings.Cut(strings.ToLower(name), "/")
	for _, address := range addresses {
		parts := strings.Split(repository(address), "/")
		if len(parts) < 3 || parts[0] != "github.com" || parts[1] != vendor {
			return false
		}
	}
	return len(addresses) > 0
}

func parseComposerLock(p *parsing) {
	p.out.Locked = true
	var lock struct {
		Packages    []composerPackage `json:"packages"`
		PackagesDev []composerPackage `json:"packages-dev"`
	}
	if !p.decodeJSON(&lock) {
		return
	}
	lines := p.jsonLines()
	for _, section := range []struct {
		key, scope string
		packages   []composerPackage
	}{{"packages", ScopeRuntime, lock.Packages}, {"packages-dev", ScopeDev, lock.PackagesDev}} {
		for i, pkg := range section.packages {
			d := Dependency{Ecosystem: EcosystemComposer, Name: pkg.Name, Spec: pkg.Version,
				Version: strings.TrimPrefix(pkg.Version, "v"), Scope: section.scope,
				Line: lines[jsonKey(section.key, strconv.Itoa(i), "name")]}
			notify := hostOf(pkg.NotificationURL)
			downloads := composerDownloads(&pkg)
			switch {
			case pkg.Source.Type == "path" || pkg.Dist.Type == "path":
				p.setPath(&d, pkg.Dist.URL)
			case notify == "packagist.org" || notify == "repo.packagist.org":
				// Naming Packagist proves nothing: Composer downloads from the
				// addresses of the entry, so rules apply to those as well.
				d.ExtraSources = downloads
				if address := unlikePackagist(downloads); address != "" {
					d.SourceType, d.SourceURL = SourceURL, address
					d.Note = "the lockfile names Packagist but downloads from somewhere else"
				} else {
					d.public = true
					// composer.lock cannot show that a repository of another
					// account belongs to this package.
					if !vendorsOwn(d.Name, downloads) {
						d.Lookup = LookupUnknown
						d.Note = "composer.lock cannot show that this repository belongs to the package"
					}
				}
			case notify != "":
				d.SourceURL = sourceAddress("https://" + notify)
				d.ExtraSources = downloads
			case pkg.Source.Type == "git":
				setGit(&d, sourceAddress(pkg.Source.URL), bounded(cleanSpec(pkg.Source.Reference), 128))
				// The same repository fetched without protection is listed too.
				for _, address := range downloads {
					if repository(address) != repository(d.SourceURL) || insecureAddress(address) {
						addSource(&d, address)
					}
				}
			case pkg.Dist.URL != "":
				d.SourceType, d.SourceURL = SourceURL, sourceAddress(pkg.Dist.URL)
			case pkg.Source.URL != "":
				d.SourceType, d.SourceURL = SourceURL, sourceAddress(pkg.Source.URL)
			}
			p.add(d)
		}
	}
}

// Git submodules

func parseGitModules(p *parsing) {
	name, address, folder := "", "", ""
	start := 0
	flush := func() {
		if address != "" {
			label := folder
			if label == "" {
				label = name
			}
			d := Dependency{Ecosystem: EcosystemGit, Name: label, Spec: address, Line: start,
				Direct: true, Scope: ScopeSubmodule}
			if strings.HasPrefix(address, "./") || strings.HasPrefix(address, "../") {
				d.SourceType, d.SourceURL = SourceGit, cleanSpec(address)
				d.Note = "relative to the address of this repository"
			} else {
				setGit(&d, sourceAddress(address), "")
			}
			// The commit of a submodule is recorded in the repository.
			d.Pinned = true
			p.add(d)
		}
		name, address, folder = "", "", ""
	}
	for i, line := range p.lines() {
		line = strings.TrimSpace(line)
		if line == "" || line[0] == '#' || line[0] == ';' {
			continue
		}
		if line[0] == '[' {
			flush()
			start = i + 1
			if _, quoted, found := strings.Cut(line, `"`); found {
				name, _, _ = strings.Cut(quoted, `"`)
			}
			continue
		}
		key, value, _ := strings.Cut(line, "=")
		switch strings.ToLower(strings.TrimSpace(key)) {
		case "url":
			address = unquote(value)
		case "path":
			folder = unquote(value)
		}
	}
	flush()
}
