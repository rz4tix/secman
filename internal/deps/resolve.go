package deps

import (
	"cmp"
	"net/url"
	"path"
	"slices"
	"strings"
)

// packageID identifies a package however its name is written.
type packageID struct {
	ecosystem, name string
}

func idOf(d *Dependency) packageID {
	return packageID{d.Ecosystem, canonicalName(d.Ecosystem, d.Name)}
}

type resolvedEntry struct {
	dep    Dependency
	locked bool
}

// dirContains reports whether a file is in a folder or below it.
func dirContains(dir, file string) bool {
	return dir == "." || strings.HasPrefix(file, dir+"/")
}

// Resolve combines what the dependency files of one repository say: registry
// settings are applied, and lockfile entries are merged into the declarations
// they belong to.
func Resolve(results []Result) []Dependency {
	results = slices.Clone(results)
	slices.SortStableFunc(results, func(a, b Result) int { return strings.Compare(a.File, b.File) })

	var folderSettings []Registry
	fileSettings := map[string][]Registry{}
	includedBy := map[string][]string{}
	local := map[packageID]bool{}
	privateScopes := map[string]bool{}
	workspaces := false
	total := 0
	for _, r := range results {
		total += len(r.Deps)
		for _, registry := range r.Registries {
			// A scope with a registry of its own holds private names, also
			// for files the setting does not apply to.
			if registry.Scope != "" && !officialAddress(EcosystemNPM, registry.URL) {
				privateScopes[strings.ToLower(registry.Scope)] = true
			}
			if registry.Dir {
				folderSettings = append(folderSettings, registry)
			} else {
				fileSettings[registry.File] = append(fileSettings[registry.File], registry)
			}
		}
		for _, include := range r.Includes {
			includedBy[include.Path] = append(includedBy[include.Path], r.File)
		}
		for _, name := range r.LocalNames {
			local[packageID{name.Ecosystem, canonicalName(name.Ecosystem, name.Name)}] = true
		}
		workspaces = workspaces || r.Workspaces
	}

	// settingsFor returns what applies to a file: its own settings, those of
	// the files that include it, and those of its folders.
	cache := map[string][]Registry{}
	settingsFor := func(file string) []Registry {
		if settings, ok := cache[file]; ok {
			return settings
		}
		var settings []Registry
		queue, visited := []string{file}, map[string]bool{file: true}
		for i := 0; i < len(queue) && i < 100; i++ {
			settings = append(settings, fileSettings[queue[i]]...)
			for _, parent := range includedBy[queue[i]] {
				if !visited[parent] {
					visited[parent] = true
					queue = append(queue, parent)
				}
			}
		}
		for _, registry := range folderSettings {
			if dirContains(path.Dir(registry.File), file) {
				settings = append(settings, registry)
			}
		}
		cache[file] = settings
		return settings
	}

	// Packages that a lockfile shows to be on the public registry. Their names
	// are public, whatever the repository calls its own packages.
	public := map[packageID]bool{}
	for _, r := range results {
		for _, d := range r.Deps {
			if r.Locked && d.SourceType == SourceRegistry && (d.public || officialAddress(d.Ecosystem, d.SourceURL)) {
				public[idOf(&d)] = true
			}
		}
	}

	entries := make([]resolvedEntry, 0, total)
	for _, r := range results {
		for _, d := range r.Deps {
			id := idOf(&d)
			d.OwnPackage = local[id]
			if scope, _, scoped := strings.Cut(id.name, "/"); scoped && d.Ecosystem == EcosystemNPM {
				d.PrivateScope = privateScopes[scope]
			}
			// A package of an npm workspace is linked, not downloaded.
			if workspaces && !r.Locked && d.Ecosystem == EcosystemNPM && d.OwnPackage &&
				d.SourceType == SourceRegistry && d.SourceURL == "" {
				d.SourceType = SourceWorkspace
			}
			// Lockfiles say where their packages came from, except that some
			// npm and NuGet entries leave it to the settings.
			if !r.Locked || d.Ecosystem == EcosystemNPM || d.Ecosystem == EcosystemNuGet {
				applyRegistries(&d, settingsFor(r.File))
			}
			entries = append(entries, resolvedEntry{d, r.Locked})
		}
	}

	for i := range entries {
		if d := &entries[i].dep; d.OwnPackage && public[idOf(d)] {
			d.OwnPackage = false
		}
	}
	applyManagedVersions(entries)
	consumed := mergeLocked(entries)

	dependencies := make([]Dependency, 0, len(entries))
	for i, entry := range entries {
		if !consumed[i] {
			dependencies = append(dependencies, entry.dep)
		}
	}
	slices.SortStableFunc(dependencies, func(a, b Dependency) int {
		return cmp.Or(
			strings.Compare(a.File, b.File),
			cmp.Compare(a.Line, b.Line),
			strings.Compare(a.Name, b.Name),
			strings.Compare(a.Version, b.Version),
			strings.Compare(a.SourceURL, b.SourceURL),
		)
	})
	return dependencies
}

// addSource adds a further place a dependency may be fetched from. It reports
// false when there are too many to list.
func addSource(d *Dependency, address string) bool {
	if address == "" || address == d.SourceURL || slices.Contains(d.ExtraSources, address) {
		return true
	}
	if len(d.ExtraSources) >= 20 {
		return false
	}
	d.ExtraSources = append(slices.Clip(d.ExtraSources), address)
	return true
}

// applyRegistries gives a registry dependency the source that the settings
// choose for it.
func applyRegistries(d *Dependency, settings []Registry) {
	if d.SourceType != SourceRegistry {
		return
	}
	// npm fetches an address of its public registry, as a lockfile records it,
	// from the configured registry instead.
	locked := d.SourceURL != ""
	if locked && (d.Ecosystem != EcosystemNPM || hostOf(d.SourceURL) != "registry.npmjs.org") {
		return
	}
	var scoped, chosen []Registry
	var additional []string
	for _, registry := range settings {
		switch {
		case registry.Ecosystem != d.Ecosystem:
		case registry.Scope != "":
			if strings.HasPrefix(d.Name, registry.Scope+"/") {
				scoped = append(scoped, registry)
			}
		case registry.Additional:
			additional = append(additional, registry.URL)
		default:
			chosen = append(chosen, registry)
		}
	}
	// The setting of the nearest folder wins.
	nearest := func(a, b Registry) int {
		return cmp.Compare(strings.Count(b.File, "/"), strings.Count(a.File, "/"))
	}
	slices.SortStableFunc(scoped, nearest)
	slices.SortStableFunc(chosen, nearest)
	if locked {
		if len(scoped) > 0 {
			chosen = scoped
		}
		if len(chosen) > 0 && !officialAddress(d.Ecosystem, chosen[0].URL) {
			addSource(d, chosen[0].URL)
		}
		return
	}
	if len(scoped) > 0 {
		// Packages of a scope with its own registry are fetched only from it.
		d.SourceURL = scoped[0].URL
		return
	}
	if len(chosen) > 0 {
		d.SourceURL = chosen[0].URL
		for _, other := range chosen[1:] {
			if other.File == chosen[0].File {
				additional = append(additional, other.URL)
			}
		}
	}
	for _, address := range additional {
		addSource(d, address)
	}
}

// applyManagedVersions fills in the version of NuGet references that leave it
// to a Directory.Packages.props of a folder above.
func applyManagedVersions(entries []resolvedEntry) {
	type key struct{ dir, name string }
	managed := map[key]string{}
	for _, entry := range entries {
		if d := entry.dep; d.Ecosystem == EcosystemNuGet && d.Scope == ScopeManaged {
			managed[key{path.Dir(d.File), idOf(&d).name}] = d.Version
		}
	}
	if len(managed) == 0 {
		return
	}
	for i := range entries {
		d := &entries[i].dep
		if d.Ecosystem != EcosystemNuGet || d.Scope == ScopeManaged || d.Version != "" || d.SourceType != SourceRegistry {
			continue
		}
		name := idOf(d).name
		for dir := path.Dir(d.File); ; dir = path.Dir(dir) {
			if version, ok := managed[key{dir, name}]; ok {
				d.Version = version
				break
			}
			if dir == "." || dir == "/" {
				break
			}
		}
	}
}

// Scopes of declarations that do not install a package by themselves.
var unmergedScopes = []string{ScopeOverride, ScopeReplace, ScopeManaged, ScopeConstraint, ScopeRepository}

// mergeLocked completes direct declarations with what their lockfile installed,
// and reports which lockfile entries are thereby shown already.
func mergeLocked(entries []resolvedEntry) []bool {
	type key struct {
		dir string
		id  packageID
	}
	locked := map[key][]int{}
	for i := range entries {
		if entries[i].locked {
			d := &entries[i].dep
			k := key{path.Dir(d.File), idOf(d)}
			locked[k] = append(locked[k], i)
		}
	}
	consumed := make([]bool, len(entries))
	for i := range entries {
		d := &entries[i].dep
		if entries[i].locked || !d.Direct || slices.Contains(unmergedScopes, d.Scope) {
			continue
		}
		id := idOf(d)
		manifestDir := path.Dir(d.File)
		for dir := manifestDir; ; dir = path.Dir(dir) {
			if candidates := locked[key{dir, id}]; len(candidates) > 0 {
				folder := strings.TrimPrefix(strings.TrimPrefix(manifestDir, dir), "/")
				if dir == "." {
					folder = manifestDir
				}
				if folder == "." {
					folder = ""
				}
				if j := pickLocked(*d, entries, candidates, folder); j >= 0 && mergeInto(d, entries[j].dep) {
					consumed[j] = true
				}
				break
			}
			// npm and Cargo workspaces share the lockfile of a folder above.
			if dir == "." || dir == "/" || (d.Ecosystem != EcosystemNPM && d.Ecosystem != EcosystemCargo) {
				break
			}
		}
	}
	return consumed
}

// pickLocked chooses the lockfile entry a declaration installs, or -1 when
// several versions are installed and it cannot be told which.
func pickLocked(d Dependency, entries []resolvedEntry, candidates []int, folder string) int {
	for _, owner := range []string{folder, ""} {
		for _, j := range candidates {
			if other := entries[j].dep; other.Direct && other.owner == owner {
				return j
			}
		}
	}
	if d.Version != "" {
		for _, j := range candidates {
			if entries[j].dep.Version == d.Version {
				return j
			}
		}
	}
	first := entries[candidates[0]].dep
	for _, j := range candidates[1:] {
		if other := entries[j].dep; other.Version != first.Version || other.SourceURL != first.SourceURL {
			return -1
		}
	}
	return candidates[0]
}

// repository is a git address reduced to what names the repository, so that
// "https://github.com/O/R" and "ssh://github.com/o/r.git" are the same.
func repository(address string) string {
	u, err := url.Parse(address)
	if err != nil || u.Hostname() == "" {
		return address
	}
	return strings.ToLower(hostPort(u) + "/" + strings.TrimSuffix(strings.Trim(u.Path, "/"), ".git"))
}

// mergeInto adds what was installed to a declaration. It reports false, and
// changes nothing, when the lockfile installs from somewhere else than was
// declared: both are then listed, so that neither source is hidden.
func mergeInto(d *Dependency, installed Dependency) bool {
	switch {
	case d.SourceType == SourceRegistry && installed.SourceType == SourceRegistry:
		// The address in the lockfile is the one fetched. A registry that the
		// settings name instead is still a place it may come from.
		if installed.SourceURL != "" {
			configured := d.SourceURL
			d.SourceURL = installed.SourceURL
			if host := hostOf(configured); unreliable(configured) || (host != "" && host != hostOf(installed.SourceURL)) {
				addSource(d, configured)
			}
		}
		for _, address := range installed.ExtraSources {
			addSource(d, address)
		}
	case d.SourceType == SourceRegistry:
		// The declaration asks for a version; the lockfile says where it is from.
		d.SourceType, d.SourceURL = installed.SourceType, installed.SourceURL
		d.GitRef, d.Pinned, d.OutsideRepo = installed.GitRef, installed.Pinned, installed.OutsideRepo
		d.ExtraSources = installed.ExtraSources
	case d.SourceType == SourceGit && installed.SourceType == SourceGit:
		if repository(d.SourceURL) != repository(installed.SourceURL) || (d.Pinned && d.GitRef != installed.GitRef) {
			return false
		}
		// What is fetched without protection must stay visible.
		if insecureAddress(installed.SourceURL) {
			d.SourceURL = installed.SourceURL
		}
		if installed.Pinned && !d.Pinned {
			d.GitRef, d.Pinned = installed.GitRef, true
		}
	case d.SourceType == SourceURL && (installed.SourceType == SourceURL || installed.SourceType == SourceRegistry):
		if d.SourceURL != installed.SourceURL {
			return false
		}
	case (d.SourceType == SourcePath || d.SourceType == SourceWorkspace) &&
		(installed.SourceType == SourcePath || installed.SourceType == SourceWorkspace):
		switch {
		case d.SourceURL == "": // "workspace:*" names no folder; the lockfile does
			d.SourceType, d.SourceURL, d.OutsideRepo = installed.SourceType, installed.SourceURL, installed.OutsideRepo
		case d.SourceURL != installed.SourceURL || d.OutsideRepo != installed.OutsideRepo:
			return false
		}
	default:
		return false
	}
	if installed.Version != "" {
		d.Version = installed.Version
	}
	// What the lockfile entry showed about the download stays.
	if installed.Replaces != "" {
		d.Replaces, d.Note = installed.Replaces, installed.Note
	}
	if installed.Lookup != "" {
		d.Lookup = installed.Lookup
		if installed.Note != "" {
			d.Note = installed.Note
		}
	}
	return true
}
