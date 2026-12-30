package scanner

import (
	"encoding/json"
	"fmt"
	"path"
	"regexp"
	"strings"
)

var (
	sourceAddress = regexp.MustCompile(`(?:git\+https?://|git\+ssh://|https?://|git://|ssh://|git@)[^\s"'<>]+`)
	pipedToShell  = regexp.MustCompile(`(?i)(?:curl|wget)(?:\s+[^|]*)?\s*\|\s*(?:sh|bash)\b`)
)

func extractURLs(line string) []string {
	var urls []string
	for _, m := range sourceAddress.FindAllString(line, -1) {
		urls = append(urls, strings.TrimRight(m, `.,;:)]}"'`))
	}
	return urls
}

// parse reads one file for external sources, according to its name.
func (e *externalScan) parse(content []byte) {
	name := strings.ToLower(path.Base(e.file))
	lines := splitLines(content)
	switch {
	case name == "go.mod":
		e.goMod(lines)
	case name == "go.sum":
		e.goSum(lines)
	case name == "package.json":
		e.packageJSON(content, lines)
	case name == "package-lock.json" || name == "yarn.lock":
		e.lockFile(lines)
	case name == "dockerfile" || strings.HasPrefix(name, "dockerfile."):
		e.dockerfile(lines)
	case name == ".gitlab-ci.yml" || name == ".gitlab-ci.yaml":
		e.gitlabCI(lines)
	case name == ".gitmodules":
		e.gitModules(lines)
	case name == ".npmrc":
		e.npmrc(lines)
	case name == "pip.conf" || name == "pip.ini":
		e.pipConf(lines)
	case name == "composer.json":
		e.composerJSON(content, lines)
	case name == "nuget.config":
		e.nugetConfig(lines)
	case name == "pom.xml":
		e.pomXML(lines)
	case strings.HasSuffix(name, ".gradle") || strings.HasSuffix(name, ".gradle.kts"):
		e.gradle(lines)
	case strings.HasPrefix(name, "requirements") && strings.HasSuffix(name, ".txt"):
		e.requirements(lines)
	case name == "pyproject.toml":
		e.pyproject(lines)
	case strings.HasSuffix(name, ".csproj"):
		e.csproj(lines)
	}
}

// --- Go ---

func (e *externalScan) goModule(line int, module, reason string) {
	if !strings.Contains(module, ".") {
		return
	}
	host, ok := e.external(module)
	if !ok {
		return
	}
	owner := extractOwner(module)
	if owner == "" {
		owner = host
	}
	e.report(line, module, owner, "git_indirect", "medium", fmt.Sprintf(reason, host))
}

func (e *externalScan) goMod(lines []string) {
	block := ""
	for i, line := range lines {
		line, _, _ = strings.Cut(line, "//")
		fields := strings.Fields(line)
		if len(fields) == 0 {
			continue
		}
		directive := block
		switch {
		case block != "" && fields[0] == ")":
			block = ""
			continue
		case block == "":
			directive = fields[0]
			fields = fields[1:]
			if len(fields) == 1 && fields[0] == "(" {
				block = directive
				continue
			}
		}
		if len(fields) == 0 {
			continue
		}
		switch directive {
		case "require":
			e.goModule(i+1, fields[0], "External module from %s, which is outside the internal registries")
		case "replace":
			e.goReplace(i+1, strings.Join(fields, " "))
		}
	}
}

// goReplace reads "old [version] => new [version]".
func (e *externalScan) goReplace(line int, rule string) {
	_, replacement, ok := strings.Cut(rule, "=>")
	fields := strings.Fields(replacement)
	if !ok || len(fields) == 0 || strings.HasPrefix(fields[0], ".") || strings.HasPrefix(fields[0], "/") {
		return
	}
	if len(fields) >= 2 && len(extractURLs(fields[1])) > 0 {
		if _, ok := e.external(fields[1]); ok {
			e.report(line, fields[1], extractOwner(fields[1]), "git_direct", "high", "go.mod replace directive points to an external git repository")
		}
		return
	}
	e.goModule(line, fields[0], "go.mod replace directive brings in a module from %s")
}

func (e *externalScan) goSum(lines []string) {
	for i, line := range lines {
		if fields := strings.Fields(line); len(fields) == 3 {
			e.goModule(i+1, fields[0], "External module in go.sum from %s")
		}
	}
}

// --- JavaScript ---

// A key of a JSON object, as written.
var jsonKey = regexp.MustCompile(`"([^"]*)"\s*:`)

// keyLines maps each key to the number of the first line that has it. Searching
// the file once per dependency would take time quadratic in its size.
func keyLines(lines []string) map[string]int {
	numbers := map[string]int{}
	for i, line := range lines {
		for _, m := range jsonKey.FindAllStringSubmatch(line, -1) {
			if _, seen := numbers[m[1]]; !seen {
				numbers[m[1]] = i + 1
			}
		}
	}
	return numbers
}

// packageJSON reads the dependency sections only: the other addresses in a
// package.json describe the project itself.
func (e *externalScan) packageJSON(content []byte, lines []string) {
	var manifest struct {
		Dependencies         map[string]any `json:"dependencies"`
		DevDependencies      map[string]any `json:"devDependencies"`
		OptionalDependencies map[string]any `json:"optionalDependencies"`
		PeerDependencies     map[string]any `json:"peerDependencies"`
	}
	if json.Unmarshal(content, &manifest) != nil {
		return
	}
	numbers := keyLines(lines)
	for _, section := range []map[string]any{manifest.Dependencies, manifest.DevDependencies, manifest.OptionalDependencies, manifest.PeerDependencies} {
		for name, value := range section {
			version, ok := value.(string)
			if !ok || !installedFromSource("npm", version) {
				continue
			}
			address := version
			if npmRepositoryShorthand.MatchString(version) {
				address = "github:" + version
			}
			if _, ok := e.external(address); ok {
				e.report(numbers[name], version, extractOwner(address), "git_direct", "high",
					fmt.Sprintf("Package '%s' is installed directly from a repository or URL", name))
			}
		}
	}
}

func (e *externalScan) lockFile(lines []string) {
	for i, line := range lines {
		// "resolved": "https://…" in package-lock.json, resolved "https://…" in yarn.lock
		if !strings.Contains(line, `"resolved"`) && !strings.HasPrefix(strings.TrimSpace(line), "resolved ") {
			continue
		}
		for _, address := range extractURLs(line) {
			if _, ok := e.external(address); ok {
				e.report(i+1, address, extractOwner(address), "git_indirect", "medium", "Package resolved from an external source: "+address)
			}
		}
	}
}

func (e *externalScan) npmrc(lines []string) {
	for i, line := range lines {
		key, value, ok := strings.Cut(strings.TrimSpace(line), "=")
		key = strings.TrimSpace(key)
		// Only registry settings. Other lines hold tokens and passwords.
		if !ok || (key != "registry" && !strings.HasSuffix(key, ":registry")) {
			continue
		}
		value = strings.TrimSpace(value)
		if host, ok := e.external(value); ok {
			e.report(i+1, value, host, "registry", "medium", "Custom npm registry configured: "+value)
		}
	}
}

// --- Git submodules ---

func (e *externalScan) gitModules(lines []string) {
	for i, line := range lines {
		key, value, ok := strings.Cut(line, "=")
		if !ok || strings.TrimSpace(key) != "url" {
			continue
		}
		value = strings.TrimSpace(value)
		if _, ok := e.external(value); ok {
			e.report(i+1, value, extractOwner(value), "git_direct", "high", "Git submodule points to an external repository")
		}
	}
}

// --- Python ---

// addresses reports each external address on a line.
func (e *externalScan) addresses(line int, text, sourceType, risk, reason string) {
	for _, address := range extractURLs(text) {
		if host, ok := e.external(address); ok {
			owner := extractOwner(address)
			if sourceType == "registry" {
				owner = host
			}
			e.report(line, address, owner, sourceType, risk, reason)
		}
	}
}

func isIndexOption(line string) bool {
	for _, option := range []string{"--index-url", "--extra-index-url", "--find-links", "-i ", "-f "} {
		if strings.HasPrefix(line, option) {
			return true
		}
	}
	return false
}

func (e *externalScan) requirements(lines []string) {
	for i, line := range lines {
		line, _, _ = strings.Cut(line, " #")
		line = strings.TrimSpace(line)
		switch {
		case strings.HasPrefix(line, "#"):
		case isIndexOption(line):
			e.addresses(i+1, line, "registry", "medium", "Extra Python package index")
		default:
			e.addresses(i+1, line, "git_direct", "high", "Requirement installed directly from a repository or URL")
		}
	}
}

func (e *externalScan) pipConf(lines []string) {
	for i, line := range lines {
		line = strings.TrimSpace(line)
		if strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") || !strings.Contains(line, "index-url") {
			continue
		}
		e.addresses(i+1, line, "registry", "medium", "Custom Python package index")
	}
}

func (e *externalScan) pyproject(lines []string) {
	inSource := false
	for i, line := range lines {
		line = strings.TrimSpace(line)
		switch {
		case strings.HasPrefix(line, "#"):
		case strings.HasPrefix(line, "["):
			inSource = strings.HasPrefix(line, "[[tool.poetry.source]]")
		case inSource && strings.HasPrefix(line, "url"):
			e.addresses(i+1, line, "registry", "medium", "Poetry source points to an external index")
		case strings.Contains(line, "git+") || strings.Contains(line, "git =") || strings.Contains(line, "git="):
			e.addresses(i+1, line, "git_direct", "high", "Python dependency taken from a git repository")
		}
	}
}

// --- PHP ---

func (e *externalScan) composerJSON(content []byte, lines []string) {
	if !strings.Contains(string(content), `"repositories"`) {
		return
	}
	for i, line := range lines {
		if strings.Contains(line, `"url"`) {
			e.addresses(i+1, line, "git_direct", "medium", "Composer repository outside the official registry")
		}
	}
}

// --- .NET ---

func (e *externalScan) nugetConfig(lines []string) {
	for i, line := range lines {
		if strings.Contains(line, "<add ") && strings.Contains(line, "key=") {
			e.addresses(i+1, extractXMLAttr(line, "value"), "registry", "medium", "Custom NuGet package source")
		}
	}
}

func (e *externalScan) csproj(lines []string) {
	for i, line := range lines {
		if !strings.Contains(line, "PackageReference Include=") {
			continue
		}
		if source := extractXMLAttr(line, "Source"); source != "" {
			e.addresses(i+1, source, "registry", "medium",
				fmt.Sprintf("NuGet package %s from a custom source", extractXMLAttr(line, "Include")))
		}
	}
}

// --- Java ---

func (e *externalScan) pomXML(lines []string) {
	inRepositories := false
	for i, line := range lines {
		if strings.Contains(line, "<repositories>") || strings.Contains(line, "<pluginRepositories>") {
			inRepositories = true
		}
		if inRepositories && strings.Contains(line, "<url>") {
			e.addresses(i+1, extractXMLValue(line, "url"), "registry", "medium", "Maven repository outside the official registry")
		}
		if strings.Contains(line, "</repositories>") || strings.Contains(line, "</pluginRepositories>") {
			inRepositories = false
		}
	}
}

func (e *externalScan) gradle(lines []string) {
	for i, line := range lines {
		if strings.Contains(line, "maven") && strings.Contains(line, "url") {
			e.addresses(i+1, line, "registry", "medium", "Gradle repository outside the official registry")
		}
	}
}

// --- Containers and CI ---

// hasRegistryHost reports whether an image names a registry rather than being
// taken from Docker Hub.
func hasRegistryHost(image string) bool {
	first, _, ok := strings.Cut(image, "/")
	return ok && (strings.ContainsAny(first, ".:") || first == "localhost")
}

func (e *externalScan) image(line int, image, risk, reason string) {
	if !hasRegistryHost(image) {
		return
	}
	if _, ok := e.external(image); ok {
		e.report(line, image, extractOwner(image), "docker", risk, fmt.Sprintf("%s: %s", reason, image))
	}
}

// commands reports what a shell command line downloads.
func (e *externalScan) commands(line int, text, where string) {
	switch {
	case !strings.Contains(text, "curl") && !strings.Contains(text, "wget") && !strings.Contains(text, "git clone"):
	case pipedToShell.MatchString(text):
		e.addresses(line, text, "script_download", "high", where+" downloads a script and runs it")
	case strings.Contains(text, "git clone"):
		e.addresses(line, text, "git_direct", "high", where+" clones an external repository")
	default:
		e.addresses(line, text, "script_download", "medium", where+" downloads from an external address")
	}
}

func (e *externalScan) dockerfile(lines []string) {
	for i, line := range lines {
		line = strings.TrimSpace(line)
		fields := strings.Fields(line)
		if len(fields) == 0 || strings.HasPrefix(line, "#") {
			continue
		}
		switch strings.ToUpper(fields[0]) {
		case "FROM":
			for _, field := range fields[1:] {
				if !strings.HasPrefix(field, "--") {
					e.image(i+1, field, "medium", "Docker image from an external registry")
					break
				}
			}
			continue
		case "COPY", "ADD":
			for _, field := range fields[1:] {
				if image, ok := strings.CutPrefix(field, "--from="); ok {
					e.image(i+1, image, "high", "Files copied from an external image")
				}
			}
		}
		e.commands(i+1, line, "The image build")
	}
}

func (e *externalScan) gitlabCI(lines []string) {
	for i, line := range lines {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		item := strings.TrimSpace(strings.TrimPrefix(line, "- "))
		if rest, ok := strings.CutPrefix(item, "image:"); ok {
			e.image(i+1, strings.Trim(strings.TrimSpace(rest), `'"`), "medium", "CI job uses an image from an external registry")
			continue
		}
		if strings.Contains(line, "remote:") {
			e.addresses(i+1, line, "ci_include", "high", "CI configuration included from a remote address")
			continue
		}
		e.commands(i+1, line, "A CI script")
	}
}

var sourcePrefixes = []string{"git+", "git://", "git@", "ssh://", "http://", "https://", "github:", "gitlab:", "bitbucket:"}

// npm also takes "user/repository" to mean a GitHub repository.
var npmRepositoryShorthand = regexp.MustCompile(`^[A-Za-z0-9][\w.-]*/[\w.-]+(#.*)?$`)

// installedFromSource reports whether a version names a repository or URL.
func installedFromSource(ecosystem, version string) bool {
	v := strings.ToLower(strings.TrimSpace(version))
	for _, prefix := range sourcePrefixes {
		if strings.HasPrefix(v, prefix) {
			return true
		}
	}
	return strings.Contains(v, "github.com/") || (ecosystem == "npm" && npmRepositoryShorthand.MatchString(v))
}

// extractXMLValue extracts the text content between XML tags like <tag>value</tag>.
func extractXMLValue(line, tag string) string {
	open := "<" + tag + ">"
	start := strings.Index(line, open)
	if start < 0 {
		return ""
	}
	start += len(open)
	end := strings.Index(line[start:], "</"+tag+">")
	if end < 0 {
		return ""
	}
	return strings.TrimSpace(line[start : start+end])
}

// extractXMLAttr extracts an XML attribute value like Include="value".
func extractXMLAttr(line, attr string) string {
	search := attr + "=\""
	start := strings.Index(line, search)
	if start < 0 {
		search = attr + "='"
		start = strings.Index(line, search)
	}
	if start < 0 {
		return ""
	}
	start += len(search)
	endQuote := strings.IndexByte(line[start:], line[start-1])
	if endQuote < 0 {
		return ""
	}
	return line[start : start+endQuote]
}
