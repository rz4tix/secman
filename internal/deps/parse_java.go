package deps

import (
	"encoding/xml"
	"errors"
	"io"
	"regexp"
	"slices"
	"strings"
	"unicode"
)

const maxXMLDepth = 100

// xmlWalk calls visit for every element of the file. visit reports that it has
// consumed the elements it decodes. path holds the names of the parents.
func (p *parsing) xmlWalk(visit func(decoder *xml.Decoder, start xml.StartElement, line int, path []string) (bool, error)) {
	decoder := xml.NewDecoder(strings.NewReader(p.content))
	decoder.CharsetReader = func(_ string, input io.Reader) (io.Reader, error) { return input, nil }
	var stack []string
	for {
		token, err := decoder.Token()
		if errors.Is(err, io.EOF) {
			return
		}
		if err != nil {
			p.problem("not valid XML")
			return
		}
		switch element := token.(type) {
		case xml.StartElement:
			consumed, err := visit(decoder, element, p.line(int(decoder.InputOffset())), stack)
			if err != nil {
				p.problem("not valid XML")
				return
			}
			if !consumed {
				if len(stack) >= maxXMLDepth {
					p.problem("nested too deeply to be read")
					return
				}
				stack = append(stack, element.Name.Local)
			}
		case xml.EndElement:
			if len(stack) > 0 {
				stack = stack[:len(stack)-1]
			}
		}
	}
}

func attribute(element xml.StartElement, name string) string {
	for _, a := range element.Attr {
		if strings.EqualFold(a.Name.Local, name) {
			return a.Value
		}
	}
	return ""
}

type mavenDependency struct {
	GroupID    string `xml:"groupId"`
	ArtifactID string `xml:"artifactId"`
	Version    string `xml:"version"`
	Scope      string `xml:"scope"`
	SystemPath string `xml:"systemPath"`
	Optional   string `xml:"optional"`
}

type mavenPlugin struct {
	GroupID      string            `xml:"groupId"`
	ArtifactID   string            `xml:"artifactId"`
	Version      string            `xml:"version"`
	Dependencies []mavenDependency `xml:"dependencies>dependency"`
}

type mavenRepository struct {
	ID  string `xml:"id"`
	URL string `xml:"url"`
}

type mavenFound struct {
	dependency mavenDependency
	line       int
	build      bool // a plugin or the parent
	plugin     bool
	managed    bool // only sets the version for other declarations
}

var mavenProperty = regexp.MustCompile(`\$\{[^{}]+\}`)

// mavenVersion is the exact version a Maven or Gradle version asks for, or "".
func mavenVersion(version string) string {
	if strings.ContainsAny(version, "[](),+$") || version == "LATEST" || version == "RELEASE" {
		return ""
	}
	return version
}

func parsePOM(p *parsing) {
	var dependencies []mavenFound
	var repositories []mavenRepository
	properties := map[string]string{}
	coordinates := map[string]string{}
	p.xmlWalk(func(decoder *xml.Decoder, start xml.StartElement, line int, path []string) (bool, error) {
		name := start.Name.Local
		managed := slices.Contains(path, "dependencyManagement")
		switch {
		case name == "dependency":
			var d mavenDependency
			if err := decoder.DecodeElement(&d, &start); err != nil {
				return true, err
			}
			if len(dependencies) < maxFileDependencies {
				dependencies = append(dependencies, mavenFound{dependency: d, line: line, managed: managed})
			}
		case name == "plugin":
			var plugin mavenPlugin
			if err := decoder.DecodeElement(&plugin, &start); err != nil {
				return true, err
			}
			if len(dependencies) < maxFileDependencies {
				dependencies = append(dependencies, mavenFound{
					dependency: mavenDependency{GroupID: plugin.GroupID, ArtifactID: plugin.ArtifactID, Version: plugin.Version},
					line:       line, build: true, plugin: true, managed: slices.Contains(path, "pluginManagement")})
				for _, d := range plugin.Dependencies {
					dependencies = append(dependencies, mavenFound{dependency: d, line: line, build: true})
				}
			}
		case name == "parent" && len(path) == 1:
			var parent mavenDependency
			if err := decoder.DecodeElement(&parent, &start); err != nil {
				return true, err
			}
			coordinates["parent.groupId"] = strings.TrimSpace(parent.GroupID)
			coordinates["parent.version"] = strings.TrimSpace(parent.Version)
			dependencies = append(dependencies, mavenFound{dependency: parent, line: line, build: true})
		case (name == "repository" || name == "pluginRepository") && !slices.Contains(path, "distributionManagement"):
			var repository mavenRepository
			if err := decoder.DecodeElement(&repository, &start); err != nil {
				return true, err
			}
			if len(repositories) < 100 {
				repositories = append(repositories, repository)
			}
		case len(path) > 0 && path[len(path)-1] == "properties":
			var value string
			if err := decoder.DecodeElement(&value, &start); err != nil {
				return true, err
			}
			properties[name] = bounded(strings.TrimSpace(value), maxText)
		case len(path) == 1 && (name == "groupId" || name == "artifactId" || name == "version"):
			var value string
			if err := decoder.DecodeElement(&value, &start); err != nil {
				return true, err
			}
			coordinates[name] = bounded(strings.TrimSpace(value), maxName)
		default:
			return false, nil
		}
		return true, nil
	})

	group := coordinates["groupId"]
	if group == "" {
		group = coordinates["parent.groupId"]
	}
	version := coordinates["version"]
	if version == "" {
		version = coordinates["parent.version"]
	}
	properties["project.groupId"] = group
	properties["project.version"], properties["pom.version"] = version, version
	properties["project.artifactId"] = coordinates["artifactId"]
	properties["project.basedir"], properties["basedir"] = ".", "."
	if artifact := coordinates["artifactId"]; artifact != "" {
		p.local(EcosystemMaven, group+":"+artifact)
	}
	resolve := func(value string) string {
		value = bounded(strings.TrimSpace(value), maxText)
		for i := 0; i < 5 && strings.Contains(value, "${") && len(value) <= maxText; i++ {
			value = mavenProperty.ReplaceAllStringFunc(value, func(reference string) string {
				if v, ok := properties[reference[2:len(reference)-1]]; ok {
					return v
				}
				return reference
			})
		}
		return strings.TrimSpace(value)
	}

	managedVersions := map[string]string{}
	for _, found := range dependencies {
		if found.managed {
			name := resolve(found.dependency.GroupID) + ":" + resolve(found.dependency.ArtifactID)
			managedVersions[name] = resolve(found.dependency.Version)
		}
	}
	for _, found := range dependencies {
		g, artifact := resolve(found.dependency.GroupID), resolve(found.dependency.ArtifactID)
		if g == "" && found.plugin {
			g = "org.apache.maven.plugins"
		}
		if g == "" || artifact == "" {
			continue
		}
		name := g + ":" + artifact
		v := resolve(found.dependency.Version)
		if v == "" {
			v = managedVersions[name]
		}
		d := Dependency{Ecosystem: EcosystemMaven, Name: name, Spec: v, Version: mavenVersion(v),
			Direct: !found.managed, Line: found.line}
		switch {
		case found.managed:
			d.Scope = ScopeManaged
		case found.build:
			d.Scope = ScopeBuild
		case found.dependency.Scope == "test":
			d.Scope = ScopeDev
		case strings.TrimSpace(found.dependency.Optional) == "true":
			d.Scope = ScopeOptional
		}
		if systemPath := found.dependency.SystemPath; systemPath != "" {
			p.setPath(&d, resolve(systemPath))
		}
		p.add(d)
	}
	for _, repository := range repositories {
		address := sourceAddress(resolve(repository.URL))
		if address != "" && !officialAddress(EcosystemMaven, address) {
			p.registry(Registry{Ecosystem: EcosystemMaven, URL: address,
				Additional: !strings.EqualFold(strings.TrimSpace(repository.ID), "central"), Dir: true})
		}
	}
}

var (
	gradleCoordinates = regexp.MustCompile(`["']([A-Za-z0-9_.\-]+):([A-Za-z0-9_.\-]+)(?::([^"':@]*))?(?::[^"'@]*)?(?:@[A-Za-z]+)?["']`)
	gradleMapNotation = regexp.MustCompile(`\bgroup\s*[:=]\s*["']([^"']+)["']\s*,\s*name\s*[:=]\s*["']([^"']+)["'](?:\s*,\s*version\s*[:=]\s*["']([^"']*)["'])?`)
	gradleFiles       = regexp.MustCompile(`\b(?:files|fileTree)\s*\(\s*(?:dir\s*[:=]\s*)?["']([^"']+)["']`)
	gradleDeclaration = regexp.MustCompile(`^["']?(implementation|api|compile|compileOnly|runtime|runtimeOnly|testImplementation|testCompile|testRuntimeOnly|testCompileOnly|annotationProcessor|kapt|ksp|classpath|providedCompile|providedRuntime|developmentOnly|[a-z][A-Za-z]*(?:Implementation|CompileOnly|RuntimeOnly|AnnotationProcessor|Api))["']?(\s*\(.*|\s+.*)$`)
	gradleRepository  = regexp.MustCompile(`(?:\burl\b\s*=?\s*(?:uri\s*\(\s*)?|\bmaven\s*\(\s*(?:url\s*=\s*)?(?:uri\s*\(\s*)?|\bsetUrl\s*\(\s*)["']([^"']+)["']`)
)

// stripGradleComments removes comments. "//" after ":" is part of an address.
func stripGradleComments(line string, inComment bool) (string, bool) {
	var kept strings.Builder
	for line != "" {
		if inComment {
			end := strings.Index(line, "*/")
			if end < 0 {
				return kept.String(), true
			}
			line, inComment = line[end+2:], false
			continue
		}
		block := strings.Index(line, "/*")
		single := strings.Index(line, "//")
		for single > 0 && line[single-1] == ':' {
			next := strings.Index(line[single+2:], "//")
			if next < 0 {
				single = -1
				break
			}
			single += 2 + next
		}
		switch {
		case single >= 0 && (block < 0 || single < block):
			kept.WriteString(line[:single])
			return kept.String(), false
		case block >= 0:
			kept.WriteString(line[:block])
			line, inComment = line[block+2:], true
		default:
			kept.WriteString(line)
			return kept.String(), false
		}
	}
	return kept.String(), inComment
}

// gradleBlocks follows the braces of a line. Each open block is remembered by
// the word before it.
func gradleBlocks(blocks []string, line string) []string {
	word, start := "", -1
	for i, c := range line {
		if c == '_' || unicode.IsLetter(c) || unicode.IsDigit(c) {
			if start < 0 {
				start = i
			}
			continue
		}
		if start >= 0 {
			word, start = line[start:i], -1
		}
		switch c {
		case '{':
			if len(blocks) < maxXMLDepth {
				blocks = append(blocks, word)
			}
			word = ""
		case '}':
			if len(blocks) > 0 {
				blocks = blocks[:len(blocks)-1]
			}
		}
	}
	return blocks
}

func (p *parsing) gradleRepository(address string) {
	address = sourceAddress(address)
	if !officialAddress(EcosystemMaven, address) {
		p.registry(Registry{Ecosystem: EcosystemMaven, URL: address, Additional: true, Dir: true})
	}
}

func gradleScope(configuration string) string {
	lower := strings.ToLower(configuration)
	switch {
	case strings.HasPrefix(lower, "test") || strings.HasPrefix(lower, "androidtest"):
		return ScopeDev
	case lower == "classpath" || lower == "kapt" || lower == "ksp" || strings.HasSuffix(lower, "annotationprocessor"):
		return ScopeBuild
	}
	return ScopeRuntime
}

func (p *parsing) gradleDependency(configuration, rest string, line int) {
	scope := gradleScope(configuration)
	found := false
	add := func(group, name, version string) {
		found = true
		p.add(Dependency{Ecosystem: EcosystemMaven, Name: group + ":" + name, Spec: version,
			Version: mavenVersion(version), Scope: scope, Direct: true, Line: line})
	}
	for _, m := range gradleMapNotation.FindAllStringSubmatch(rest, -1) {
		add(m[1], m[2], m[3])
	}
	for _, m := range gradleCoordinates.FindAllStringSubmatch(rest, -1) {
		add(m[1], m[2], m[3])
	}
	for _, m := range gradleFiles.FindAllStringSubmatch(rest, -1) {
		found = true
		d := Dependency{Ecosystem: EcosystemMaven, Name: lastSegment(m[1]), Spec: m[1], Scope: scope, Direct: true, Line: line}
		p.setPath(&d, m[1])
		p.add(d)
	}
	if found {
		return
	}
	// Other modules of the build and version catalog entries are read where
	// they are declared.
	value := strings.TrimLeft(rest, " \t(")
	for _, known := range []string{"{", "project(", "libs.", "platform(libs.", "gradleApi", "localGroovy", "kotlin(", "testFixtures(project"} {
		if strings.HasPrefix(value, known) {
			return
		}
	}
	if value != "" {
		p.problem("some Gradle dependencies are built by code and were not read")
	}
}

func parseGradle(p *parsing) {
	var blocks []string
	inComment := false
	for i, raw := range p.lines() {
		var line string
		line, inComment = stripGradleComments(raw, inComment)
		line = strings.TrimSpace(line)
		if line == "" {
			continue
		}
		inRepositories := slices.Contains(blocks, "repositories") || strings.Contains(line, "repositories")
		publishing := slices.Contains(blocks, "publishing") || strings.HasPrefix(line, "publishing")
		if inRepositories && !publishing {
			for _, m := range gradleRepository.FindAllStringSubmatch(line, -1) {
				p.gradleRepository(m[1])
			}
			if strings.Contains(line, "jcenter()") {
				p.gradleRepository("https://jcenter.bintray.com")
			}
		}
		declaration := line
		if rest, ok := strings.CutPrefix(declaration, "dependencies"); ok {
			declaration = strings.TrimLeft(rest, " \t{")
		}
		if m := gradleDeclaration.FindStringSubmatch(declaration); m != nil && len(line) <= maxRequirement {
			p.gradleDependency(m[1], m[2], i+1)
		}
		blocks = gradleBlocks(blocks, line)
	}
}

// parseVersionCatalog reads gradle/libs.versions.toml.
func parseVersionCatalog(p *parsing) {
	var document map[string]any
	if !p.decodeTOML(&document) {
		return
	}
	versions := table(document["versions"])
	var version func(v any, referenced bool) string
	version = func(v any, referenced bool) string {
		switch value := v.(type) {
		case string:
			return value
		case map[string]any:
			if reference := text(value["ref"]); reference != "" && !referenced {
				return version(versions[reference], true)
			}
			for _, key := range []string{"strictly", "require", "prefer"} {
				if s := text(value[key]); s != "" {
					return s
				}
			}
		}
		return ""
	}
	libraries := table(document["libraries"])
	for _, alias := range sortedKeys(libraries) {
		name, v := "", ""
		switch library := libraries[alias].(type) {
		case string:
			if parts := strings.Split(library, ":"); len(parts) >= 2 {
				name = parts[0] + ":" + parts[1]
				if len(parts) > 2 {
					v = parts[2]
				}
			}
		case map[string]any:
			name = text(library["module"])
			if group, artifact := text(library["group"]), text(library["name"]); name == "" && group != "" && artifact != "" {
				name = group + ":" + artifact
			}
			v = version(library["version"], false)
		}
		p.add(Dependency{Ecosystem: EcosystemMaven, Name: name, Spec: v, Version: mavenVersion(v),
			Direct: true, Line: p.keyLine(alias)})
	}
	plugins := table(document["plugins"])
	for _, alias := range sortedKeys(plugins) {
		id, v := "", ""
		switch plugin := plugins[alias].(type) {
		case string:
			id, v, _ = strings.Cut(plugin, ":")
		case map[string]any:
			id, v = text(plugin["id"]), version(plugin["version"], false)
		}
		if id != "" {
			// The marker artifact Gradle resolves a plugin id to.
			p.add(Dependency{Ecosystem: EcosystemMaven, Name: id + ":" + id + ".gradle.plugin", Spec: v,
				Version: mavenVersion(v), Scope: ScopeBuild, Direct: true, Line: p.keyLine(alias)})
		}
	}
}
