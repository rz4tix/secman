package deps

import (
	"encoding/xml"
	"path"
	"strings"
)

type msbuildReference struct {
	Include         string `xml:"Include,attr"`
	Update          string `xml:"Update,attr"`
	Version         string `xml:"Version,attr"`
	VersionOverride string `xml:"VersionOverride,attr"`
	VersionElement  string `xml:"Version"`
	HintPath        string `xml:"HintPath"`
}

// nugetVersion is the version a NuGet version spec resolves to, or "" when it
// cannot be told from the spec.
func nugetVersion(spec string) string {
	spec = strings.TrimSpace(spec)
	if strings.HasPrefix(spec, "[") && strings.HasSuffix(spec, "]") {
		spec = strings.Trim(spec, "[]")
	}
	if strings.ContainsAny(spec, "[](),*$") {
		return ""
	}
	return spec
}

// parseMSBuild reads project files and the Directory.*.props files.
func parseMSBuild(p *parsing) {
	if name := strings.TrimSuffix(path.Base(p.file), path.Ext(p.file)); !strings.HasPrefix(name, "Directory.") {
		p.local(EcosystemNuGet, name)
	}
	p.xmlWalk(func(decoder *xml.Decoder, start xml.StartElement, line int, _ []string) (bool, error) {
		switch start.Name.Local {
		case "PackageId", "AssemblyName":
			var value string
			if err := decoder.DecodeElement(&value, &start); err != nil {
				return true, err
			}
			p.local(EcosystemNuGet, value)
			return true, nil
		case "PackageReference", "GlobalPackageReference", "PackageVersion", "Reference", "ProjectReference":
			var reference msbuildReference
			if err := decoder.DecodeElement(&reference, &start); err != nil {
				return true, err
			}
			p.msbuildReference(start.Name.Local, reference, line)
			return true, nil
		}
		return false, nil
	})
}

func (p *parsing) msbuildReference(kind string, reference msbuildReference, line int) {
	name := strings.TrimSpace(reference.Include)
	if name == "" {
		name = strings.TrimSpace(reference.Update)
	}
	if name == "" {
		return
	}
	d := Dependency{Ecosystem: EcosystemNuGet, Name: name, Line: line, Direct: true}
	switch kind {
	case "ProjectReference":
		project := lastSegment(name)
		d.Name, d.Spec = strings.TrimSuffix(project, path.Ext(project)), name
		p.setPath(&d, name)
		if !d.OutsideRepo {
			d.SourceType = SourceWorkspace
		}
	case "Reference":
		// An assembly taken from a file rather than from a package.
		hint := strings.ReplaceAll(strings.TrimSpace(reference.HintPath), `\`, "/")
		if hint == "" || strings.Contains(hint, "packages/") {
			return
		}
		d.Name, _, _ = strings.Cut(name, ",")
		d.Spec = hint
		p.setPath(&d, hint)
	default:
		for _, version := range []string{reference.VersionOverride, reference.Version, reference.VersionElement} {
			if version = strings.TrimSpace(version); version != "" {
				d.Spec, d.Version = version, nugetVersion(version)
				break
			}
		}
		switch kind {
		case "PackageVersion":
			d.Scope, d.Direct = ScopeManaged, false
		case "GlobalPackageReference":
			d.Scope = ScopeBuild
		}
	}
	p.add(d)
}

func parsePackagesConfig(p *parsing) {
	p.xmlWalk(func(_ *xml.Decoder, start xml.StartElement, line int, _ []string) (bool, error) {
		if start.Name.Local == "package" {
			version := attribute(start, "version")
			d := Dependency{Ecosystem: EcosystemNuGet, Name: attribute(start, "id"), Spec: version,
				Version: nugetVersion(version), Direct: true, Line: line}
			if strings.EqualFold(attribute(start, "developmentDependency"), "true") {
				d.Scope = ScopeDev
			}
			p.add(d)
		}
		return false, nil
	})
}

// parseNuGetConfig reads the package sources. Credentials are never read.
func parseNuGetConfig(p *parsing) {
	type source struct{ name, address string }
	var sources []source
	cleared := false
	disabled := map[string]bool{}
	p.xmlWalk(func(_ *xml.Decoder, start xml.StartElement, _ int, at []string) (bool, error) {
		if len(at) == 0 {
			return false, nil
		}
		parent, name := at[len(at)-1], start.Name.Local
		switch {
		case parent == "packageSources" && name == "clear":
			cleared = true
		case parent == "packageSources" && name == "add" && len(sources) < 100:
			sources = append(sources, source{attribute(start, "key"), attribute(start, "value")})
		case parent == "disabledPackageSources" && name == "add" && strings.EqualFold(attribute(start, "value"), "true"):
			disabled[strings.ToLower(attribute(start, "key"))] = true
		}
		return false, nil
	})
	first := true
	for _, s := range sources {
		if disabled[strings.ToLower(s.name)] {
			continue
		}
		address := s.address
		if strings.Contains(address, "://") {
			address = sourceAddress(address)
		} else {
			folder, outside := localPath(p.file, address)
			if !outside {
				continue
			}
			address = cleanSpec(folder)
		}
		// With <clear/> nuget.org is not searched unless it is listed again,
		// so the first source takes its place.
		p.registry(Registry{Ecosystem: EcosystemNuGet, URL: address, Additional: !(cleared && first), Dir: true})
		first = false
	}
}

func parseNuGetLock(p *parsing) {
	p.out.Locked = true
	var lock struct {
		Dependencies map[string]map[string]struct {
			Type     string `json:"type"`
			Resolved string `json:"resolved"`
		} `json:"dependencies"`
	}
	if !p.decodeJSON(&lock) {
		return
	}
	lines := p.jsonLines()
	seen := map[string]bool{}
	for _, framework := range sortedKeys(lock.Dependencies) {
		packages := lock.Dependencies[framework]
		for _, name := range sortedKeys(packages) {
			entry := packages[name]
			key := strings.ToLower(name) + "@" + entry.Resolved
			if seen[key] {
				continue
			}
			seen[key] = true
			d := Dependency{Ecosystem: EcosystemNuGet, Name: name, Spec: entry.Resolved, Version: entry.Resolved,
				Direct: entry.Type == "Direct", Line: lines[jsonKey("dependencies", framework, name)]}
			if entry.Type == "Project" {
				d.SourceType = SourceWorkspace
			}
			p.add(d)
		}
	}
}
