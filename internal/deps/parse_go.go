package deps

import (
	"slices"
	"strconv"
	"strings"
)

var goSeparators = strings.NewReplacer("(", " ( ", ")", " ) ", "=>", " => ")

type goReplace struct {
	old, oldVersion, new, newVersion string
	line                             int
}

// goDirectives calls fn for every directive of a go.mod or go.work file,
// including those inside blocks.
func (p *parsing) goDirectives(fn func(directive string, fields []string, comment string, line int)) {
	block := ""
	for i, line := range p.lines() {
		code, comment, _ := strings.Cut(line, "//")
		fields := strings.Fields(goSeparators.Replace(code))
		for j, field := range fields {
			if unquoted, err := strconv.Unquote(field); err == nil {
				fields[j] = unquoted
			}
		}
		if len(fields) == 0 {
			continue
		}
		directive := block
		switch {
		case block != "" && fields[0] == ")":
			block = ""
			continue
		case block == "" && len(fields) >= 2 && fields[1] == "(":
			block = fields[0]
			continue
		case block == "":
			directive, fields = fields[0], fields[1:]
		}
		fn(directive, fields, comment, i+1)
	}
}

// goReplacement reads "old [version] => new [version]".
func goReplacement(fields []string, line int) (goReplace, bool) {
	arrow := slices.Index(fields, "=>")
	if arrow < 1 || arrow+1 >= len(fields) {
		return goReplace{}, false
	}
	r := goReplace{old: fields[0], new: fields[arrow+1], line: line}
	if arrow >= 2 {
		r.oldVersion = fields[1]
	}
	if arrow+2 < len(fields) {
		r.newVersion = fields[arrow+2]
	}
	return r, true
}

// goApply adds the requirements with their replacements applied. A module path
// by itself is never suspicious, whether it is on github.com or a vanity host.
func (p *parsing) goApply(requires []Dependency, replaces []goReplace) {
	byOld := map[string][]int{}
	for i, r := range replaces {
		byOld[r.old] = append(byOld[r.old], i)
	}
	used := make([]bool, len(replaces))
	for _, d := range requires {
		// A replacement of one version wins over one of all versions.
		best := -1
		for _, i := range byOld[d.Name] {
			switch replaces[i].oldVersion {
			case d.Version:
				best = i
			case "":
				if best < 0 {
					best = i
				}
			}
		}
		if best >= 0 {
			used[best] = true
			p.goReplaced(&d, replaces[best])
		}
		p.add(d)
	}
	for i, r := range replaces {
		if used[i] {
			continue
		}
		d := Dependency{Ecosystem: EcosystemGo, Name: r.old, Version: r.oldVersion, Scope: ScopeReplace}
		p.goReplaced(&d, r)
		p.add(d)
	}
}

func (p *parsing) goReplaced(d *Dependency, r goReplace) {
	d.Line = r.line
	if isPathSpec(r.new) {
		d.Spec = "=> " + r.new
		p.setPath(d, r.new)
		return
	}
	d.Spec = "=> " + strings.TrimSpace(r.new+" "+r.newVersion)
	if r.new != r.old {
		d.Replaces, d.Name = r.old, r.new
	}
	d.Version = r.newVersion
}

func parseGoMod(p *parsing) {
	var requires []Dependency
	var replaces []goReplace
	p.goDirectives(func(directive string, fields []string, comment string, line int) {
		switch directive {
		case "module":
			if len(fields) >= 1 {
				p.local(EcosystemGo, fields[0])
			}
		case "require":
			if len(fields) >= 2 && len(requires) < maxFileDependencies {
				requires = append(requires, Dependency{Ecosystem: EcosystemGo, Name: fields[0],
					Version: fields[1], Spec: fields[1], Line: line, Direct: !strings.Contains(comment, "indirect")})
			}
		case "replace":
			if r, ok := goReplacement(fields, line); ok && len(replaces) < maxFileDependencies {
				replaces = append(replaces, r)
			}
		}
	})
	p.goApply(requires, replaces)
}

// parseGoWork reads the replacements of a workspace and the folders it uses
// that are outside the repository.
func parseGoWork(p *parsing) {
	var replaces []goReplace
	p.goDirectives(func(directive string, fields []string, _ string, line int) {
		switch directive {
		case "use":
			if len(fields) < 1 {
				return
			}
			if _, outside := localPath(p.file, fields[0]); outside {
				d := Dependency{Ecosystem: EcosystemGo, Name: fields[0], Spec: fields[0], Line: line, Direct: true}
				p.setPath(&d, fields[0])
				p.add(d)
			}
		case "replace":
			if r, ok := goReplacement(fields, line); ok && len(replaces) < maxFileDependencies {
				replaces = append(replaces, r)
			}
		}
	})
	p.goApply(nil, replaces)
}
