// Dependency analysis through the real router, worker and database, against a
// fake GitLab. Nothing is looked up outside: the scanner has no lookups here.
package api_test

import (
	"fmt"
	"slices"
	"strings"
	"testing"
)

type listedDependency struct {
	ID       int64  `json:"id"`
	Name     string `json:"name"`
	FilePath string `json:"file_path"`
	Line     int    `json:"line_number"`
	Severity string `json:"severity"`
	Category string `json:"category"`
}

func (s *scanHarness) dependencies() []listedDependency {
	s.t.Helper()
	r := s.admin.do("GET", "/api/v1/dependencies?per_page=100", nil)
	want(s.t, r, 200, "dependencies")
	var page struct {
		Dependencies []listedDependency `json:"dependencies"`
	}
	r.into(s.t, &page)
	return page.Dependencies
}

func (s *scanHarness) dependency(name string) listedDependency {
	s.t.Helper()
	found := s.dependencies()
	i := slices.IndexFunc(found, func(d listedDependency) bool { return d.Name == name })
	if i < 0 {
		s.t.Fatalf("%s is not listed: %+v", name, found)
	}
	return found[i]
}

func (s *scanHarness) dependencyNames() []string {
	s.t.Helper()
	var names []string
	for _, d := range s.dependencies() {
		names = append(names, d.Name)
	}
	slices.Sort(names)
	return names
}

func (s *scanHarness) projectStatus() string {
	s.t.Helper()
	r := s.admin.do("GET", fmt.Sprintf("/api/v1/projects/%d", s.projectID), nil)
	want(s.t, r, 200, "project")
	var p struct {
		Status string `json:"scan_status"`
	}
	r.into(s.t, &p)
	return p.Status
}

func TestEmptyRepositoryIsSkipped(t *testing.T) {
	s := newScanHarness(t, testRepository())
	s.gitlab.mu.Lock()
	s.gitlab.empty = true
	s.gitlab.mu.Unlock()

	if status, message := s.scan(); status != "skipped" {
		t.Fatalf("scan %s: %q", status, message)
	}
	if got := s.projectStatus(); got != "skipped_empty" {
		t.Errorf("project status %q", got)
	}
	if found := s.dependencies(); len(found) != 0 {
		t.Errorf("dependencies of an empty repository: %+v", found)
	}
}

func TestRepositoryWithoutManifests(t *testing.T) {
	s := newScanHarness(t, map[string]string{"main.c": "int main(void) { return 0; }\n"})
	status, message := s.scan()
	if status != "completed" || !strings.Contains(message, "No supported manifest") {
		t.Fatalf("scan %s: %q", status, message)
	}
	if got := s.projectStatus(); got != "no_manifests" {
		t.Errorf("project status %q", got)
	}
}

// Folders at any depth are read, over several pages of the tree, and scanning
// again updates what was found instead of adding it twice.
func TestNestedFoldersPaginationAndRescan(t *testing.T) {
	const requirements = "services/web/deeper/requirements.txt"
	s := newScanHarness(t, map[string]string{
		"a.txt":                         "a\n",
		"b.txt":                         "b\n",
		"c.txt":                         "c\n",
		"services/api/package.json":     `{"dependencies":{"deep":"git+https://git.example.com/o/deep.git"}}`,
		requirements:                    "requests==2.31.0\n",
		"node_modules/dep/package.json": `{"dependencies":{"vendored":"1.0.0"}}`,
		"z/go.mod":                      "module z\n\nrequire golang.org/x/text v0.3.0\n",
	})
	if status, message := s.scan(); status != "completed" {
		t.Fatalf("scan %s: %q", status, message)
	}
	if got := s.dependencyNames(); !slices.Equal(got, []string{"deep", "golang.org/x/text", "requests"}) {
		t.Fatalf("dependencies %v", got)
	}
	if d := s.dependency("requests"); d.FilePath != requirements || d.Line != 1 {
		t.Errorf("where requests is declared: %+v", d)
	}

	first := s.dependency("deep").ID
	s.scan()
	if n := s.num("SELECT COUNT(*) FROM dependency_records"); n != 3 {
		t.Errorf("%d records after a rescan", n)
	}
	if again := s.dependency("deep").ID; again != first {
		t.Errorf("the record was replaced: %d, then %d", first, again)
	}

	s.gitlab.set(requirements, "flask==3.0.0\n")
	s.scan()
	if got := s.dependencyNames(); !slices.Equal(got, []string{"deep", "flask", "golang.org/x/text"}) {
		t.Errorf("after a change: %v", got)
	}
}

// Rules apply to what is stored as soon as they change, without a new scan.
func TestPolicyDecidesStoredDependencies(t *testing.T) {
	s := newScanHarness(t, map[string]string{
		"package.json": `{"dependencies":{"@myorg/lib":"1.0.0","tool":"git+https://git.example.com/o/tool.git#v1"}}`,
	})
	s.scan()
	is := func(name, category, severity string) {
		t.Helper()
		if d := s.dependency(name); d.Category != category || d.Severity != severity {
			t.Errorf("%s: %s %s, want %s %s", name, d.Severity, d.Category, severity, category)
		}
	}
	add := func(path string, body map[string]any) int64 {
		t.Helper()
		r := s.admin.do("POST", "/api/v1/policy/"+path, body)
		want(t, r, 201, path)
		var created struct {
			ID int64 `json:"id"`
		}
		r.into(t, &created)
		return created.ID
	}
	is("tool", "direct_source", "high") // a tag can move
	is("@myorg/lib", "official", "info")

	add("internal-packages", map[string]any{"pattern": "@myorg/*"})
	is("@myorg/lib", "dependency_confusion", "critical")

	add("rules", map[string]any{"action": "allow", "match_type": "git_owner", "value": "git.example.com/o", "reason": "our mirror"})
	is("tool", "approved", "low")

	deny := add("rules", map[string]any{"action": "deny", "match_type": "package_exact", "value": "tool", "reason": "replaced"})
	is("tool", "denied", "critical")
	want(t, s.admin.do("DELETE", fmt.Sprintf("/api/v1/policy/rules/%d", deny), nil), 200, "delete the rule")
	is("tool", "approved", "low")

	for _, invalid := range []map[string]any{
		{"action": "allow", "match_type": "registry_host", "value": "https://host/path", "reason": "not a host"},
		{"action": "allow", "match_type": "package_exact", "value": "x"}, // no reason
		{"action": "permit", "match_type": "package_exact", "value": "x", "reason": "r"},
		{"action": "allow", "match_type": "package_exact", "value": "x", "reason": "r", "expires_at": "2000-01-01T00:00:00Z"},
		{"action": "allow", "match_type": "package_exact", "value": "x", "reason": "r", "project_id": 424242},
	} {
		want(t, s.admin.do("POST", "/api/v1/policy/rules", invalid), 400, fmt.Sprint(invalid))
	}
	want(t, s.admin.do("PUT", "/api/v1/policy/mode", map[string]any{"mode": "loose"}), 400, "unknown mode")

	r := s.admin.do("GET", "/api/v1/policy/audit", nil)
	want(t, r, 200, "audit log")
	var entries []any
	r.into(t, &entries)
	if len(entries) != 4 {
		t.Errorf("%d audit entries for 4 changes: %s", len(entries), r.raw)
	}
}

// Names come from repository files, and a spreadsheet would run some of them.
func TestDependencyExport(t *testing.T) {
	s := newScanHarness(t, map[string]string{"package.json": `{"dependencies":{"=cmd|x":"1.0.0"}}`})
	s.scan()

	r := s.admin.do("GET", "/api/v1/dependencies/export?format=csv", nil)
	want(t, r, 200, "CSV")
	if !strings.HasPrefix(r.header.Get("Content-Disposition"), "attachment") {
		t.Errorf("not offered as a file: %v", r.header)
	}
	if !strings.Contains(r.raw, "'=cmd|x") || strings.Contains(r.raw, ",=cmd") {
		t.Errorf("a formula is not defused: %s", r.raw)
	}

	r = s.admin.do("GET", "/api/v1/dependencies/export?format=json", nil)
	want(t, r, 200, "JSON")
	if !strings.HasPrefix(r.raw, "[") || !strings.Contains(r.raw, `"=cmd|x"`) {
		t.Errorf("JSON export: %s", r.raw)
	}
	want(t, s.admin.do("GET", "/api/v1/dependencies/export?format=xml", nil), 400, "unknown format")
}
