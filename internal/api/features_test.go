package api_test

import (
	"fmt"
	"net/http"
	"net/http/httptest"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/rz4tix/secman/internal/gitlab"
)

// seedProjects creates two projects without a worker, so that their scan jobs
// stay as written.
func seedProjects(h *harness) (one, two int) {
	h.t.Helper()
	h.exec("INSERT INTO gitlab_groups (gitlab_id, name, full_path, web_url) VALUES (1, 'g', 'g', 'https://gitlab.test/g')")
	for i, name := range []string{"one", "two"} {
		h.exec(`INSERT INTO gitlab_projects (gitlab_id, group_id, name, path_with_namespace, web_url)
			SELECT ?, id, ?, ?, ? FROM gitlab_groups`, i+1, name, "g/"+name, "https://gitlab.test/g/"+name)
	}
	return h.num("SELECT id FROM gitlab_projects WHERE name = 'one'"), h.num("SELECT id FROM gitlab_projects WHERE name = 'two'")
}

func addJob(h *harness, project int, branch, status string, minute int) {
	h.t.Helper()
	at := time.Date(2030, 1, 1, 12, minute, 0, 0, time.UTC)
	h.exec("INSERT INTO scan_jobs (project_id, branch, status, created_at, completed_at) VALUES (?, ?, ?, ?, ?)",
		project, branch, status, at, at)
}

func projectStatus(t *testing.T, c *client, id int) string {
	t.Helper()
	r := c.do("GET", fmt.Sprintf("/api/v1/projects/%d", id), nil)
	want(t, r, 200, "project")
	var p struct {
		Status string `json:"scan_status"`
	}
	r.into(t, &p)
	return p.Status
}

func TestProjectStatusAndCancel(t *testing.T) {
	h := newHarness(t)
	admin := h.admin()
	one, two := seedProjects(h)

	if got := projectStatus(t, admin, one); got != "never" {
		t.Errorf("never scanned: %q", got)
	}
	addJob(h, one, "main", "completed", 1)
	addJob(h, one, "main", "pending", 2)
	addJob(h, two, "main", "scanning", 2)
	if got := projectStatus(t, admin, one); got != "pending" {
		t.Errorf("queued: %q", got)
	}

	// Cancelling one project leaves the other's scan alone.
	want(t, admin.do("POST", fmt.Sprintf("/api/v1/projects/%d/cancel", one), nil), 200, "cancel")
	if got := projectStatus(t, admin, one); got != "cancelled" {
		t.Errorf("after cancel: %q", got)
	}
	if got := projectStatus(t, admin, two); got != "scanning" {
		t.Errorf("other project: %q", got)
	}
	want(t, admin.do("POST", fmt.Sprintf("/api/v1/projects/%d/cancel", one), nil), 409, "cancel with nothing running")
	want(t, admin.do("POST", "/api/v1/projects/999/cancel", nil), 404, "cancel unknown project")

	// A branch that failed is not hidden by one that passed in the same run.
	addJob(h, one, "main", "failed", 3)
	addJob(h, one, "dev", "completed", 3)
	if got := projectStatus(t, admin, one); got != "failed" {
		t.Errorf("one branch failed: %q", got)
	}
	addJob(h, one, "main", "completed", 4)
	if got := projectStatus(t, admin, one); got != "completed" {
		t.Errorf("fixed by a later run: %q", got)
	}

	// Scan history can be read per project.
	var page struct {
		Total int `json:"total"`
	}
	r := admin.do("GET", fmt.Sprintf("/api/v1/scan-jobs?project_id=%d", two), nil)
	want(t, r, 200, "history")
	r.into(t, &page)
	if page.Total != 1 {
		t.Errorf("jobs of project two: %d", page.Total)
	}
	want(t, admin.do("GET", "/api/v1/scan-jobs?project_id=x", nil), 400, "bad project_id")
}

func TestFindingOrderFiltersAndStats(t *testing.T) {
	h := newHarness(t)
	admin := h.admin()
	one, two := seedProjects(h)
	for _, f := range []struct {
		project               int
		severity, title, file string
	}{
		{one, "low", "low one", "a.py"}, {one, "critical", "critical one", "b.py"},
		{one, "medium", "medium 100%", "c.py"}, {two, "high", "high two", "d_e.py"},
	} {
		h.exec("INSERT INTO findings (project_id, type, severity, title, file_path, branch) VALUES (?, 'hardcoded_secret', ?, ?, ?, 'main')",
			f.project, f.severity, f.title, f.file)
	}

	titles := func(query string) string {
		t.Helper()
		r := admin.do("GET", "/api/v1/findings?"+query, nil)
		want(t, r, 200, "findings "+query)
		var page struct {
			Items []struct {
				Title string `json:"title"`
				URL   string `json:"project_web_url"`
			} `json:"items"`
		}
		r.into(t, &page)
		var out []string
		for _, f := range page.Items {
			if !strings.HasPrefix(f.URL, "https://gitlab.test/") {
				t.Errorf("no link for %q", f.Title)
			}
			out = append(out, f.Title)
		}
		return strings.Join(out, ", ")
	}
	for query, expect := range map[string]string{
		"":                                      "critical one, high two, medium 100%, low one",
		"severity=high":                         "high two",
		"q=CRITICAL":                            "critical one",
		"q=100%25":                              "medium 100%",
		"q=%25":                                 "medium 100%", // a percent sign, not "anything"
		"q=d_e":                                 "high two",
		"q=_":                                   "high two",
		"q=%5C":                                 "", // a backslash
		"status=resolved":                       "",
		"branch=main&q=one":                     "critical one, medium 100%, low one", // the project is "one"
		fmt.Sprintf("q=two&project_id=%d", one): "",
	} {
		if got := titles(query); got != expect {
			t.Errorf("?%s: %q, want %q", query, got, expect)
		}
	}

	h.exec("INSERT INTO scan_jobs (project_id, status) VALUES (?, 'completed')", one)
	h.exec(`INSERT INTO dependency_records (project_id, scan_job_id, branch, fingerprint, ecosystem, name, source_type,
			file_path, severity, severity_rank, category)
		SELECT ?, id, 'main', name, 'npm', name, 'registry', 'package.json', severity, severity_rank, category FROM scan_jobs,
		(SELECT 'low-one' AS name, 'low' AS severity, 1 AS severity_rank, 'unknown' AS category
		 UNION ALL SELECT 'bad-one', 'critical', 4, 'malicious'
		 UNION ALL SELECT 'mid-one', 'medium', 2, 'direct_source'
		 UNION ALL SELECT 'fine-one', 'info', 0, 'official') AS d`, one)

	r := admin.do("GET", "/api/v1/dependencies", nil)
	want(t, r, 200, "dependencies")
	var deps struct {
		Items []struct {
			Name string `json:"name"`
		} `json:"dependencies"`
	}
	r.into(t, &deps)
	var names []string
	for _, d := range deps.Items {
		names = append(names, d.Name)
	}
	if !slices.Equal(names, []string{"bad-one", "mid-one", "low-one", "fine-one"}) {
		t.Errorf("dependencies by risk: %v", names)
	}

	r = admin.do("GET", "/api/v1/stats", nil)
	want(t, r, 200, "stats")
	var stats struct {
		Dependencies int            `json:"total_dependencies"`
		Malicious    int            `json:"malicious_dependencies"`
		BySeverity   map[string]int `json:"open_findings_by_severity"`
	}
	r.into(t, &stats)
	if stats.Dependencies != 3 || stats.Malicious != 1 || stats.BySeverity["critical"] != 1 || stats.BySeverity["low"] != 1 {
		t.Errorf("stats: %s", r.raw)
	}
}

// A GitLab failure during sync must not hide projects as empty.
func TestSyncKeepsProjectsWhenGitLabFails(t *testing.T) {
	s := newScanHarness(t, testRepository())
	listed := func() int { return s.num("SELECT COUNT(*) FROM gitlab_projects WHERE is_empty = FALSE") }

	s.gitlab.mu.Lock()
	s.gitlab.brokenOn = "/api/v4/projects/101/repository/tree"
	s.gitlab.mu.Unlock()
	want(t, s.admin.do("POST", "/api/v1/projects/sync", nil), 200, "sync")
	if listed() != 1 {
		t.Errorf("a failing GitLab hid the project")
	}
}

func TestConnectionLimits(t *testing.T) {
	gitlab.SetAllowLoopback(true)
	t.Cleanup(func() { gitlab.SetAllowLoopback(false) })
	h := newHarness(t)
	admin := h.admin()
	connection := map[string]any{"name": "c", "url": "https://gitlab.test", "token": "t"}
	for field, value := range map[string]int{"page_size": 0, "max_retries": 11} {
		connection[field] = value
		want(t, admin.do("POST", "/api/v1/gitlab-connections", connection), 400, field)
		delete(connection, field)
	}
	connection["max_retries"] = 0
	r := admin.do("POST", "/api/v1/gitlab-connections", connection)
	want(t, r, 201, "no retries")
	if got := h.num("SELECT max_retries FROM gitlab_connections"); got != 0 {
		t.Errorf("max_retries stored as %d", got)
	}
	want(t, admin.do("POST", "/api/v1/llm-providers",
		map[string]any{"name": "l", "endpoint": "https://llm.test", "timeout": 0}), 400, "timeout")
}

// The LLM endpoint works with and without the version in it.
func TestLLMEndpointForms(t *testing.T) {
	var asked []string
	llm := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		asked = append(asked, r.URL.Path)
		w.Write([]byte(`{"choices":[{"message":{"content":"ok"}}]}`))
	}))
	defer llm.Close()

	h := newHarness(t)
	admin := h.admin()
	one, _ := seedProjects(h)
	for i, suffix := range []string{"", "/", "/v1", "/v1/", "/v1/chat/completions", "/v1beta/openai"} {
		h.exec("DELETE FROM llm_providers")
		want(t, admin.do("POST", "/api/v1/llm-providers",
			map[string]any{"name": fmt.Sprint(i), "endpoint": llm.URL + suffix, "enabled": true}), 201, "create")
		want(t, admin.do("POST", fmt.Sprintf("/api/v1/projects/%d/llm-summary", one), nil), 200, "summary "+suffix)
	}
	expect := []string{
		"/v1/chat/completions", "/v1/chat/completions", "/v1/chat/completions", "/v1/chat/completions",
		"/v1/chat/completions", "/v1beta/openai/chat/completions",
	}
	if !slices.Equal(asked, expect) {
		t.Errorf("asked %v", asked)
	}
}

func TestExternalSources(t *testing.T) {
	s := newScanHarness(t, map[string]string{
		"go.mod":                      "module m\nrequire github.com/o/dep v1.0.0\n",
		"ci/Dockerfile":               "FROM registry.corp.test/base:1\n",
		"web/.npmrc":                  "registry=https://=cmd.test/\n",
		"node_modules/x/package.json": `{"dependencies":{"a":"github:o/a"}}`,
		"README.md":                   "https://elsewhere.test/",
	})
	admin := s.admin
	base := "/api/v1/external-source"
	scanURL := fmt.Sprintf("%s/projects/%d/scan", base, s.projectID)

	scan := func() {
		t.Helper()
		r := admin.do("POST", scanURL, nil)
		want(t, r, 201, "trigger")
		var d struct {
			ID int `json:"scan_job_id"`
		}
		r.into(t, &d)
		for deadline := time.Now().Add(30 * time.Second); time.Now().Before(deadline); time.Sleep(20 * time.Millisecond) {
			switch status := s.str("SELECT status FROM scan_jobs WHERE id = ?", d.ID); status {
			case "pending", "scanning":
			case "completed":
				return
			default:
				t.Fatalf("job %s: %s", status, s.str("SELECT error_message FROM scan_jobs WHERE id = ?", d.ID))
			}
		}
		t.Fatal("scan did not finish")
	}
	sources := func(c *client) []string {
		t.Helper()
		r := c.do("GET", base+"/findings?per_page=100", nil)
		want(t, r, 200, "findings")
		var page struct {
			Items []struct {
				File   string `json:"file_path"`
				Source string `json:"source_url"`
				Risk   string `json:"risk_level"`
			} `json:"items"`
		}
		r.into(t, &page)
		var out []string
		for _, f := range page.Items {
			out = append(out, f.Risk+" "+f.File+" "+f.Source)
		}
		return out
	}

	scan()
	expect := []string{
		"high go.mod github.com/o/dep",
		"medium ci/Dockerfile registry.corp.test/base:1",
		"medium web/.npmrc https://=cmd.test/",
	}
	if got := sources(admin); !slices.Equal(got, expect) {
		t.Errorf("sources: %q", got)
	}
	// An external source scan says nothing about the security scan.
	if got := projectStatus(t, admin, s.projectID); got != "never" {
		t.Errorf("project status after an external source scan: %q", got)
	}

	// A host put on the allowlist is no longer reported, and can be removed again.
	r := admin.do("POST", base+"/allowlist", map[string]string{"host": "HTTPS://Registry.Corp.test:443/x", "label": "l"})
	want(t, r, 201, "allow")
	var entry struct {
		ID   int    `json:"id"`
		Host string `json:"host"`
	}
	r.into(t, &entry)
	if entry.Host != "registry.corp.test" {
		t.Errorf("host stored as %q", entry.Host)
	}
	want(t, admin.do("POST", base+"/allowlist", map[string]string{"host": "registry.corp.test"}), 409, "duplicate")
	for _, host := range []string{"", "com", "a b.test", "*.test"} {
		want(t, admin.do("POST", base+"/allowlist", map[string]string{"host": host}), 400, "host "+host)
	}
	scan()
	if got := sources(admin); !slices.Equal(got, []string{expect[0], expect[2]}) {
		t.Errorf("after allowing the registry: %q", got)
	}
	want(t, admin.do("DELETE", fmt.Sprintf("%s/allowlist/%d", base, entry.ID), nil), 200, "remove")
	want(t, admin.do("DELETE", fmt.Sprintf("%s/allowlist/%d", base, entry.ID), nil), 404, "remove again")

	// A spreadsheet must not take a value from a repository for a formula.
	s.exec("UPDATE external_source_findings SET owner = '=1+1' WHERE source_type = 'registry'")
	r = admin.do("GET", base+"/export", nil)
	if r.status != 200 || !strings.HasPrefix(r.header.Get("Content-Type"), "text/csv") || !strings.Contains(r.raw, ",'=1+1,") {
		t.Errorf("export: %d %s", r.status, r.raw)
	}

	// A user sees the sources of assigned projects only.
	userID := s.createUser(admin, "user1", "user")
	user := s.signIn("user1", "user1-password")
	if got := sources(user); len(got) != 0 {
		t.Errorf("unassigned user sees %q", got)
	}
	if r := user.do("GET", base+"/export", nil); strings.Contains(r.raw, "github.com") {
		t.Errorf("unassigned user exports %s", r.raw)
	}
	project := fmt.Sprintf("%s/projects/%d/findings", base, s.projectID)
	want(t, user.do("GET", project, nil), 404, "project not assigned")
	want(t, admin.do("PUT", fmt.Sprintf("/api/v1/admin/users/%d/projects", userID),
		map[string]any{"project_ids": []int{s.projectID}}), 200, "assign")
	want(t, user.do("GET", project, nil), 200, "project assigned")
	want(t, user.do("POST", scanURL, nil), 403, "user starts a scan")
}
