package deps

import (
	"context"
	"encoding/json"
	"io"
	"net/http"
	"net/http/httptest"
	"strings"
	"sync"
	"testing"
	"time"
)

type queries struct {
	Queries []osvQuery `json:"queries"`
}

// fakeIndex stands in for deps.dev and OSV and records what it was sent.
func fakeIndex(t *testing.T) (*Client, func() string) {
	t.Helper()
	var mu sync.Mutex
	var sent []string
	server := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		mu.Lock()
		sent = append(sent, r.URL.EscapedPath()+" "+string(body))
		mu.Unlock()
		switch {
		case r.URL.Path == "/v1/querybatch":
			var request queries
			json.Unmarshal(body, &request)
			results := make([]map[string]any, len(request.Queries))
			for i, q := range request.Queries {
				results[i] = map[string]any{}
				switch q.Package.Name {
				case "evil":
					results[i]["vulns"] = []map[string]string{{"id": "MAL-2024-1"}, {"id": "GHSA-aaaa"}}
				case "recalled":
					results[i]["vulns"] = []map[string]string{{"id": "MAL-2024-2"}}
				}
			}
			json.NewEncoder(w).Encode(map[string]any{"results": results})
		case r.URL.Path == "/v1/vulns/MAL-2024-1":
			w.Write([]byte(`{"summary":"steals tokens"}`))
		case r.URL.Path == "/v1/vulns/MAL-2024-2":
			w.Write([]byte(`{"withdrawn":"2024-01-01T00:00:00Z"}`))
		case strings.HasSuffix(r.URL.Path, "/missing"):
			http.NotFound(w, r)
		case strings.HasSuffix(r.URL.Path, "/busy"):
			w.WriteHeader(http.StatusTooManyRequests)
		case strings.HasSuffix(r.URL.Path, "/broken"):
			w.WriteHeader(http.StatusInternalServerError)
		default:
			w.Write([]byte("{}"))
		}
	}))
	t.Cleanup(server.Close)
	client := NewClientAt(server.URL, server.URL)
	client.backoff = time.Millisecond
	return client, func() string {
		mu.Lock()
		defer mu.Unlock()
		return strings.Join(sent, "\n")
	}
}

func TestLookupAnswers(t *testing.T) {
	client, _ := fakeIndex(t)
	var found []Dependency
	for _, name := range []string{"fine", "missing", "busy", "broken", "evil", "recalled"} {
		found = append(found, registryDependency(name))
	}
	notes := client.Check(context.Background(), found, (&Policy{}).Private)

	for name, state := range map[string]string{
		"fine": LookupFound, "missing": LookupNotFound, "busy": LookupUnknown, "broken": LookupUnknown,
	} {
		if got := find(t, found, name).Lookup; got != state {
			t.Errorf("%s: %q, want %q", name, got, state)
		}
	}
	if len(notes) == 0 {
		t.Error("failed lookups are not reported")
	}
	evil := find(t, found, "evil").Advisories
	if len(evil) != 1 || evil[0].ID != "MAL-2024-1" || !evil[0].Confirmed || evil[0].Summary != "steals tokens" {
		t.Errorf("advisories %+v", evil)
	}
	if got := find(t, found, "recalled").Advisories; len(got) != 0 {
		t.Errorf("a withdrawn report counts: %+v", got)
	}
}

func TestPrivateNamesAreNeverSent(t *testing.T) {
	client, sent := fakeIndex(t)
	var results []Result
	for file, content := range map[string]string{
		"package.json": `{"name":"own-app","dependencies":{"express":"4.18.2","@myorg/secret-a":"1.0.0","own-app":"1.0.0",
			"secret-b":"git+ssh://git@example.com/x.git","secret-c":"file:./c","secret-d":"workspace:*","secret-e":"1.0.0"}}`,
		"web/package.json": `{"dependencies":{"secret-e":"github:o/e"}}`,
		"svc/package.json": `{"dependencies":{"secret-f":"1.0.0","@hidden/secret-g":"1.0.0"}}`,
		"svc/.npmrc":       "registry=https://npm.corp.example/\n",
		".yarnrc.yml":      "npmScopes:\n  hidden:\n    npmRegistryServer: https://npm.corp.example\n",
		"requirements.txt": "acme-secret-h==1.0\nrequests==2.31.0\n",
		"go.mod": "require (\n\tgitlab.example.com/team/secret-i v1.0.0\n\tgit.corp.local/secret-j v1.0.0\n" +
			"\tgithub.com/pkg/errors v0.9.1\n)\n",
	} {
		results = append(results, Parse(file, []byte(content)))
	}
	policy := &Policy{
		Now:          time.Now(),
		Internal:     []Pattern{{Pattern: "@myorg/*"}, {Ecosystem: EcosystemPip, Pattern: "acme_*"}},
		PrivateHosts: []string{"gitlab.example.com"},
	}
	client.Check(context.Background(), Resolve(results), policy.Private)

	requests := sent()
	for _, private := range []string{"secret", "own-app"} {
		if strings.Contains(requests, private) {
			t.Errorf("%q was sent:\n%s", private, requests)
		}
	}
	for _, public := range []string{"express", "requests", "github.com%2Fpkg%2Ferrors"} {
		if !strings.Contains(requests, public) {
			t.Errorf("%q was not looked up:\n%s", public, requests)
		}
	}
}
