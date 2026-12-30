package deps

import (
	"bytes"
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"log"
	"net/http"
	"net/url"
	"slices"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/rz4tix/secman/internal/redact"
)

const (
	lookupWorkers  = 8
	lookupAttempts = 3
	lookupTimeout  = 10 * time.Second
	maxLookups     = 5000 // packages per scan
	maxQueries     = 1000 // per OSV batch
	maxPages       = 5
	maxRecords     = 500
	maxResponse    = 10 << 20
	maxFailures    = 10 // in a row, before a service is left alone
	maxCached      = 100000
)

// Systems of deps.dev. It does not cover Composer.
var depsDevSystems = map[string]string{
	EcosystemNPM: "npm", EcosystemPip: "pypi", EcosystemGo: "go", EcosystemMaven: "maven",
	EcosystemNuGet: "nuget", EcosystemCargo: "cargo", EcosystemRubyGems: "rubygems",
}

var osvEcosystems = map[string]string{
	EcosystemNPM: "npm", EcosystemPip: "PyPI", EcosystemGo: "Go", EcosystemMaven: "Maven",
	EcosystemNuGet: "NuGet", EcosystemCargo: "crates.io", EcosystemRubyGems: "RubyGems",
	EcosystemComposer: "Packagist",
}

type cached[V any] struct {
	value   V
	expires time.Time
}

// Client looks packages up at deps.dev and OSV.
type Client struct {
	depsDev, osv string
	http         *http.Client
	backoff      time.Duration

	mu      sync.Mutex
	states  map[string]cached[string]
	records map[string]cached[*osvRecord]
}

// NewClient returns a client of the public services.
func NewClient() *Client {
	return NewClientAt("https://api.deps.dev", "https://api.osv.dev")
}

// NewClientAt returns a client of the services at the given addresses.
func NewClientAt(depsDevURL, osvURL string) *Client {
	return &Client{
		depsDev: strings.TrimSuffix(depsDevURL, "/"),
		osv:     strings.TrimSuffix(osvURL, "/"),
		http: &http.Client{
			Timeout:       lookupTimeout,
			CheckRedirect: func(*http.Request, []*http.Request) error { return http.ErrUseLastResponse },
		},
		backoff: 500 * time.Millisecond,
		states:  map[string]cached[string]{},
		records: map[string]cached[*osvRecord]{},
	}
}

// publicName reports whether a text can be the name of a registry package.
func publicName(name string) bool {
	return name != "" && len(name) <= 256 && !strings.Contains(name, "://") && !strings.Contains(name, "…") &&
		!strings.ContainsAny(name, " \t\r\n\\?#%[]{}<>\"'$") && !strings.HasPrefix(name, ".") &&
		!strings.HasPrefix(name, "/") && strings.LastIndexByte(name, '@') <= 0
}

// Google's Maven repository and the Gradle plugin portal are not covered by
// deps.dev, so that it does not know a package from them means nothing.
func outsideCentral(name string) bool {
	if strings.HasSuffix(name, ".gradle.plugin") {
		return true
	}
	for _, prefix := range []string{"androidx.", "com.android.", "com.google.android.", "com.google.firebase",
		"com.google.gms", "com.google.ar", "com.google.mlkit"} {
		if strings.HasPrefix(name, prefix) {
			return true
		}
	}
	return false
}

// lookupName is the form in which a package name is sent.
func lookupName(d *Dependency) string {
	switch d.Ecosystem {
	case EcosystemPip:
		return canonicalName(d.Ecosystem, d.Name)
	}
	return d.Name
}

// withheldNames are the packages whose names must not leave. A name that is
// private anywhere in the repository is private everywhere.
func withheldNames(dependencies []Dependency, private func(Dependency) bool) map[packageID]bool {
	withheld := map[packageID]bool{}
	for i := range dependencies {
		if private(dependencies[i]) {
			withheld[idOf(&dependencies[i])] = true
		}
	}
	return withheld
}

// PublicNames reports which package names may be sent to a public service:
// those that are listed, and private in none of their declarations.
func PublicNames(dependencies []Dependency, private func(Dependency) bool) func(ecosystem, name string) bool {
	withheld := withheldNames(dependencies, private)
	listed := map[packageID]bool{}
	for i := range dependencies {
		if d := &dependencies[i]; d.SourceType == SourceRegistry && publicName(d.Name) {
			listed[idOf(d)] = true
		}
	}
	return func(ecosystem, name string) bool {
		id := packageID{ecosystem, canonicalName(ecosystem, name)}
		return listed[id] && !withheld[id]
	}
}

// Check asks the public services about the dependencies whose names may be sent
// to them and records the answers. It returns what could not be checked.
func (c *Client) Check(ctx context.Context, dependencies []Dependency, private func(Dependency) bool) []string {
	withheld := withheldNames(dependencies, private)
	var eligible []int
	for i := range dependencies {
		d := &dependencies[i]
		if d.SourceType == SourceRegistry && !withheld[idOf(d)] && publicName(d.Name) {
			eligible = append(eligible, i)
		}
	}
	notes := c.checkExistence(ctx, dependencies, eligible)
	return append(notes, c.checkAdvisories(ctx, dependencies, eligible)...)
}

func (c *Client) checkExistence(ctx context.Context, dependencies []Dependency, eligible []int) []string {
	type target struct{ ecosystem, name string }
	wanted := map[target][]int{}
	var order []target
	for _, i := range eligible {
		d := &dependencies[i]
		if depsDevSystems[d.Ecosystem] == "" || (d.Ecosystem == EcosystemMaven && outsideCentral(d.Name)) {
			continue
		}
		t := target{d.Ecosystem, lookupName(d)}
		if d.Ecosystem == EcosystemNuGet {
			t.name = strings.ToLower(t.name)
		}
		if _, seen := wanted[t]; !seen {
			order = append(order, t)
		}
		wanted[t] = append(wanted[t], i)
	}

	states := make([]string, len(order))
	var failures atomic.Int32
	var wg sync.WaitGroup
	next := make(chan int)
	for range min(lookupWorkers, len(order)) {
		wg.Add(1)
		go func() {
			defer wg.Done()
			for i := range next {
				states[i] = c.exists(ctx, order[i].ecosystem, order[i].name, &failures)
			}
		}()
	}
	for i := range min(maxLookups, len(order)) {
		next <- i
	}
	close(next)
	wg.Wait()

	unknown, skipped := 0, 0
	for i, t := range order {
		state := states[i]
		switch {
		case state == "": // over the limit
			state = LookupUnknown
			skipped++
		case state == LookupUnknown:
			unknown++
		}
		for _, j := range wanted[t] {
			dependencies[j].Lookup = state
		}
	}
	var notes []string
	if unknown > 0 {
		notes = append(notes, fmt.Sprintf("%d package(s) could not be checked at deps.dev", unknown))
	}
	if skipped > 0 {
		notes = append(notes, fmt.Sprintf("%d package(s) over the lookup limit were not checked", skipped))
	}
	return notes
}

func (c *Client) exists(ctx context.Context, ecosystem, name string, failures *atomic.Int32) string {
	key := ecosystem + "\x00" + name
	c.mu.Lock()
	entry, ok := c.states[key]
	c.mu.Unlock()
	if ok && time.Now().Before(entry.expires) {
		return entry.value
	}
	if failures.Load() >= maxFailures || ctx.Err() != nil {
		return LookupUnknown
	}
	endpoint := c.depsDev + "/v3/systems/" + depsDevSystems[ecosystem] + "/packages/" + url.QueryEscape(name)
	status, err := c.request(ctx, http.MethodGet, endpoint, nil, nil)
	if err != nil {
		if failures.Add(1) == 1 {
			log.Printf("[DEPS] deps.dev lookup failed: %v", redact.Text(err.Error()))
		}
		return LookupUnknown
	}
	failures.Store(0)
	// Only "not found" means that the package does not exist.
	state, lifetime := LookupFound, 24*time.Hour
	if status == http.StatusNotFound {
		state, lifetime = LookupNotFound, time.Hour
	}
	c.mu.Lock()
	if len(c.states) >= maxCached {
		clear(c.states)
	}
	c.states[key] = cached[string]{state, time.Now().Add(lifetime)}
	c.mu.Unlock()
	return state
}

// request performs a call, trying again after a network error, 429 and 5xx. The
// status it returns is 200 or 404; a 200 body is decoded into into.
func (c *Client) request(ctx context.Context, method, endpoint string, body []byte, into any) (int, error) {
	var last error
	for attempt := range lookupAttempts {
		if attempt > 0 {
			select {
			case <-ctx.Done():
				return 0, ctx.Err()
			case <-time.After(c.backoff << (attempt - 1)):
			}
		}
		status, retry, err := c.once(ctx, method, endpoint, body, into)
		if !retry {
			return status, err
		}
		last = err
	}
	return 0, last
}

func (c *Client) once(ctx context.Context, method, endpoint string, body []byte, into any) (int, bool, error) {
	var reader io.Reader
	if body != nil {
		reader = bytes.NewReader(body)
	}
	req, err := http.NewRequestWithContext(ctx, method, endpoint, reader)
	if err != nil {
		return 0, false, err
	}
	req.Header.Set("User-Agent", "secman")
	if body != nil {
		req.Header.Set("Content-Type", "application/json")
	}
	resp, err := c.http.Do(req)
	if err != nil {
		return 0, ctx.Err() == nil, err
	}
	defer resp.Body.Close()
	switch {
	case resp.StatusCode == http.StatusOK:
		if into != nil {
			if err := json.NewDecoder(io.LimitReader(resp.Body, maxResponse)).Decode(into); err != nil {
				return 0, false, fmt.Errorf("unreadable answer: %w", err)
			}
		}
		return http.StatusOK, false, nil
	case resp.StatusCode == http.StatusNotFound:
		return http.StatusNotFound, false, nil
	}
	retry := resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode >= 500
	return 0, retry, fmt.Errorf("status %d", resp.StatusCode)
}

type osvName struct {
	Name      string `json:"name"`
	Ecosystem string `json:"ecosystem"`
}

type osvQuery struct {
	Package   osvName `json:"package"`
	Version   string  `json:"version,omitempty"`
	PageToken string  `json:"page_token,omitempty"`
}

type osvAnswer struct {
	Results []struct {
		Vulns []struct {
			ID string `json:"id"`
		} `json:"vulns"`
		NextPageToken string `json:"next_page_token"`
	} `json:"results"`
}

type osvRecord struct {
	Summary   string `json:"summary"`
	Withdrawn string `json:"withdrawn"`
	Affected  []struct {
		Package osvName `json:"package"`
		Ranges  []struct {
			Events []map[string]string `json:"events"`
		} `json:"ranges"`
	} `json:"affected"`
}

func (r *osvRecord) affectsEveryVersion(ecosystem, name string) bool {
	for _, affected := range r.Affected {
		if affected.Package.Ecosystem != osvEcosystems[ecosystem] ||
			canonicalName(ecosystem, affected.Package.Name) != canonicalName(ecosystem, name) {
			continue
		}
		for _, versions := range affected.Ranges {
			fromStart, ends := false, false
			for _, event := range versions.Events {
				fromStart = fromStart || event["introduced"] == "0"
				ends = ends || event["fixed"] != "" || event["last_affected"] != "" || event["limit"] != ""
			}
			if fromStart && !ends {
				return true
			}
		}
	}
	return false
}

type advisoryTarget struct{ ecosystem, name, version string }

// checkAdvisories asks OSV which packages are reported as malicious.
func (c *Client) checkAdvisories(ctx context.Context, dependencies []Dependency, eligible []int) []string {
	wanted := map[advisoryTarget][]int{}
	var order []advisoryTarget
	for _, i := range eligible {
		d := &dependencies[i]
		if osvEcosystems[d.Ecosystem] == "" {
			continue
		}
		t := advisoryTarget{d.Ecosystem, lookupName(d), d.Version}
		if d.Ecosystem == EcosystemGo {
			t.version = strings.TrimSuffix(strings.TrimPrefix(t.version, "v"), "+incompatible")
		}
		if _, seen := wanted[t]; !seen {
			order = append(order, t)
		}
		wanted[t] = append(wanted[t], i)
	}

	found := make([][]string, len(order))
	failed := make([]bool, len(order))
	for i := maxLookups; i < len(order); i++ {
		failed[i] = true
	}
	for start := 0; start < min(maxLookups, len(order)); start += maxQueries {
		c.queryBatch(ctx, order[:min(start+maxQueries, maxLookups, len(order))], start, found, failed)
	}

	var ids []string
	for _, matches := range found {
		ids = append(ids, matches...)
	}
	slices.Sort(ids)
	ids = slices.Compact(ids)
	records := map[string]*osvRecord{}
	unread := 0
	for i, id := range ids {
		if i >= maxRecords {
			unread += len(ids) - i
			break
		}
		record, err := c.record(ctx, id)
		if err != nil {
			unread++
			continue
		}
		records[id] = record
	}

	unchecked := 0
	for i, t := range order {
		if failed[i] {
			unchecked++
			for _, j := range wanted[t] {
				if dependencies[j].Lookup != LookupNotFound {
					dependencies[j].Lookup = LookupUnknown
				}
			}
			continue
		}
		var advisories []Advisory
		for _, id := range found[i] {
			record := records[id]
			if record != nil && record.Withdrawn != "" {
				continue
			}
			// OSV has compared the version if one was sent. A record that
			// cannot be read still counts.
			advisory := Advisory{ID: bounded(id, 64), Confirmed: t.version != ""}
			if record != nil {
				advisory.Summary = bounded(redact.Text(record.Summary), 200)
				if t.version == "" {
					advisory.Confirmed = record.affectsEveryVersion(t.ecosystem, t.name)
				}
			}
			advisories = append(advisories, advisory)
		}
		for _, j := range wanted[t] {
			dependencies[j].Advisories = advisories
			dependencies[j].checked = true
		}
	}
	var notes []string
	if unchecked > 0 {
		notes = append(notes, fmt.Sprintf("%d package version(s) could not be checked for advisories", unchecked))
	}
	if unread > 0 {
		notes = append(notes, fmt.Sprintf("%d advisory record(s) could not be read", unread))
	}
	return notes
}

// queryBatch asks about order[start:], keeping the IDs of malicious package
// reports.
func (c *Client) queryBatch(ctx context.Context, order []advisoryTarget, start int, found [][]string, failed []bool) {
	var pending []int
	for i := start; i < len(order); i++ {
		pending = append(pending, i)
	}
	tokens := map[int]string{}
	for page := 0; len(pending) > 0; page++ {
		queries := make([]osvQuery, len(pending))
		for n, i := range pending {
			t := order[i]
			queries[n] = osvQuery{Package: osvName{t.name, osvEcosystems[t.ecosystem]}, Version: t.version, PageToken: tokens[i]}
		}
		var answer osvAnswer
		body, err := json.Marshal(map[string]any{"queries": queries})
		if err == nil && page < maxPages {
			var status int
			status, err = c.request(ctx, http.MethodPost, c.osv+"/v1/querybatch", body, &answer)
			if err == nil && (status != http.StatusOK || len(answer.Results) != len(pending)) {
				err = errors.New("unexpected answer")
			}
		} else if err == nil {
			err = errors.New("too many pages of results")
		}
		if err != nil {
			log.Printf("[DEPS] OSV query failed: %v", redact.Text(err.Error()))
			for _, i := range pending {
				failed[i] = true
			}
			return
		}
		var more []int
		for n, result := range answer.Results {
			i := pending[n]
			for _, v := range result.Vulns {
				// Only reports of malicious packages matter here.
				if strings.HasPrefix(v.ID, "MAL-") && len(found[i]) < 20 {
					found[i] = append(found[i], v.ID)
				}
			}
			if result.NextPageToken != "" {
				tokens[i] = result.NextPageToken
				more = append(more, i)
			}
		}
		pending = more
	}
}

func (c *Client) record(ctx context.Context, id string) (*osvRecord, error) {
	c.mu.Lock()
	entry, ok := c.records[id]
	c.mu.Unlock()
	if ok && time.Now().Before(entry.expires) {
		return entry.value, nil
	}
	var record osvRecord
	status, err := c.request(ctx, http.MethodGet, c.osv+"/v1/vulns/"+url.PathEscape(id), nil, &record)
	if err != nil {
		return nil, err
	}
	if status != http.StatusOK {
		return nil, errors.New("advisory not found")
	}
	c.mu.Lock()
	if len(c.records) >= maxCached {
		clear(c.records)
	}
	c.records[id] = cached[*osvRecord]{&record, time.Now().Add(6 * time.Hour)}
	c.mu.Unlock()
	return &record, nil
}
