package scanner

import (
	"bytes"
	"context"
	"encoding/json"
	"fmt"
	"io"
	"net/http"
	"strings"
	"sync"
	"time"
)

// Limits on what one scan asks of OSV.
const (
	osvBatchSize   = 1000
	osvMaxDetails  = 1000
	osvMaxResponse = 20 << 20
)

var osvEcosystems = map[string]string{"npm": "npm", "go": "Go", "pip": "PyPI", "rubygems": "RubyGems"}

// osvClient looks up advisories in the OSV database (https://osv.dev). It sends
// package names and versions to that service.
type osvClient struct {
	baseURL string
	http    *http.Client

	mu      sync.Mutex
	details map[string]osvRecord
}

func newOSVClient(baseURL string) *osvClient {
	return &osvClient{
		baseURL: baseURL,
		http:    &http.Client{Timeout: 30 * time.Second},
		details: map[string]osvRecord{},
	}
}

type osvPackage struct {
	Name      string `json:"name"`
	Ecosystem string `json:"ecosystem"`
}

type osvQuery struct {
	Package osvPackage `json:"package"`
	Version string     `json:"version"`
}

type osvRecord struct {
	ID               string   `json:"id"`
	Summary          string   `json:"summary"`
	Aliases          []string `json:"aliases"`
	DatabaseSpecific struct {
		Severity string `json:"severity"`
	} `json:"database_specific"`
	Affected []struct {
		Package osvPackage `json:"package"`
		Ranges  []struct {
			Events []struct {
				Fixed string `json:"fixed"`
			} `json:"events"`
		} `json:"ranges"`
	} `json:"affected"`
}

func (c *osvClient) call(ctx context.Context, method, endpoint string, body, out any) error {
	var reader io.Reader
	if body != nil {
		data, err := json.Marshal(body)
		if err != nil {
			return err
		}
		reader = bytes.NewReader(data)
	}
	req, err := http.NewRequestWithContext(ctx, method, c.baseURL+endpoint, reader)
	if err != nil {
		return err
	}
	req.Header.Set("Content-Type", "application/json")
	req.Header.Set("User-Agent", "SecMan/1.0")
	resp, err := c.http.Do(req)
	if err != nil {
		return err
	}
	defer resp.Body.Close()
	if resp.StatusCode != http.StatusOK {
		return fmt.Errorf("OSV returned status %d", resp.StatusCode)
	}
	return json.NewDecoder(io.LimitReader(resp.Body, osvMaxResponse)).Decode(out)
}

func (c *osvClient) record(ctx context.Context, id string) (osvRecord, error) {
	c.mu.Lock()
	record, ok := c.details[id]
	c.mu.Unlock()
	if ok {
		return record, nil
	}
	if strings.ContainsAny(id, "/?#") {
		return record, fmt.Errorf("unexpected advisory id")
	}
	if err := c.call(ctx, http.MethodGet, "/v1/vulns/"+id, nil, &record); err != nil {
		return record, err
	}
	c.mu.Lock()
	c.details[id] = record
	c.mu.Unlock()
	return record, nil
}

// lookup returns the advisories for each package, in the same order.
func (c *osvClient) lookup(ctx context.Context, packages []packageRef) ([][]vulnerability, error) {
	results := make([][]vulnerability, len(packages))
	fetched := map[string]bool{}
	for start := 0; start < len(packages); start += osvBatchSize {
		batch := packages[start:min(start+osvBatchSize, len(packages))]
		request := struct {
			Queries []osvQuery `json:"queries"`
		}{}
		for _, p := range batch {
			request.Queries = append(request.Queries, osvQuery{
				Package: osvPackage{Name: p.Name, Ecosystem: osvEcosystems[p.Ecosystem]},
				Version: p.Version,
			})
		}
		var response struct {
			Results []struct {
				Vulns []struct {
					ID string `json:"id"`
				} `json:"vulns"`
			} `json:"results"`
		}
		if err := c.call(ctx, http.MethodPost, "/v1/querybatch", request, &response); err != nil {
			return nil, err
		}
		if len(response.Results) != len(batch) {
			return nil, fmt.Errorf("OSV returned %d results for %d queries", len(response.Results), len(batch))
		}

		for i, result := range response.Results {
			seen := map[string]bool{}
			for _, v := range result.Vulns {
				fetched[v.ID] = true
				if len(fetched) > osvMaxDetails {
					return nil, fmt.Errorf("more than %d advisories", osvMaxDetails)
				}
				record, err := c.record(ctx, v.ID)
				if err != nil {
					return nil, err
				}
				// Several databases describe the same CVE.
				found := toVulnerability(record, batch[i])
				if !seen[found.ID] {
					seen[found.ID] = true
					results[start+i] = append(results[start+i], found)
				}
			}
		}
	}
	return results, nil
}

func toVulnerability(record osvRecord, p packageRef) vulnerability {
	v := vulnerability{ID: record.ID, Summary: record.Summary, Severity: "medium"}
	for _, alias := range record.Aliases {
		if strings.HasPrefix(alias, "CVE-") {
			v.ID = alias
			break
		}
	}
	if v.Summary == "" {
		v.Summary = "Known vulnerability in " + p.Name
	}
	switch strings.ToUpper(record.DatabaseSpecific.Severity) {
	case "CRITICAL":
		v.Severity = "critical"
	case "HIGH":
		v.Severity = "high"
	case "LOW":
		v.Severity = "low"
	}
	// The smallest fixed version above the one in use.
	for _, affected := range record.Affected {
		if !strings.EqualFold(affected.Package.Name, p.Name) {
			continue
		}
		for _, r := range affected.Ranges {
			for _, event := range r.Events {
				if event.Fixed != "" && compareVersions(event.Fixed, p.Version) > 0 &&
					(v.Fixed == "" || compareVersions(event.Fixed, v.Fixed) < 0) {
					v.Fixed = event.Fixed
				}
			}
		}
	}
	return v
}
