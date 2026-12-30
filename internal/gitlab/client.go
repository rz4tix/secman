package gitlab

import (
	"context"
	"crypto/tls"
	"database/sql"
	"encoding/base64"
	"encoding/json"
	"errors"
	"fmt"
	"io"
	"net/http"
	"net/url"
	"regexp"
	"strconv"
	"strings"
	"sync/atomic"
	"time"

	"github.com/rz4tix/secman/internal/database"
	"github.com/rz4tix/secman/internal/netguard"
)

// Response size limits. GitLab is configured by an admin, but what it returns
// includes files that anyone with commit access controls.
const (
	maxAPIResponse = 20 << 20
	// MaxFileSize is the largest repository file that is read.
	MaxFileSize = 5 << 20
)

var (
	// ErrNotConfigured means no GitLab connection has been saved.
	ErrNotConfigured = errors.New("no GitLab connection configured — add one via Settings → GitLab Connections")
	// ErrTooLarge means a response exceeded its size limit.
	ErrTooLarge = errors.New("response is larger than the allowed size")
	// ErrNotFound means GitLab has nothing at the requested address.
	ErrNotFound = errors.New("not found in GitLab")
)

// MaxRetries is the most often a failed request can be set to be repeated. The
// wait doubles each time.
const MaxRetries = 10

var allowLoopback atomic.Bool

// SetAllowLoopback permits connections to a GitLab running on this host.
func SetAllowLoopback(allow bool) { allowLoopback.Store(allow) }

// Client is a GitLab API client.
type Client struct {
	baseURL    string
	token      string
	httpClient *http.Client
	pageSize   int
	maxRetries int
	ctx        context.Context
	invalid    error // set when the base URL is unusable
}

// Group represents a GitLab group returned by the API.
type Group struct {
	ID       int    `json:"id"`
	Name     string `json:"name"`
	FullPath string `json:"full_path"`
	WebURL   string `json:"web_url"`
}

// Project represents a GitLab project returned by the API.
type Project struct {
	ID                int    `json:"id"`
	Name              string `json:"name"`
	PathWithNamespace string `json:"path_with_namespace"`
	WebURL            string `json:"web_url"`
	DefaultBranch     string `json:"default_branch"`
	Description       string `json:"description"`
	GroupID           int    `json:"namespace_id"`
	EmptyRepo         bool   `json:"empty_repo"`
}

// FileInfo represents a file in the repository tree.
type FileInfo struct {
	ID   string `json:"id"`
	Name string `json:"name"`
	Type string `json:"type"`
	Path string `json:"path"`
}

// BranchInfo represents a GitLab branch.
type BranchInfo struct {
	Name      string `json:"name"`
	Default   bool   `json:"default"`
	Merged    bool   `json:"merged"`
	Protected bool   `json:"protected"`
	WebURL    string `json:"web_url"`
}

// NewClient creates a new GitLab API client.
func NewClient(baseURL, token string, verifyTLS bool, pageSize, maxRetries int) *Client {
	if pageSize <= 0 {
		pageSize = 100
	}
	if maxRetries < 0 {
		maxRetries = 3
	}
	maxRetries = min(maxRetries, MaxRetries)
	transport := &http.Transport{
		DialContext:         netguard.DialContext(allowLoopback.Load()),
		TLSClientConfig:     &tls.Config{InsecureSkipVerify: !verifyTLS},
		ForceAttemptHTTP2:   true,
		TLSHandshakeTimeout: 10 * time.Second,
		IdleConnTimeout:     90 * time.Second,
	}
	return &Client{
		baseURL:    strings.TrimRight(baseURL, "/"),
		token:      token,
		pageSize:   pageSize,
		maxRetries: maxRetries,
		ctx:        context.Background(),
		invalid:    netguard.ValidateBaseURL(baseURL),
		httpClient: &http.Client{
			Timeout:       30 * time.Second,
			Transport:     transport,
			CheckRedirect: netguard.SameHostRedirects,
		},
	}
}

// WithContext returns a client whose requests stop when ctx ends.
func (c *Client) WithContext(ctx context.Context) *Client {
	clone := *c
	clone.ctx = ctx
	return &clone
}

// TestConnection verifies the GitLab connection by calling /api/v4/user.
func (c *Client) TestConnection() error {
	_, err := c.get("/api/v4/user", nil)
	return err
}

// ListGroups returns all accessible GitLab groups.
func (c *Client) ListGroups() ([]Group, error) {
	var all []Group
	page := 1
	for {
		var groups []Group
		resp, err := c.get("/api/v4/groups", url.Values{
			"per_page": {strconv.Itoa(c.pageSize)},
			"page":     {strconv.Itoa(page)},
		})
		if err != nil {
			return nil, err
		}
		if err := json.Unmarshal(resp, &groups); err != nil {
			return nil, fmt.Errorf("failed to decode groups: %w", err)
		}
		if len(groups) == 0 {
			break
		}
		all = append(all, groups...)
		page++
	}
	return all, nil
}

// ListGroupProjects returns projects for a specific group.
func (c *Client) ListGroupProjects(groupID int) ([]Project, error) {
	return c.listProjects(fmt.Sprintf("/api/v4/groups/%d/projects", groupID))
}

// ListAllProjects returns all accessible projects across all groups.
func (c *Client) ListAllProjects() ([]Project, error) {
	return c.listProjects("/api/v4/projects")
}

// ListBranches returns all branches for a project.
func (c *Client) ListBranches(projectID int) ([]BranchInfo, error) {
	var all []BranchInfo
	page := 1
	for {
		var branches []BranchInfo
		resp, err := c.get(fmt.Sprintf("/api/v4/projects/%d/repository/branches", projectID), url.Values{
			"per_page": {strconv.Itoa(c.pageSize)},
			"page":     {strconv.Itoa(page)},
		})
		if err != nil {
			return nil, err
		}
		if err := json.Unmarshal(resp, &branches); err != nil {
			return nil, fmt.Errorf("failed to decode branches: %w", err)
		}
		if len(branches) == 0 {
			break
		}
		all = append(all, branches...)
		page++
	}
	return all, nil
}

func (c *Client) listProjects(endpoint string) ([]Project, error) {
	var all []Project
	page := 1
	for {
		var projects []Project
		resp, err := c.get(endpoint, url.Values{
			"per_page":          {strconv.Itoa(c.pageSize)},
			"page":              {strconv.Itoa(page)},
			"simple":            {"true"},
			"include_subgroups": {"true"},
		})
		if err != nil {
			return nil, err
		}
		if err := json.Unmarshal(resp, &projects); err != nil {
			return nil, fmt.Errorf("failed to decode projects: %w", err)
		}
		if len(projects) == 0 {
			break
		}
		all = append(all, projects...)
		page++
	}
	return all, nil
}

func refOrMain(ref string) string {
	if ref == "" {
		return "main"
	}
	return ref
}

// GetProject returns one project.
func (c *Client) GetProject(projectID int) (*Project, error) {
	data, err := c.get(fmt.Sprintf("/api/v4/projects/%d", projectID), nil)
	if err != nil {
		return nil, err
	}
	var project Project
	if err := json.Unmarshal(data, &project); err != nil {
		return nil, fmt.Errorf("failed to decode project: %w", err)
	}
	return &project, nil
}

var commitID = regexp.MustCompile(`^(?:[0-9a-fA-F]{40}|[0-9a-fA-F]{64})$`)

// ResolveCommit returns the ID of the commit that a ref points to, so that
// everything a scan reads comes from the same state of the repository.
func (c *Client) ResolveCommit(projectID int, ref string) (string, error) {
	ref = refOrMain(ref)
	// Git allows neither as a name, and in a path they would mean something else.
	if ref == "." || ref == ".." {
		return "", fmt.Errorf("invalid ref")
	}
	data, err := c.get(fmt.Sprintf("/api/v4/projects/%d/repository/commits/%s", projectID, url.PathEscape(ref)), nil)
	if err != nil {
		return "", err
	}
	var commit struct {
		ID string `json:"id"`
	}
	if err := json.Unmarshal(data, &commit); err != nil {
		return "", fmt.Errorf("failed to decode commit: %w", err)
	}
	if !commitID.MatchString(commit.ID) {
		return "", errors.New("GitLab did not return a commit ID")
	}
	return commit.ID, nil
}

// GetRepositoryTree lists the first page of one repository directory.
func (c *Client) GetRepositoryTree(projectID int, path, ref string) ([]FileInfo, error) {
	v := url.Values{"per_page": {"100"}, "ref": {refOrMain(ref)}}
	if path != "" {
		v.Set("path", path)
	}
	resp, err := c.get(fmt.Sprintf("/api/v4/projects/%d/repository/tree", projectID), v)
	if err != nil {
		return nil, err
	}
	var files []FileInfo
	if err := json.Unmarshal(resp, &files); err != nil {
		return nil, fmt.Errorf("failed to decode tree: %w", err)
	}
	return files, nil
}

// ListRepositoryFiles returns every file on a branch, in all directories.
// truncated is true when the tree has more than maxEntries entries.
func (c *Client) ListRepositoryFiles(projectID int, ref string, maxEntries int) (files []FileInfo, truncated bool, err error) {
	endpoint := fmt.Sprintf("/api/v4/projects/%d/repository/tree", projectID)
	base := url.Values{
		"per_page":   {"100"},
		"recursive":  {"true"},
		"pagination": {"keyset"},
		"ref":        {refOrMain(ref)},
	}
	params := base
	seen := 0
	for {
		data, header, err := c.request(endpoint, params, maxAPIResponse)
		if err != nil {
			return nil, false, err
		}
		var page []FileInfo
		if err := json.Unmarshal(data, &page); err != nil {
			return nil, false, fmt.Errorf("failed to decode tree: %w", err)
		}
		for _, f := range page {
			if seen++; seen > maxEntries {
				return files, true, nil
			}
			if f.Type == "blob" {
				files = append(files, f)
			}
		}

		next := nextPage(base, header)
		if next == nil || len(page) == 0 {
			return files, false, nil
		}
		if next.Encode() == params.Encode() {
			return files, true, nil // the server is not advancing
		}
		params = next
	}
}

// nextPage returns the query for the following page, or nil after the last one.
// Only the query of the server's link is used, so the request, and the token,
// stay on the configured host.
func nextPage(base url.Values, header http.Header) url.Values {
	merge := func(extra url.Values) url.Values {
		out := url.Values{}
		for k, v := range base {
			out[k] = v
		}
		for k, v := range extra {
			out[k] = v
		}
		return out
	}
	for _, line := range header.Values("Link") {
		for _, link := range strings.Split(line, ",") {
			target, attributes, found := strings.Cut(strings.TrimSpace(link), ";")
			if !found || !strings.Contains(attributes, `rel="next"`) {
				continue
			}
			u, err := url.Parse(strings.Trim(strings.TrimSpace(target), "<>"))
			if err != nil {
				return nil
			}
			return merge(u.Query())
		}
	}
	if page := header.Get("X-Next-Page"); page != "" {
		return merge(url.Values{"page": {page}})
	}
	return nil
}

func fileEndpoint(projectID int, filePath string) string {
	return fmt.Sprintf("/api/v4/projects/%d/repository/files/%s", projectID, url.PathEscape(filePath))
}

// GetFileRawContent gets the raw content of a file from GitLab. It returns
// ErrTooLarge for files over MaxFileSize.
func (c *Client) GetFileRawContent(projectID int, filePath, ref string) ([]byte, error) {
	data, _, err := c.request(fileEndpoint(projectID, filePath)+"/raw", url.Values{"ref": {refOrMain(ref)}}, MaxFileSize)
	return data, err
}

// GetFileContent gets file content (base64-decoded) from the repository.
func (c *Client) GetFileContent(projectID int, filePath, ref string) ([]byte, error) {
	resp, err := c.get(fileEndpoint(projectID, filePath), url.Values{"ref": {refOrMain(ref)}})
	if err != nil {
		return nil, err
	}
	var fileResp struct {
		Content  string `json:"content"`
		Encoding string `json:"encoding"`
	}
	if err := json.Unmarshal(resp, &fileResp); err != nil {
		return nil, fmt.Errorf("failed to decode file response: %w", err)
	}
	if fileResp.Encoding == "base64" {
		decoded, err := base64.StdEncoding.DecodeString(fileResp.Content)
		if err != nil {
			return nil, fmt.Errorf("failed to decode base64 content: %w", err)
		}
		return decoded, nil
	}
	return []byte(fileResp.Content), nil
}

// get performs an authenticated GET request with retries.
func (c *Client) get(endpoint string, params url.Values) ([]byte, error) {
	data, _, err := c.request(endpoint, params, maxAPIResponse)
	return data, err
}

func (c *Client) wait(d time.Duration) error {
	select {
	case <-c.ctx.Done():
		return c.ctx.Err()
	case <-time.After(d):
		return nil
	}
}

// request performs a GET with retries and reads at most limit bytes. Errors
// never include the response body, which would pass on whatever the address
// answered with.
func (c *Client) request(endpoint string, params url.Values, limit int64) ([]byte, http.Header, error) {
	if c.invalid != nil {
		return nil, nil, fmt.Errorf("invalid GitLab URL: %w", c.invalid)
	}
	u, err := url.Parse(c.baseURL + endpoint)
	if err != nil {
		return nil, nil, fmt.Errorf("invalid URL: %w", err)
	}
	if params != nil {
		u.RawQuery = params.Encode()
	}

	var lastErr error
	for attempt := 0; attempt <= c.maxRetries; attempt++ {
		if attempt > 0 {
			if err := c.wait(time.Duration(1<<(attempt-1)) * time.Second); err != nil {
				return nil, nil, err
			}
		}
		req, err := http.NewRequestWithContext(c.ctx, http.MethodGet, u.String(), nil)
		if err != nil {
			return nil, nil, fmt.Errorf("failed to create request: %w", err)
		}
		req.Header.Set("Authorization", "Bearer "+c.token)
		req.Header.Set("User-Agent", "SecMan/1.0")
		req.Header.Set("Accept", "application/json")

		resp, err := c.httpClient.Do(req)
		if err != nil {
			if c.ctx.Err() != nil {
				return nil, nil, c.ctx.Err()
			}
			lastErr = fmt.Errorf("request failed: %w", err)
			continue
		}

		if resp.StatusCode == http.StatusTooManyRequests || resp.StatusCode >= 500 {
			resp.Body.Close()
			lastErr = fmt.Errorf("server error: HTTP %d", resp.StatusCode)
			continue
		}
		if resp.StatusCode == http.StatusNotFound {
			resp.Body.Close()
			return nil, nil, fmt.Errorf("GitLab API error: HTTP 404: %w", ErrNotFound)
		}
		if resp.StatusCode != http.StatusOK {
			resp.Body.Close()
			return nil, nil, fmt.Errorf("GitLab API error: HTTP %d", resp.StatusCode)
		}

		if resp.ContentLength > limit {
			resp.Body.Close()
			return nil, nil, ErrTooLarge
		}
		data, err := io.ReadAll(io.LimitReader(resp.Body, limit+1))
		resp.Body.Close()
		if err != nil {
			return nil, nil, fmt.Errorf("failed to read response body: %w", err)
		}
		if int64(len(data)) > limit {
			return nil, nil, ErrTooLarge
		}
		return data, resp.Header, nil
	}
	return nil, nil, fmt.Errorf("request failed after %d retries: %w", c.maxRetries, lastErr)
}

// NewClientFromDB reads the first gitlab_connection from the database and creates a GitLab API client.
// Returns an error if no connection is found or if the connection data is incomplete.
func NewClientFromDB(db *database.DB) (*Client, error) {
	var (
		baseURL    string
		token      string
		verifyTLS  bool
		pageSize   int
		maxRetries int
	)
	q := "SELECT url, token, verify_tls, page_size, max_retries FROM gitlab_connections ORDER BY id LIMIT 1"
	err := db.QueryRow(q).Scan(&baseURL, &token, &verifyTLS, &pageSize, &maxRetries)
	if errors.Is(err, sql.ErrNoRows) {
		return nil, ErrNotConfigured
	}
	if err != nil {
		return nil, fmt.Errorf("failed to read GitLab connection: %w", err)
	}
	if token, err = db.OpenSecret(token); err != nil {
		return nil, fmt.Errorf("GitLab token: %w", err)
	}
	return NewClient(baseURL, token, verifyTLS, pageSize, maxRetries), nil
}
