package gitlab

import (
"crypto/tls"
"database/sql"
"encoding/base64"
"encoding/json"
"fmt"
"io"
"net/http"
"net/url"
"strconv"
"strings"
"time"

"github.com/rz4tix/secman/internal/database"
)

// Client is a GitLab API client.
type Client struct {
baseURL    string
token      string
httpClient *http.Client
pageSize   int
maxRetries int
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
if maxRetries <= 0 {
maxRetries = 3
}
transport := &http.Transport{
TLSClientConfig: &tls.Config{InsecureSkipVerify: !verifyTLS},
}
return &Client{
baseURL:    strings.TrimRight(baseURL, "/"),
token:      token,
pageSize:   pageSize,
maxRetries: maxRetries,
httpClient: &http.Client{
Timeout:   30 * time.Second,
Transport: transport,
},
}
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
resp, err := c.getPaginated("/api/v4/groups", url.Values{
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
		resp, err := c.getPaginated(fmt.Sprintf("/api/v4/projects/%d/repository/branches", projectID), url.Values{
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
resp, err := c.getPaginated(endpoint, url.Values{
"per_page":         {strconv.Itoa(c.pageSize)},
"page":             {strconv.Itoa(page)},
"simple":           {"true"},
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

// GetRepositoryTree lists files in a repository directory.
func (c *Client) GetRepositoryTree(projectID int, path, ref string) ([]FileInfo, error) {
v := url.Values{"per_page": {"100"}}
if path != "" {
v.Set("path", path)
}
if ref != "" {
v.Set("ref", ref)
} else {
v.Set("ref", "main")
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

// GetFileRawContent gets the raw content of a file from GitLab.
func (c *Client) GetFileRawContent(projectID int, filePath, ref string) ([]byte, error) {
encodedPath := url.PathEscape(filePath)
endpoint := fmt.Sprintf("/api/v4/projects/%d/repository/files/%s/raw", projectID, encodedPath)
v := url.Values{}
if ref != "" {
v.Set("ref", ref)
} else {
v.Set("ref", "main")
}
return c.get(endpoint, v)
}

// GetFileContent gets file content (base64-decoded) from the repository.
func (c *Client) GetFileContent(projectID int, filePath, ref string) ([]byte, error) {
encodedPath := url.PathEscape(filePath)
endpoint := fmt.Sprintf("/api/v4/projects/%d/repository/files/%s", projectID, encodedPath)
v := url.Values{}
if ref != "" {
v.Set("ref", ref)
} else {
v.Set("ref", "main")
}
resp, err := c.get(endpoint, v)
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
return c.doRequest("GET", endpoint, params, nil)
}

// getPaginated performs a GET and returns response.
func (c *Client) getPaginated(endpoint string, params url.Values) ([]byte, error) {
return c.doRequest("GET", endpoint, params, nil)
}

// doRequest performs an HTTP request with retries.
func (c *Client) doRequest(method, endpoint string, params url.Values, body io.Reader) ([]byte, error) {
u, err := url.Parse(c.baseURL + endpoint)
if err != nil {
return nil, fmt.Errorf("invalid URL: %w", err)
}
if params != nil {
u.RawQuery = params.Encode()
}

var lastErr error
for attempt := 0; attempt <= c.maxRetries; attempt++ {
req, err := http.NewRequest(method, u.String(), body)
if err != nil {
return nil, fmt.Errorf("failed to create request: %w", err)
}
req.Header.Set("Authorization", "Bearer "+c.token)
req.Header.Set("User-Agent", "SecMan/1.0")
req.Header.Set("Accept", "application/json")

resp, err := c.httpClient.Do(req)
if err != nil {
lastErr = fmt.Errorf("request failed: %w", err)
time.Sleep(time.Duration(1<<attempt) * time.Second)
continue
}

if resp.StatusCode == http.StatusTooManyRequests {
resp.Body.Close()
time.Sleep(time.Duration(1<<attempt) * 2 * time.Second)
continue
}

if resp.StatusCode >= 500 {
resp.Body.Close()
lastErr = fmt.Errorf("server error: HTTP %d", resp.StatusCode)
time.Sleep(time.Duration(1<<attempt) * time.Second)
continue
}

if resp.StatusCode != http.StatusOK {
respBody, _ := io.ReadAll(resp.Body)
resp.Body.Close()
return nil, fmt.Errorf("GitLab API error: HTTP %d: %s", resp.StatusCode, string(respBody))
}

data, err := io.ReadAll(resp.Body)
resp.Body.Close()
if err != nil {
return nil, fmt.Errorf("failed to read response body: %w", err)
}
return data, nil
}
return nil, fmt.Errorf("request failed after %d retries: %w", c.maxRetries, lastErr)
}

// placeholders converts SQLite "?" placeholders to PostgreSQL "$1, $2, ..." style.
func placeholders(dbType string, query string) string {
	if dbType != "postgres" {
		return query
	}
	var result string
	n := 0
	for _, c := range query {
		if c == '?' {
			n++
			result += fmt.Sprintf("$%d", n)
		} else {
			result += string(c)
		}
	}
	return result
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
	q := placeholders(db.Type, "SELECT url, token, verify_tls, page_size, max_retries FROM gitlab_connections ORDER BY id LIMIT 1")
	err := db.QueryRow(q).Scan(&baseURL, &token, &verifyTLS, &pageSize, &maxRetries)
	if err == sql.ErrNoRows {
		return nil, fmt.Errorf("no GitLab connection configured — add one via Settings → GitLab Connections")
	}
	if err != nil {
		return nil, fmt.Errorf("failed to read GitLab connection: %w", err)
	}
	return NewClient(baseURL, token, verifyTLS, pageSize, maxRetries), nil
}

// TestConnectionWithDB tests a stored GitLab connection by ID from the database.
func TestConnectionWithDB(db *database.DB, id int64) error {
	var (
		baseURL   string
		token     string
		verifyTLS bool
	)
	q := placeholders(db.Type, "SELECT url, token, verify_tls FROM gitlab_connections WHERE id = ?")
	err := db.QueryRow(q, id).Scan(&baseURL, &token, &verifyTLS)
	if err != nil {
		return err
	}
	client := NewClient(baseURL, token, verifyTLS, 100, 3)
	return client.TestConnection()
}
