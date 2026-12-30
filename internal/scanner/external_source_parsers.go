package scanner

import (
"bufio"
"fmt"
"log"
"regexp"
"strings"

"github.com/rz4tix/secman/internal/models"
)

// --- go.mod parser ---

func (s *ExternalSourceScanner) scanGoMod(projectID, jobID int64, filePath, branch string, content []byte) []models.ExternalSourceFinding {
var findings []models.ExternalSourceFinding
lines := strings.Split(string(content), "\n")
inReplace := false
for lineNum, line := range lines {
trimmed := strings.TrimSpace(line)
if strings.HasPrefix(trimmed, "replace (") {
inReplace = true
continue
}
if inReplace && trimmed == ")" {
inReplace = false
continue
}
if strings.HasPrefix(trimmed, "replace ") && !strings.HasPrefix(trimmed, "replace (") {
s.checkReplaceLine(projectID, jobID, filePath, branch, trimmed, lineNum+1, &findings)
continue
}
if inReplace {
s.checkReplaceLine(projectID, jobID, filePath, branch, trimmed, lineNum+1, &findings)
continue
}
if strings.HasPrefix(trimmed, "require ") || strings.HasPrefix(trimmed, "require (") || trimmed == "" || strings.HasPrefix(trimmed, "//") || trimmed == "(" || trimmed == ")" || strings.HasPrefix(trimmed, "go ") {
continue
}
parts := strings.Fields(trimmed)
if len(parts) >= 1 {
modPath := parts[0]
if strings.Contains(modPath, ".") && !strings.Contains(modPath, "golang.org") {
f := s.checkExternalModule(projectID, jobID, filePath, branch, modPath, lineNum+1)
if f != nil {
findings = append(findings, *f)
}
}
}
}
return findings
}

func (s *ExternalSourceScanner) checkReplaceLine(projectID, jobID int64, filePath, branch, line string, lineNum int, findings *[]models.ExternalSourceFinding) {
parts := strings.Split(line, "=>")
if len(parts) != 2 {
return
}
replacement := strings.TrimSpace(parts[1])
if strings.HasPrefix(replacement, "./") || strings.HasPrefix(replacement, "../") {
return
}
modPart := strings.Fields(replacement)
if len(modPart) == 0 {
return
}
modPath := modPart[0]
fields := strings.Fields(replacement)
if len(fields) >= 2 {
version := fields[1]
if strings.HasPrefix(version, "http") || strings.HasPrefix(version, "git@") || strings.HasPrefix(version, "git://") {
domain := extractDomain(version)
if s.isAllowed(domain) || s.isTrustedRegistry(domain) || s.isDevEnv(domain) {
return
}
owner := extractOwnerFromURL(version)
*findings = append(*findings, *s.makeFinding(projectID, jobID, filePath, branch, lineNum, version, owner, "git_direct", "high", "go.mod replace directive points to external git repository"))
return
}
}
domain := extractDomain(modPath)
if domain != "" && !s.isAllowed(domain) && !s.isTrustedRegistry(domain) && !s.isDevEnv(domain) {
owner := extractOwnerWithoutDomain(modPath)
*findings = append(*findings, *s.makeFinding(projectID, jobID, filePath, branch, lineNum, modPath, owner, "git_indirect", "medium", "External module referenced via go.mod replace: "+modPath))
}
}

func (s *ExternalSourceScanner) checkExternalModule(projectID, jobID int64, filePath, branch, modPath string, lineNum int) *models.ExternalSourceFinding {
domain := extractDomain(modPath)
if domain == "" || s.isAllowed(domain) || s.isTrustedRegistry(domain) || s.isDevEnv(domain) {
return nil
}
owner := extractOwnerWithoutDomain(modPath)
if owner == "" {
owner = domain
}
return s.makeFinding(projectID, jobID, filePath, branch, lineNum, modPath, owner, "git_indirect", "medium", fmt.Sprintf("External module '%s' from %s is outside internal registries", modPath, domain))
}

// --- go.sum parser ---

func (s *ExternalSourceScanner) scanGoSum(projectID, jobID int64, filePath, branch string, content []byte) []models.ExternalSourceFinding {
var findings []models.ExternalSourceFinding
lines := strings.Split(string(content), "\n")
for lineNum, line := range lines {
trimmed := strings.TrimSpace(line)
if trimmed == "" {
continue
}
parts := strings.Fields(trimmed)
if len(parts) >= 1 {
modPath := parts[0]
if strings.Contains(modPath, ".") && !strings.Contains(modPath, "golang.org") {
domain := extractDomain(modPath)
if domain != "" && !s.isAllowed(domain) && !s.isTrustedRegistry(domain) && !s.isDevEnv(domain) {
owner := extractOwnerWithoutDomain(modPath)
findings = append(findings, *s.makeFinding(projectID, jobID, filePath, branch, lineNum+1, modPath, owner, "git_indirect", "medium", fmt.Sprintf("External module in go.sum from %s", domain)))
}
}
}
}
return findings
}

// --- package.json parser ---

func (s *ExternalSourceScanner) scanPackageJSON(projectID, jobID int64, filePath, branch string, content []byte) []models.ExternalSourceFinding {
var findings []models.ExternalSourceFinding
lines := strings.Split(string(content), "\n")
for lineNum, line := range lines {
trimmed := strings.TrimSpace(line)
if !strings.Contains(trimmed, "\": \"") && !strings.Contains(trimmed, "\":\"") {
continue
}
if strings.Contains(trimmed, "git+") || strings.Contains(trimmed, "git://") || strings.Contains(trimmed, "github:") || strings.Contains(trimmed, "bitbucket:") || strings.Contains(trimmed, "gitlab:") {
parts := strings.SplitN(trimmed, "\"", 5)
if len(parts) >= 4 {
pkgName := parts[1]
version := parts[3]
domain := extractDomain(version)
if domain != "" && !s.isAllowed(domain) && !s.isTrustedRegistry(domain) && !s.isDevEnv(domain) {
owner := extractOwnerFromURL(version)
findings = append(findings, *s.makeFinding(projectID, jobID, filePath, branch, lineNum+1, version, owner, "git_direct", "high", fmt.Sprintf("Package '%s' installed directly from git: %s", pkgName, version)))
}
}
}
}
return findings
}

// --- package-lock.json / yarn.lock parser ---

func (s *ExternalSourceScanner) scanPackageLock(projectID, jobID int64, filePath, branch string, content []byte) []models.ExternalSourceFinding {
var findings []models.ExternalSourceFinding
lines := strings.Split(string(content), "\n")
for lineNum, line := range lines {
trimmed := strings.TrimSpace(line)
if strings.Contains(trimmed, "\"resolved\"") || strings.Contains(trimmed, "\"resolved\":") {
parts := strings.SplitN(trimmed, "\"", 5)
for _, p := range parts {
if strings.HasPrefix(p, "http") || strings.HasPrefix(p, "git+") || strings.HasPrefix(p, "git@") {
domain := extractDomain(p)
if domain != "" && !s.isAllowed(domain) && !s.isTrustedRegistry(domain) && !s.isDevEnv(domain) {
owner := extractOwnerFromURL(p)
findings = append(findings, *s.makeFinding(projectID, jobID, filePath, branch, lineNum+1, p, owner, "git_indirect", "medium", fmt.Sprintf("Package resolved from external source: %s", p)))
}
break
}
}
_ = parts
}
if strings.Contains(trimmed, "resolved \"") {
start := strings.Index(trimmed, "resolved \"")
if start >= 0 {
rest := trimmed[start+9:]
end := strings.Index(rest, "\"")
if end >= 0 {
val := rest[:end]
if strings.HasPrefix(val, "http") || strings.HasPrefix(val, "git") {
domain := extractDomain(val)
if domain != "" && !s.isAllowed(domain) && !s.isTrustedRegistry(domain) && !s.isDevEnv(domain) {
owner := extractOwnerFromURL(val)
findings = append(findings, *s.makeFinding(projectID, jobID, filePath, branch, lineNum+1, val, owner, "git_indirect", "medium", fmt.Sprintf("Yarn dependency from external: %s", val)))
}
}
}
}
}
}
return findings
}

// --- .gitmodules parser ---

func (s *ExternalSourceScanner) scanGitmodules(projectID, jobID int64, filePath, branch string, content []byte) []models.ExternalSourceFinding {
var findings []models.ExternalSourceFinding
scan := bufio.NewScanner(strings.NewReader(string(content)))
lineNum := 0
for scan.Scan() {
lineNum++
trimmed := strings.TrimSpace(scan.Text())
if strings.HasPrefix(trimmed, "url") || strings.HasPrefix(trimmed, "url =") {
parts := strings.SplitN(trimmed, "=", 2)
if len(parts) == 2 {
val := strings.TrimSpace(parts[1])
domain := extractDomain(val)
if domain != "" && !s.isAllowed(domain) && !s.isTrustedRegistry(domain) && !s.isDevEnv(domain) {
owner := extractOwnerFromURL(val)
findings = append(findings, *s.makeFinding(projectID, jobID, filePath, branch, lineNum, val, owner, "git_direct", "high", "Git submodule points to external repository"))
}
}
}
}
return findings
}

// --- .npmrc parser ---

func (s *ExternalSourceScanner) scanNpmrc(projectID, jobID int64, filePath, branch string, content []byte) []models.ExternalSourceFinding {
var findings []models.ExternalSourceFinding
scan := bufio.NewScanner(strings.NewReader(string(content)))
for scan.Scan() {
line := strings.TrimSpace(scan.Text())
if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
continue
}
if strings.Contains(line, "registry=") || strings.Contains(line, "//registry.") {
parts := strings.SplitN(line, "=", 2)
if len(parts) == 2 {
val := strings.TrimSpace(parts[1])
domain := extractDomain(val)
if domain != "" && !s.isAllowed(domain) && !s.isTrustedRegistry(domain) && !s.isDevEnv(domain) {
findings = append(findings, *s.makeFinding(projectID, jobID, filePath, branch, 0, val, domain, "registry", "medium", fmt.Sprintf("Custom npm registry configured: %s", val)))
}
}
}
}
return findings
}

// --- pip.conf / pip.ini parser ---

func (s *ExternalSourceScanner) scanPipConf(projectID, jobID int64, filePath, branch string, content []byte) []models.ExternalSourceFinding {
var findings []models.ExternalSourceFinding
scan := bufio.NewScanner(strings.NewReader(string(content)))
for scan.Scan() {
line := strings.TrimSpace(scan.Text())
if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, ";") {
continue
}
if strings.Contains(line, "index-url") || strings.Contains(line, "index-url ") {
parts := strings.SplitN(line, "=", 2)
if len(parts) == 2 {
val := strings.TrimSpace(parts[1])
domain := extractDomain(val)
if domain != "" && !s.isAllowed(domain) && !s.isTrustedRegistry(domain) && !s.isDevEnv(domain) {
findings = append(findings, *s.makeFinding(projectID, jobID, filePath, branch, 0, val, domain, "registry", "medium", fmt.Sprintf("Custom PyPI index: %s", val)))
}
}
}
}
return findings
}

// --- requirements*.txt parser ---

func (s *ExternalSourceScanner) scanRequirements(projectID, jobID int64, filePath, branch string, content []byte) []models.ExternalSourceFinding {
var findings []models.ExternalSourceFinding
scan := bufio.NewScanner(strings.NewReader(string(content)))
for scan.Scan() {
line := strings.TrimSpace(scan.Text())
if line == "" || strings.HasPrefix(line, "#") {
continue
}
if strings.HasPrefix(line, "-e ") || strings.HasPrefix(line, "--editable ") {
if strings.Contains(line, "git+") || strings.Contains(line, "http") || strings.Contains(line, "git@") {
urls := extractURLs(line)
for _, u := range urls {
domain := extractDomain(u)
if domain != "" && !s.isAllowed(domain) && !s.isTrustedRegistry(domain) && !s.isDevEnv(domain) {
owner := extractOwnerFromURL(u)
findings = append(findings, *s.makeFinding(projectID, jobID, filePath, branch, 0, u, owner, "git_direct", "high", "Package installed directly from VCS URL"))
}
}
}
continue
}
if strings.HasPrefix(line, "--extra-index-url") || strings.HasPrefix(line, "-i ") {
urls := extractURLs(line)
for _, u := range urls {
domain := extractDomain(u)
if domain != "" && !s.isAllowed(domain) && !s.isTrustedRegistry(domain) && !s.isDevEnv(domain) {
findings = append(findings, *s.makeFinding(projectID, jobID, filePath, branch, 0, u, domain, "registry", "medium", fmt.Sprintf("Extra PyPI index: %s", u)))
}
}
continue
}
if strings.Contains(line, "git+") || strings.Contains(line, "git@") {
urls := extractURLs(line)
for _, u := range urls {
domain := extractDomain(u)
if domain != "" && !s.isAllowed(domain) && !s.isTrustedRegistry(domain) && !s.isDevEnv(domain) {
owner := extractOwnerFromURL(u)
findings = append(findings, *s.makeFinding(projectID, jobID, filePath, branch, 0, u, owner, "git_direct", "high", "Requirement from git repository"))
}
}
}
}
return findings
}

// --- pyproject.toml parser ---

func (s *ExternalSourceScanner) scanPyprojectToml(projectID, jobID int64, filePath, branch string, content []byte) []models.ExternalSourceFinding {
var findings []models.ExternalSourceFinding
scan := bufio.NewScanner(strings.NewReader(string(content)))
inSources := false
for scan.Scan() {
line := strings.TrimSpace(scan.Text())
if strings.HasPrefix(line, "[[tool.poetry.source]]") {
inSources = true
continue
}
if inSources {
if strings.HasPrefix(line, "[[") || strings.HasPrefix(line, "[tool.") {
inSources = false
continue
}
if strings.HasPrefix(line, "url") || strings.HasPrefix(line, "url =") {
parts := strings.SplitN(line, "=", 2)
if len(parts) == 2 {
val := strings.Trim(strings.TrimSpace(parts[1]), "'\"")
domain := extractDomain(val)
if domain != "" && !s.isAllowed(domain) && !s.isTrustedRegistry(domain) && !s.isDevEnv(domain) {
findings = append(findings, *s.makeFinding(projectID, jobID, filePath, branch, 0, val, domain, "registry", "medium", fmt.Sprintf("Poetry source points to external: %s", val)))
}
}
}
}
if strings.Contains(line, "git = ") || strings.Contains(line, "git=") {
parts := strings.SplitN(line, "=", 2)
if len(parts) == 2 {
val := strings.Trim(strings.TrimSpace(parts[1]), "'\"")
domain := extractDomain(val)
if domain != "" && !s.isAllowed(domain) && !s.isTrustedRegistry(domain) && !s.isDevEnv(domain) {
owner := extractOwnerFromURL(val)
findings = append(findings, *s.makeFinding(projectID, jobID, filePath, branch, 0, val, owner, "git_direct", "high", "Poetry dependency from git: "+val))
}
}
}
}
return findings
}

// --- composer.json parser ---

func (s *ExternalSourceScanner) scanComposerJSON(projectID, jobID int64, filePath, branch string, content []byte) []models.ExternalSourceFinding {
var findings []models.ExternalSourceFinding
if !strings.Contains(string(content), "\"repositories\"") {
return nil
}
scan := bufio.NewScanner(strings.NewReader(string(content)))
for scan.Scan() {
line := strings.TrimSpace(scan.Text())
if strings.Contains(line, "\"url\"") || strings.Contains(line, "\"url\":") {
parts := strings.SplitN(line, "\"", 5)
for _, p := range parts {
if strings.HasPrefix(p, "http") || strings.HasPrefix(p, "git@") || strings.HasPrefix(p, "git:") {
domain := extractDomain(p)
if domain != "" && !s.isAllowed(domain) && !s.isTrustedRegistry(domain) && !s.isDevEnv(domain) {
owner := extractOwnerFromURL(p)
findings = append(findings, *s.makeFinding(projectID, jobID, filePath, branch, 0, p, owner, "git_direct", "medium", fmt.Sprintf("Composer repository URL: %s", p)))
}
break
}
}
_ = parts
}
}
return findings
}

// --- nuget.config parser ---

func (s *ExternalSourceScanner) scanNugetConfig(projectID, jobID int64, filePath, branch string, content []byte) []models.ExternalSourceFinding {
var findings []models.ExternalSourceFinding
scan := bufio.NewScanner(strings.NewReader(string(content)))
for scan.Scan() {
line := strings.TrimSpace(scan.Text())
if strings.Contains(line, "<add ") && strings.Contains(line, "key=") && strings.Contains(line, "value=") {
val := extractXMLAttr(line, "value")
if val != "" && (strings.HasPrefix(val, "http") || strings.HasPrefix(val, "https://")) {
domain := extractDomain(val)
if domain != "" && !s.isAllowed(domain) && !s.isTrustedRegistry(domain) && !s.isDevEnv(domain) {
findings = append(findings, *s.makeFinding(projectID, jobID, filePath, branch, 0, val, domain, "registry", "medium", fmt.Sprintf("Custom NuGet package source: %s", val)))
}
}
}
}
return findings
}

// --- pom.xml parser ---

func (s *ExternalSourceScanner) scanPomXML(projectID, jobID int64, filePath, branch string, content []byte) []models.ExternalSourceFinding {
var findings []models.ExternalSourceFinding
scan := bufio.NewScanner(strings.NewReader(string(content)))
inRepos := false
for scan.Scan() {
line := strings.TrimSpace(scan.Text())
if strings.Contains(line, "<repositories>") {
inRepos = true
continue
}
if strings.Contains(line, "</repositories>") {
inRepos = false
continue
}
if inRepos && strings.Contains(line, "<url>") {
val := extractXMLValue(line, "url")
if val != "" {
domain := extractDomain(val)
if domain != "" && !s.isAllowed(domain) && !s.isTrustedRegistry(domain) && !s.isDevEnv(domain) {
findings = append(findings, *s.makeFinding(projectID, jobID, filePath, branch, 0, val, domain, "registry", "medium", fmt.Sprintf("Maven repository: %s", val)))
}
}
}
}
return findings
}

// --- Gradle parser ---

func (s *ExternalSourceScanner) scanGradle(projectID, jobID int64, filePath, branch string, content []byte) []models.ExternalSourceFinding {
var findings []models.ExternalSourceFinding
scan := bufio.NewScanner(strings.NewReader(string(content)))
for scan.Scan() {
line := strings.TrimSpace(scan.Text())
if strings.Contains(line, "maven") && strings.Contains(line, "url") {
idx := strings.Index(line, "url")
if idx >= 0 {
rest := line[idx+3:]
start := strings.IndexAny(rest, "'\"")
if start >= 0 {
end := strings.IndexAny(rest[start+1:], "'\"")
if end >= 0 {
val := rest[start+1 : start+1+end]
domain := extractDomain(val)
if domain != "" && !s.isAllowed(domain) && !s.isTrustedRegistry(domain) && !s.isDevEnv(domain) {
findings = append(findings, *s.makeFinding(projectID, jobID, filePath, branch, 0, val, domain, "registry", "medium", fmt.Sprintf("Gradle repository URL: %s", val)))
}
}
}
}
}
}
return findings
}

// --- .csproj parser ---

func (s *ExternalSourceScanner) scanCsproj(projectID, jobID int64, filePath, branch string, content []byte) []models.ExternalSourceFinding {
var findings []models.ExternalSourceFinding
scan := bufio.NewScanner(strings.NewReader(string(content)))
for scan.Scan() {
line := strings.TrimSpace(scan.Text())
if strings.Contains(line, "PackageReference Include=") {
name := extractXMLAttr(line, "Include")
version := extractXMLAttr(line, "Version")
if name != "" && version != "" {
source := extractXMLAttr(line, "Source")
if source != "" {
domain := extractDomain(source)
if domain != "" && !s.isAllowed(domain) && !s.isTrustedRegistry(domain) && !s.isDevEnv(domain) {
findings = append(findings, *s.makeFinding(projectID, jobID, filePath, branch, 0, source, domain, "registry", "medium", fmt.Sprintf("NuGet package %s from custom source: %s", name, source)))
}
}
}
}
}
return findings
}

// --- Dockerfile parser ---

func isOfficialDockerImage(image string) bool {
image = strings.TrimSpace(image)
if strings.HasPrefix(image, "#") {
return false
}
if idx := strings.LastIndex(image, ":"); idx >= 0 {
image = image[:idx]
}
if strings.Contains(image, "/") {
parts := strings.SplitN(image, "/", 2)
first := parts[0]
if strings.Contains(first, ".") {
return false
}
if first == "library" {
return true
}
return true
}
return true
}

func (s *ExternalSourceScanner) scanDockerfile(projectID, jobID int64, filePath, branch string, content []byte) []models.ExternalSourceFinding {
var findings []models.ExternalSourceFinding
lines := strings.Split(string(content), "\n")
downloadRe := regexp.MustCompile(`(?i)(?:curl|wget)(?:\s+[^\|]*)?\s*\|\s*(?:sh|bash)`)
for lineNum, line := range lines {
trimmed := strings.TrimSpace(line)
if trimmed == "" || strings.HasPrefix(trimmed, "#") {
continue
}
upper := strings.ToUpper(trimmed)
if strings.HasPrefix(upper, "FROM ") {
image := strings.TrimSpace(strings.TrimPrefix(strings.TrimPrefix(trimmed, "FROM "), "from "))
if strings.Contains(image, "/") || strings.Contains(image, ".") {
domain := extractDomain(image)
if domain != "" && !s.isAllowed(domain) && !s.isTrustedRegistry(domain) && !s.isDevEnv(domain) && !isOfficialDockerImage(image) {
owner := extractOwnerFromURL(image)
findings = append(findings, *s.makeFinding(projectID, jobID, filePath, branch, lineNum+1, image, owner, "docker", "medium", fmt.Sprintf("Docker image FROM external registry: %s", image)))
}
}
continue
}
if strings.HasPrefix(upper, "ADD ") && strings.Contains(trimmed, "--from=") {
start := strings.Index(trimmed, "--from=")
if start >= 0 {
rest := trimmed[start+7:]
end := strings.IndexAny(rest, " \t")
fromVal := rest
if end >= 0 {
fromVal = rest[:end]
}
if strings.Contains(fromVal, ".") || strings.Contains(fromVal, "/") {
domain := extractDomain(fromVal)
if domain != "" && !s.isAllowed(domain) && !s.isTrustedRegistry(domain) && !s.isDevEnv(domain) {
owner := extractOwnerFromURL(fromVal)
findings = append(findings, *s.makeFinding(projectID, jobID, filePath, branch, lineNum+1, fromVal, owner, "docker", "high", fmt.Sprintf("ADD --from points to external image: %s", fromVal)))
}
}
}
continue
}
if strings.Contains(trimmed, "curl") || strings.Contains(trimmed, "wget") || strings.Contains(trimmed, "git clone") {
if downloadRe.MatchString(trimmed) {
urls := extractURLs(trimmed)
for _, u := range urls {
domain := extractDomain(u)
if domain != "" && !s.isAllowed(domain) && !s.isTrustedRegistry(domain) && !s.isDevEnv(domain) {
owner := extractOwnerFromURL(u)
findings = append(findings, *s.makeFinding(projectID, jobID, filePath, branch, lineNum+1, u, owner, "script_download", "high", "Remote script downloaded and executed (curl|sh)"))
}
}
continue
}
if strings.Contains(trimmed, "git clone") {
parts := strings.Fields(trimmed)
for i, part := range parts {
if part == "clone" && i+1 < len(parts) {
urlCandidate := strings.Trim(parts[i+1], "'\"")
domain := extractDomain(urlCandidate)
if domain != "" && !s.isAllowed(domain) && !s.isTrustedRegistry(domain) && !s.isDevEnv(domain) {
owner := extractOwnerFromURL(urlCandidate)
findings = append(findings, *s.makeFinding(projectID, jobID, filePath, branch, lineNum+1, urlCandidate, owner, "git_direct", "high", "git clone fetches code from external repository at build time"))
}
break
}
}
continue
}
urls := extractURLs(trimmed)
for _, u := range urls {
domain := extractDomain(u)
if domain != "" && !s.isAllowed(domain) && !s.isTrustedRegistry(domain) && !s.isDevEnv(domain) {
owner := extractOwnerFromURL(u)
alreadyFound := false
for _, f := range findings {
if f.SourceURL == u {
alreadyFound = true
break
}
}
if !alreadyFound {
findings = append(findings, *s.makeFinding(projectID, jobID, filePath, branch, lineNum+1, u, owner, "script_download", "medium", "External resource downloaded at build time"))
}
}
}
}
}
return findings
}

// --- .gitlab-ci.yml parser ---

func (s *ExternalSourceScanner) scanGitlabCI(projectID, jobID int64, filePath, branch string, content []byte) []models.ExternalSourceFinding {
var findings []models.ExternalSourceFinding
lines := strings.Split(string(content), "\n")
pipeRe := regexp.MustCompile(`(?i)(?:curl|wget)(?:\s+[^\|]*)?\s*\|\s*(?:sh|bash)`)
for lineNum, line := range lines {
trimmed := strings.TrimSpace(line)
if trimmed == "" || strings.HasPrefix(trimmed, "#") {
continue
}
if strings.Contains(trimmed, "include:remote") || strings.Contains(trimmed, "include: remote") {
if idx := strings.Index(trimmed, "http"); idx >= 0 {
rest := trimmed[idx:]
end := strings.IndexAny(rest, " \t#")
if end > 0 {
rest = rest[:end]
}
rest = strings.Trim(rest, "'\"")
domain := extractDomain(rest)
if domain != "" && !s.isAllowed(domain) && !s.isTrustedRegistry(domain) && !s.isDevEnv(domain) {
owner := extractOwnerFromURL(rest)
findings = append(findings, *s.makeFinding(projectID, jobID, filePath, branch, lineNum+1, rest, owner, "ci_include", "high", "External CI configuration included from remote URL"))
}
}
continue
}
if strings.Contains(trimmed, "remote:") && strings.Contains(trimmed, "http") {
if idx := strings.Index(trimmed, "http"); idx >= 0 {
rest := trimmed[idx:]
end := strings.IndexAny(rest, " \t#,}")
if end > 0 {
rest = rest[:end]
}
rest = strings.Trim(rest, "'\"")
domain := extractDomain(rest)
if domain != "" && !s.isAllowed(domain) && !s.isTrustedRegistry(domain) && !s.isDevEnv(domain) {
owner := extractOwnerFromURL(rest)
findings = append(findings, *s.makeFinding(projectID, jobID, filePath, branch, lineNum+1, rest, owner, "ci_include", "high", "External CI template included from remote URL"))
}
}
continue
}
if strings.HasPrefix(trimmed, "image:") || strings.HasPrefix(trimmed, "- image:") {
val := strings.TrimSpace(strings.TrimPrefix(trimmed, "image:"))
val = strings.TrimSpace(strings.TrimPrefix(val, "- image:"))
val = strings.Trim(val, "'\" ")
if val != "" && (strings.Contains(val, "/") || strings.Contains(val, ".")) {
domain := extractDomain(val)
if domain != "" && !s.isAllowed(domain) && !s.isTrustedRegistry(domain) && !s.isDevEnv(domain) && !isOfficialDockerImage(val) {
owner := extractOwnerFromURL(val)
findings = append(findings, *s.makeFinding(projectID, jobID, filePath, branch, lineNum+1, val, owner, "docker", "medium", "CI job uses image from external registry"))
}
}
continue
}
if strings.Contains(trimmed, "curl") || strings.Contains(trimmed, "wget") || strings.Contains(trimmed, "git clone") {
if pipeRe.MatchString(trimmed) {
urls := extractURLs(trimmed)
for _, u := range urls {
domain := extractDomain(u)
if domain != "" && !s.isAllowed(domain) && !s.isTrustedRegistry(domain) && !s.isDevEnv(domain) {
owner := extractOwnerFromURL(u)
findings = append(findings, *s.makeFinding(projectID, jobID, filePath, branch, lineNum+1, u, owner, "script_download", "high", "CI script downloads and executes remote script"))
}
}
}
if strings.Contains(trimmed, "git clone") {
parts := strings.Fields(trimmed)
for i, part := range parts {
if part == "clone" && i+1 < len(parts) {
urlCandidate := strings.Trim(parts[i+1], "'\"")
domain := extractDomain(urlCandidate)
if domain != "" && !s.isAllowed(domain) && !s.isTrustedRegistry(domain) && !s.isDevEnv(domain) {
owner := extractOwnerFromURL(urlCandidate)
findings = append(findings, *s.makeFinding(projectID, jobID, filePath, branch, lineNum+1, urlCandidate, owner, "git_direct", "high", "CI script clones external repository"))
}
break
}
}
}
urls := extractURLs(trimmed)
for _, u := range urls {
domain := extractDomain(u)
if domain != "" && !s.isAllowed(domain) && !s.isTrustedRegistry(domain) && !s.isDevEnv(domain) {
owner := extractOwnerFromURL(u)
alreadyFound := false
for _, f := range findings {
if f.SourceURL == u {
alreadyFound = true
break
}
}
if !alreadyFound {
findings = append(findings, *s.makeFinding(projectID, jobID, filePath, branch, lineNum+1, u, owner, "script_download", "medium", "CI script downloads from external URL"))
}
}
}
}
}
return findings
}

// --- Database helpers ---

func (s *ExternalSourceScanner) InsertExternalSourceFindings(findings []models.ExternalSourceFinding) error {
if len(findings) == 0 {
return nil
}
for _, f := range findings {
var err error
if s.db.Type == "postgres" {
_, err = s.db.Exec(
`INSERT INTO external_source_findings
(project_id, scan_job_id, branch, file_path, line_number, source_url, owner, source_type, risk_level, risk_reason, created_at)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, CURRENT_TIMESTAMP)
ON CONFLICT DO NOTHING`,
f.ProjectID, f.ScanJobID, f.Branch, f.FilePath, f.LineNumber,
f.SourceURL, f.Owner, f.SourceType, f.RiskLevel, f.RiskReason,
)
} else {
_, err = s.db.Exec(
`INSERT OR IGNORE INTO external_source_findings
(project_id, scan_job_id, branch, file_path, line_number, source_url, owner, source_type, risk_level, risk_reason, created_at)
VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, CURRENT_TIMESTAMP)`,
f.ProjectID, f.ScanJobID, f.Branch, f.FilePath, f.LineNumber,
f.SourceURL, f.Owner, f.SourceType, f.RiskLevel, f.RiskReason,
)
}
if err != nil {
log.Printf("[ExtSource] Error inserting finding: %v", err)
}
}
return nil
}

func (s *ExternalSourceScanner) DeleteFindingsByJob(jobID int64) error {
var err error
if s.db.Type == "postgres" {
_, err = s.db.Exec("DELETE FROM external_source_findings WHERE scan_job_id = $1", jobID)
} else {
_, err = s.db.Exec("DELETE FROM external_source_findings WHERE scan_job_id = ?", jobID)
}
return err
}

