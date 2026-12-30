package scanner

import (
"encoding/json"
"net/url"
"path"
"path/filepath"
"regexp"
"strings"

"github.com/rz4tix/secman/internal/database"
"github.com/rz4tix/secman/internal/models"
)

// DependencyScanner handles detection of suspicious external dependencies.
type DependencyScanner struct {
db *database.DB
}

// NewDependencyScanner creates a new dependency scanner.
func NewDependencyScanner(db *database.DB) *DependencyScanner {
return &DependencyScanner{db: db}
}

// ScanFile checks a single dependency file or source code file for suspicious dependencies.
// For dependency manifest files (package.json, go.mod, etc.) it parses the full content.
// For source code files it scans import/require statements.
func (ds *DependencyScanner) ScanFile(projectID, scanJobID int64, filePath string, content []byte) []models.DependencyFinding {
if len(content) == 0 {
return nil
}

baseName := filepath.Base(filePath)
ext := filepath.Ext(filePath)

// Determine ecosystem from file name
ecosystem := detectEcosystem(baseName)
if ecosystem != "" {
return ds.scanManifestFile(projectID, scanJobID, filePath, ecosystem, content)
}

// Scan source code files for inline imports
if isSourceFile(ext) {
return ds.scanSourceFile(projectID, scanJobID, filePath, ext, content)
}

return nil
}

// scanManifestFile scans a dependency manifest file (package.json, go.mod, requirements.txt, etc.)
func (ds *DependencyScanner) scanManifestFile(projectID, scanJobID int64, filePath, ecosystem string, content []byte) []models.DependencyFinding {
var findings []models.DependencyFinding

switch ecosystem {
case "npm":
findings = ds.scanNPMManifest(projectID, scanJobID, filePath, content)
case "pip":
findings = ds.scanRequirements(projectID, scanJobID, filePath, content)
case "go":
findings = ds.scanGoMod(projectID, scanJobID, filePath, content)
case "rubygems":
findings = ds.scanGemfile(projectID, scanJobID, filePath, content)
case "maven":
findings = ds.scanPomXML(projectID, scanJobID, filePath, content)
case "gradle":
findings = ds.scanGradle(projectID, scanJobID, filePath, content)
case "cargo":
findings = ds.scanCargo(projectID, scanJobID, filePath, content)
case "composer":
findings = ds.scanComposer(projectID, scanJobID, filePath, content)
case "nuget":
findings = ds.scanNuGet(projectID, scanJobID, filePath, content)
default:
findings = ds.scanGeneric(projectID, scanJobID, filePath, ecosystem, content)
}

return findings
}

// scanNPMManifest parses package.json for dependencies.
func (ds *DependencyScanner) scanNPMManifest(projectID, scanJobID int64, filePath string, content []byte) []models.DependencyFinding {
var pkg struct {
Dependencies    map[string]string `json:"dependencies"`
DevDependencies map[string]string `json:"devDependencies"`
}
if err := json.Unmarshal(content, &pkg); err != nil {
return nil
}

var findings []models.DependencyFinding
allDeps := make(map[string]string)
for k, v := range pkg.Dependencies {
allDeps[k] = v
}
for k, v := range pkg.DevDependencies {
allDeps[k] = v
}

for name, version := range allDeps {
findings = append(findings, ds.analyzeDependency(projectID, scanJobID, filePath, name, version, "npm")...)
}
return findings
}

// A requirement is a name, optional extras and then constraints or a URL.
var requirementName = regexp.MustCompile(`^([A-Za-z0-9][A-Za-z0-9._-]*)\s*(?:\[[^\]]*\])?\s*(.*)$`)

// scanRequirements parses pip requirements.txt.
func (ds *DependencyScanner) scanRequirements(projectID, scanJobID int64, filePath string, content []byte) []models.DependencyFinding {
var findings []models.DependencyFinding
for _, line := range splitLines(content) {
line, _, _ = strings.Cut(line, " #")
line = strings.TrimSpace(line)
if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, "-") {
continue
}
name, version := "", ""
if m := requirementName.FindStringSubmatch(line); m != nil && !strings.HasPrefix(m[2], "+") && !strings.HasPrefix(m[2], ":") {
name = m[1]
version, _, _ = strings.Cut(m[2], ";")
version = strings.TrimSpace(strings.TrimPrefix(strings.TrimPrefix(strings.TrimSpace(version), "=="), "@"))
} else if strings.Contains(line, "://") {
// A bare URL: the package is named after "#egg=" or the last path part.
address, egg, _ := strings.Cut(line, "#egg=")
if name = egg; name == "" {
name = urlPackageName(address)
}
version = line
}
findings = append(findings, ds.analyzeDependency(projectID, scanJobID, filePath, name, version, "pip")...)
}
return findings
}

// urlPackageName names the package at a URL after the last part of its path. The
// rest of a URL can hold passwords and tokens, so none of it goes into the name.
func urlPackageName(address string) string {
u, err := url.Parse(strings.Fields(address)[0])
if err != nil {
return "package from a URL"
}
if name := strings.TrimSuffix(path.Base(u.Path), ".git"); name != "." && name != "/" {
return name
}
return u.Hostname()
}

// scanGoMod parses go.mod for dependencies. Only require lines name them: the
// module, go, toolchain and replace lines are about other things.
func (ds *DependencyScanner) scanGoMod(projectID, scanJobID int64, filePath string, content []byte) []models.DependencyFinding {
if filepath.Base(filePath) == "go.sum" {
return ds.scanGoSum(projectID, scanJobID, filePath, content)
}
var findings []models.DependencyFinding
inRequire := false
for _, line := range splitLines(content) {
line, _, _ = strings.Cut(line, "//")
fields := strings.Fields(line)
if len(fields) == 0 {
continue
}
switch {
case inRequire && fields[0] == ")":
inRequire = false
continue
case fields[0] == "require" && len(fields) >= 2 && fields[1] == "(":
inRequire = true
continue
case fields[0] == "require":
fields = fields[1:]
case !inRequire:
continue
}
if len(fields) >= 2 {
findings = append(findings, ds.analyzeDependency(projectID, scanJobID, filePath, fields[0], fields[1], "go")...)
}
}
return findings
}

// scanGoSum reads the module versions of go.sum, which lists each one twice.
func (ds *DependencyScanner) scanGoSum(projectID, scanJobID int64, filePath string, content []byte) []models.DependencyFinding {
var findings []models.DependencyFinding
seen := map[string]bool{}
for _, line := range splitLines(content) {
fields := strings.Fields(line)
if len(fields) != 3 {
continue
}
version := strings.TrimSuffix(fields[1], "/go.mod")
if key := fields[0] + "@" + version; !seen[key] {
seen[key] = true
findings = append(findings, ds.analyzeDependency(projectID, scanJobID, filePath, fields[0], version, "go")...)
}
}
return findings
}

// A gem can be taken from a repository instead of the registry.
var gemSource = regexp.MustCompile(`\b(git|github):\s*['"]([^'"]+)['"]`)

// scanGemfile parses Gemfile for dependencies.
func (ds *DependencyScanner) scanGemfile(projectID, scanJobID int64, filePath string, content []byte) []models.DependencyFinding {
var findings []models.DependencyFinding
for _, line := range splitLines(content) {
line = strings.TrimSpace(line)
if strings.HasPrefix(line, "gem ") {
parts := strings.Split(line, ",")
if len(parts) >= 1 {
name := strings.Trim(strings.TrimPrefix(parts[0], "gem "), "'\" ")
version := ""
if len(parts) >= 2 {
version = strings.Trim(strings.TrimPrefix(parts[1], "'"), "'\" ")
}
if m := gemSource.FindStringSubmatch(line); m != nil {
version = m[1] + ":" + m[2]
if strings.Contains(m[2], "://") || strings.HasPrefix(m[2], "git@") {
version = "git+" + m[2]
}
}
findings = append(findings, ds.analyzeDependency(projectID, scanJobID, filePath, name, version, "rubygems")...)
}
}
}
return findings
}

// scanPomXML parses Maven pom.xml (basic line-based extraction).
func (ds *DependencyScanner) scanPomXML(projectID, scanJobID int64, filePath string, content []byte) []models.DependencyFinding {
var findings []models.DependencyFinding
contentStr := string(content)

// Extract <groupId>:<artifactId> from dependency blocks
lines := strings.Split(contentStr, "\n")
var inDep bool
var groupID, artifactID, version string
for _, line := range lines {
trimmed := strings.TrimSpace(line)
if strings.Contains(trimmed, "<dependency>") {
inDep = true
groupID = ""
artifactID = ""
version = ""
} else if strings.Contains(trimmed, "</dependency>") {
inDep = false
if groupID != "" && artifactID != "" {
name := groupID + ":" + artifactID
findings = append(findings, ds.analyzeDependency(projectID, scanJobID, filePath, name, version, "maven")...)
}
} else if inDep {
if strings.Contains(trimmed, "<groupId>") {
groupID = extractXMLValue(trimmed, "groupId")
} else if strings.Contains(trimmed, "<artifactId>") {
artifactID = extractXMLValue(trimmed, "artifactId")
} else if strings.Contains(trimmed, "<version>") {
version = extractXMLValue(trimmed, "version")
}
}
}
return findings
}

// scanGradle parses build.gradle for dependencies.
func (ds *DependencyScanner) scanGradle(projectID, scanJobID int64, filePath string, content []byte) []models.DependencyFinding {
var findings []models.DependencyFinding
for _, line := range splitLines(content) {
line = strings.TrimSpace(line)
// Match lines like: implementation 'group:name:version' or compile 'name:version'
if strings.Contains(line, "implementation ") || strings.Contains(line, "api ") ||
strings.Contains(line, "compile ") || strings.Contains(line, "runtime ") {
parts := strings.Split(line, "'")
if len(parts) >= 2 {
depStr := parts[1]
depParts := strings.Split(depStr, ":")
if len(depParts) >= 2 {
name := strings.Join(depParts[:len(depParts)-1], ":")
version := depParts[len(depParts)-1]
findings = append(findings, ds.analyzeDependency(projectID, scanJobID, filePath, name, version, "gradle")...)
}
}
}
}
return findings
}

// scanCargo parses Cargo.toml for dependencies.
func (ds *DependencyScanner) scanCargo(projectID, scanJobID int64, filePath string, content []byte) []models.DependencyFinding {
var findings []models.DependencyFinding
var inDeps bool
for _, line := range splitLines(content) {
line = strings.TrimSpace(line)
if strings.HasPrefix(line, "[dependencies]") {
inDeps = true
continue
}
if inDeps && strings.HasPrefix(line, "[") {
inDeps = false
continue
}
if inDeps && strings.Contains(line, "=") && !strings.HasPrefix(line, "#") {
parts := strings.SplitN(line, "=", 2)
name := strings.TrimSpace(parts[0])
version := strings.Trim(strings.TrimSpace(parts[1]), "\" ")
if name != "" && !strings.HasPrefix(version, "{") {
findings = append(findings, ds.analyzeDependency(projectID, scanJobID, filePath, name, version, "cargo")...)
}
}
}
return findings
}

// scanComposer parses composer.json for dependencies.
func (ds *DependencyScanner) scanComposer(projectID, scanJobID int64, filePath string, content []byte) []models.DependencyFinding {
var pkg struct {
Require    map[string]string `json:"require"`
RequireDev map[string]string `json:"require-dev"`
}
if err := json.Unmarshal(content, &pkg); err != nil {
return nil
}

var findings []models.DependencyFinding
allDeps := make(map[string]string)
for k, v := range pkg.Require {
allDeps[k] = v
}
for k, v := range pkg.RequireDev {
allDeps[k] = v
}
for name, version := range allDeps {
findings = append(findings, ds.analyzeDependency(projectID, scanJobID, filePath, name, version, "composer")...)
}
return findings
}

// scanNuGet parses .csproj or packages.config for NuGet dependencies.
func (ds *DependencyScanner) scanNuGet(projectID, scanJobID int64, filePath string, content []byte) []models.DependencyFinding {
var findings []models.DependencyFinding
contentStr := string(content)
lines := strings.Split(contentStr, "\n")

for _, line := range lines {
trimmed := strings.TrimSpace(line)
// Match <PackageReference Include="X" Version="Y" />
if strings.Contains(trimmed, "PackageReference") {
name := extractXMLAttr(trimmed, "Include")
version := extractXMLAttr(trimmed, "Version")
if name != "" {
findings = append(findings, ds.analyzeDependency(projectID, scanJobID, filePath, name, version, "nuget")...)
}
}
// Match packages.config format: <package id="X" version="Y" />
if strings.Contains(trimmed, "<package ") {
name := extractXMLAttr(trimmed, "id")
version := extractXMLAttr(trimmed, "version")
if name != "" {
findings = append(findings, ds.analyzeDependency(projectID, scanJobID, filePath, name, version, "nuget")...)
}
}
}
return findings
}

// scanGeneric performs basic line-level scanning for unknown formats.
func (ds *DependencyScanner) scanGeneric(projectID, scanJobID int64, filePath, ecosystem string, content []byte) []models.DependencyFinding {
var findings []models.DependencyFinding
for _, line := range splitLines(content) {
line = strings.TrimSpace(line)
if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, "//") {
continue
}
parts := strings.Fields(line)
if len(parts) >= 2 {
name := parts[0]
version := parts[len(parts)-1]
findings = append(findings, ds.analyzeDependency(projectID, scanJobID, filePath, name, version, ecosystem)...)
}
}
return findings
}

// scanSourceFile scans a source code file for import/require statements.
func (ds *DependencyScanner) scanSourceFile(projectID, scanJobID int64, filePath, ext string, content []byte) []models.DependencyFinding {
var findings []models.DependencyFinding
lines := strings.Split(string(content), "\n")
inGoImports := false

for lineNum, line := range lines {
trimmed := strings.TrimSpace(line)

switch ext {
case ".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs":
// import ... from 'package' or require('package')
if strings.HasPrefix(trimmed, "import ") || strings.HasPrefix(trimmed, "const ") || strings.HasPrefix(trimmed, "let ") || strings.HasPrefix(trimmed, "var ") {
if strings.Contains(trimmed, " require(") || strings.Contains(trimmed, " require (") {
findings = append(findings, ds.extractRequireDep(projectID, scanJobID, filePath, lineNum+1, trimmed, "npm")...)
}
if strings.Contains(trimmed, " from ") {
findings = append(findings, ds.extractImportDep(projectID, scanJobID, filePath, lineNum+1, trimmed, "npm")...)
}
}
// Dynamic import() 
if strings.Contains(trimmed, "import(") && strings.Contains(trimmed, ")") {
findings = append(findings, ds.extractDynamicImport(projectID, scanJobID, filePath, lineNum+1, trimmed, "npm")...)
}

case ".py":
// import X or from X import Y
if strings.HasPrefix(trimmed, "import ") || strings.HasPrefix(trimmed, "from ") {
findings = append(findings, ds.extractPythonImport(projectID, scanJobID, filePath, lineNum+1, trimmed, "pip")...)
}

case ".go":
// import "package", alone or in a block
switch {
case strings.HasPrefix(trimmed, "import ("):
inGoImports = true
case inGoImports && strings.HasPrefix(trimmed, ")"):
inGoImports = false
case inGoImports || strings.HasPrefix(trimmed, "import "):
findings = append(findings, ds.extractGoImport(projectID, scanJobID, filePath, lineNum+1, trimmed, "go")...)
}

case ".java":
// import com.example.X;
if strings.HasPrefix(trimmed, "import ") && strings.HasSuffix(trimmed, ";") {
findings = append(findings, ds.extractJavaImport(projectID, scanJobID, filePath, lineNum+1, trimmed, "maven")...)
}

case ".rb":
// require 'gem' or gem 'name'
if strings.HasPrefix(trimmed, "require ") || strings.HasPrefix(trimmed, "gem ") {
findings = append(findings, ds.extractRubyRequire(projectID, scanJobID, filePath, lineNum+1, trimmed, "rubygems")...)
}

case ".rs":
// use crate:: or extern crate
if strings.HasPrefix(trimmed, "use ") || strings.HasPrefix(trimmed, "extern crate ") {
findings = append(findings, ds.extractCargoUse(projectID, scanJobID, filePath, lineNum+1, trimmed, "cargo")...)
}

case ".php":
// use Namespace\...
if strings.HasPrefix(trimmed, "use ") && strings.HasSuffix(trimmed, ";") {
findings = append(findings, ds.extractPHPUse(projectID, scanJobID, filePath, lineNum+1, trimmed, "composer")...)
}
}
}
return findings
}

// --- Import extractors for source files ---

func (ds *DependencyScanner) extractRequireDep(projectID, scanJobID int64, filePath string, lineNum int, line, ecosystem string) []models.DependencyFinding {
// require('package') or require("package")
idx := strings.Index(line, "require(")
if idx < 0 {
idx = strings.Index(line, "require (")
}
if idx < 0 {
return nil
}
rest := line[idx:]
start := strings.IndexAny(rest, "'\"")
if start < 0 {
return nil
}
end := strings.IndexAny(rest[start+1:], "'\"")
if end < 0 {
return nil
}
return ds.analyzeImport(projectID, scanJobID, filePath, lineNum, rest[start+1:start+1+end], ecosystem)
}

func (ds *DependencyScanner) extractImportDep(projectID, scanJobID int64, filePath string, lineNum int, line, ecosystem string) []models.DependencyFinding {
// import X from 'package' or import 'package'
idx := strings.Index(line, " from ")
if idx < 0 {
return nil
}
rest := line[idx+6:]
start := strings.IndexAny(rest, "'\"")
if start < 0 {
return nil
}
end := strings.IndexAny(rest[start+1:], "'\"")
if end < 0 {
return nil
}
return ds.analyzeImport(projectID, scanJobID, filePath, lineNum, rest[start+1:start+1+end], ecosystem)
}

func (ds *DependencyScanner) extractDynamicImport(projectID, scanJobID int64, filePath string, lineNum int, line, ecosystem string) []models.DependencyFinding {
idx := strings.Index(line, "import(")
if idx < 0 {
return nil
}
rest := line[idx+7:]
start := strings.IndexAny(rest, "'\"")
if start < 0 {
return nil
}
end := strings.IndexAny(rest[start+1:], "'\"")
if end < 0 {
return nil
}
return ds.analyzeImport(projectID, scanJobID, filePath, lineNum, rest[start+1:start+1+end], ecosystem)
}

func (ds *DependencyScanner) extractPythonImport(projectID, scanJobID int64, filePath string, lineNum int, line, ecosystem string) []models.DependencyFinding {
line, _, _ = strings.Cut(line, "#")
var modules []string
if rest, ok := strings.CutPrefix(line, "from "); ok {
// from X import Y
if fields := strings.Fields(rest); len(fields) > 0 {
modules = fields[:1]
}
} else if rest, ok := strings.CutPrefix(line, "import "); ok {
// import X, Y as Z
for _, part := range strings.Split(rest, ",") {
if fields := strings.Fields(part); len(fields) > 0 {
modules = append(modules, fields[0])
}
}
}

var findings []models.DependencyFinding
for _, module := range modules {
top, _, _ := strings.Cut(module, ".") // the top-level package; "" for a relative import
findings = append(findings, ds.analyzeImport(projectID, scanJobID, filePath, lineNum, top, ecosystem)...)
}
return findings
}

// extractGoImport reads the quoted path of one import.
func (ds *DependencyScanner) extractGoImport(projectID, scanJobID int64, filePath string, lineNum int, line, ecosystem string) []models.DependencyFinding {
_, rest, ok := strings.Cut(line, `"`)
if !ok {
return nil
}
pkgName, _, ok := strings.Cut(rest, `"`)
if !ok || strings.HasPrefix(pkgName, "golang.org/") {
return nil
}
return ds.analyzeImport(projectID, scanJobID, filePath, lineNum, pkgName, ecosystem)
}

func (ds *DependencyScanner) extractJavaImport(projectID, scanJobID int64, filePath string, lineNum int, line, ecosystem string) []models.DependencyFinding {
line = strings.TrimSuffix(line, ";")
rest := strings.TrimPrefix(line, "import ")
if rest != line {
rest = strings.TrimPrefix(rest, "static ")
if strings.HasPrefix(rest, "java.") || strings.HasPrefix(rest, "javax.") || strings.HasPrefix(rest, "jdk.") ||
strings.HasPrefix(rest, "sun.") || strings.HasPrefix(rest, "org.w3c.") || strings.HasPrefix(rest, "org.xml.") {
return nil // skip standard library
}
// Extract top-level package
parts := strings.Split(rest, ".")
if len(parts) >= 2 {
org := parts[0]
domain := parts[1]
pkgName := org + "." + domain
f := ds.analyzeDependency(projectID, scanJobID, filePath, pkgName, "", ecosystem)
for i := range f {
f[i].LineNumber = lineNum
}
return f
}
}
return nil
}

func (ds *DependencyScanner) extractRubyRequire(projectID, scanJobID int64, filePath string, lineNum int, line, ecosystem string) []models.DependencyFinding {
var pkgName string
if strings.HasPrefix(line, "require ") || strings.HasPrefix(line, "require_relative ") {
// require 'gem_name'
start := strings.IndexAny(line, "'\"")
if start < 0 {
return nil
}
end := strings.IndexAny(line[start+1:], "'\"")
if end < 0 {
return nil
}
pkgName = line[start+1 : start+1+end]
} else if strings.HasPrefix(line, "gem ") {
// gem 'name'
parts := strings.Split(line, ",")
pkgName = strings.Trim(strings.TrimPrefix(parts[0], "gem "), "'\" ")
}

if pkgName == "" {
return nil
}

f := ds.analyzeDependency(projectID, scanJobID, filePath, pkgName, "", ecosystem)
for i := range f {
f[i].LineNumber = lineNum
}
return f
}

func (ds *DependencyScanner) extractCargoUse(projectID, scanJobID int64, filePath string, lineNum int, line, ecosystem string) []models.DependencyFinding {
rest := strings.TrimPrefix(line, "use ")
if rest == line {
rest = strings.TrimPrefix(line, "extern crate ")
if rest == line {
return nil
}
}
// Extract top-level crate
pkgName := strings.Split(rest, "::")[0]
pkgName = strings.TrimSuffix(strings.TrimSpace(pkgName), ";")
return ds.analyzeImport(projectID, scanJobID, filePath, lineNum, pkgName, ecosystem)
}

func (ds *DependencyScanner) extractPHPUse(projectID, scanJobID int64, filePath string, lineNum int, line, ecosystem string) []models.DependencyFinding {
line = strings.TrimSuffix(line, ";")
rest := strings.TrimPrefix(line, "use ")
if rest == line {
return nil
}
parts := strings.Split(rest, "\\")
if len(parts) >= 2 {
vendor := parts[0]
pkgName := vendor + "\\" + parts[1]
f := ds.analyzeDependency(projectID, scanJobID, filePath, pkgName, "", ecosystem)
for i := range f {
f[i].LineNumber = lineNum
}
return f
}
return nil
}

// --- Helper functions ---

// detectEcosystem determines the package ecosystem from a file name.
func detectEcosystem(filename string) string {
switch filename {
case "package.json", "package-lock.json", "yarn.lock", ".npmrc":
return "npm"
case "go.mod", "go.sum":
return "go"
case "requirements.txt", "Pipfile", "Pipfile.lock":
return "pip"
case "Gemfile", "Gemfile.lock":
return "rubygems"
case "Cargo.toml", "Cargo.lock":
return "cargo"
case "composer.json", "composer.lock":
return "composer"
case "packages.config", "nuget.config":
return "nuget"
}
// Maven/Gradle — match by extension
if strings.HasSuffix(filename, "pom.xml") {
return "maven"
}
if filename == "build.gradle" || filename == "build.gradle.kts" || strings.HasSuffix(filename, ".gradle") {
return "gradle"
}
if strings.HasSuffix(filename, ".csproj") || strings.HasSuffix(filename, ".vbproj") || strings.HasSuffix(filename, ".fsproj") {
return "nuget"
}
return ""
}

// isSourceFile checks if a file extension corresponds to a source code file.
func isSourceFile(ext string) bool {
switch ext {
case ".js", ".jsx", ".ts", ".tsx", ".mjs", ".cjs":
return true
case ".py", ".pyw", ".pyx":
return true
case ".go":
return true
case ".java", ".kt", ".scala":
return true
case ".rb", ".rake":
return true
case ".rs":
return true
case ".php", ".phtml":
return true
case ".cs", ".vb", ".fs":
return true
case ".swift":
return true
case ".m", ".mm":
return true
case ".c", ".cpp", ".cc", ".cxx", ".h", ".hpp":
return true
default:
return false
}
}

// extractXMLValue extracts the text content between XML tags like <tag>value</tag>.
func extractXMLValue(line, tag string) string {
open := "<" + tag + ">"
close := "</" + tag + ">"
start := strings.Index(line, open)
if start < 0 {
return ""
}
start += len(open)
end := strings.Index(line[start:], close)
if end < 0 {
return ""
}
return strings.TrimSpace(line[start : start+end])
}

// extractXMLAttr extracts an XML attribute value like Include="value".
func extractXMLAttr(line, attr string) string {
search := attr + "=\""
start := strings.Index(line, search)
if start < 0 {
search = attr + "='"
start = strings.Index(line, search)
}
if start < 0 {
return ""
}
start += len(search)
endQuote := strings.IndexByte(line[start:], line[start-1])
if endQuote < 0 {
return ""
}
return line[start : start+endQuote]
}

// DependencyRisk converts a string risk level to a DependencyRiskLevel.
func DependencyRisk(level string) models.DependencyRiskLevel {
switch strings.ToLower(level) {
case "critical":
return models.DependencyRiskCritical
case "high":
return models.DependencyRiskHigh
case "medium":
return models.DependencyRiskMedium
case "low":
return models.DependencyRiskLow
default:
return models.DependencyRiskMedium
}
}
