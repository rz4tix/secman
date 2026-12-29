package scanner

import (
"bufio"
"encoding/json"
"fmt"
"log"
"path/filepath"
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

// scanRequirements parses pip requirements.txt.
func (ds *DependencyScanner) scanRequirements(projectID, scanJobID int64, filePath string, content []byte) []models.DependencyFinding {
var findings []models.DependencyFinding
scanner := bufio.NewScanner(strings.NewReader(string(content)))
for scanner.Scan() {
line := strings.TrimSpace(scanner.Text())
if line == "" || strings.HasPrefix(line, "#") || strings.HasPrefix(line, "-") {
continue
}
parts := strings.SplitN(line, "==", 2)
name := strings.TrimSpace(parts[0])
version := ""
if len(parts) == 2 {
version = strings.TrimSpace(parts[1])
}
findings = append(findings, ds.analyzeDependency(projectID, scanJobID, filePath, name, version, "pip")...)
}
return findings
}

// scanGoMod parses go.mod for dependencies.
func (ds *DependencyScanner) scanGoMod(projectID, scanJobID int64, filePath string, content []byte) []models.DependencyFinding {
var findings []models.DependencyFinding
scanner := bufio.NewScanner(strings.NewReader(string(content)))
for scanner.Scan() {
line := strings.TrimSpace(scanner.Text())
if strings.HasPrefix(line, "require (") || strings.HasPrefix(line, "require ") {
continue
}
parts := strings.Fields(line)
if len(parts) >= 2 && !strings.HasPrefix(line, "//") && !strings.HasPrefix(line, "(") && !strings.HasPrefix(line, ")") {
name := parts[0]
version := strings.TrimSuffix(parts[len(parts)-1], "// indirect")
version = strings.TrimSpace(version)
if version != "" && !strings.HasPrefix(version, "//") {
findings = append(findings, ds.analyzeDependency(projectID, scanJobID, filePath, name, version, "go")...)
}
}
}
return findings
}

// scanGemfile parses Gemfile for dependencies.
func (ds *DependencyScanner) scanGemfile(projectID, scanJobID int64, filePath string, content []byte) []models.DependencyFinding {
var findings []models.DependencyFinding
scanner := bufio.NewScanner(strings.NewReader(string(content)))
for scanner.Scan() {
line := strings.TrimSpace(scanner.Text())
if strings.HasPrefix(line, "gem ") {
parts := strings.Split(line, ",")
if len(parts) >= 1 {
name := strings.Trim(strings.TrimPrefix(parts[0], "gem "), "'\" ")
version := ""
if len(parts) >= 2 {
version = strings.Trim(strings.TrimPrefix(parts[1], "'"), "'\" ")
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
scanner := bufio.NewScanner(strings.NewReader(string(content)))
for scanner.Scan() {
line := strings.TrimSpace(scanner.Text())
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
scanner := bufio.NewScanner(strings.NewReader(string(content)))
var inDeps bool
for scanner.Scan() {
line := strings.TrimSpace(scanner.Text())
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
scanner := bufio.NewScanner(strings.NewReader(string(content)))
for scanner.Scan() {
line := strings.TrimSpace(scanner.Text())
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

for lineNum, line := range lines {
trimmed := strings.TrimSpace(line)

switch ext {
case ".js", ".jsx", ".ts", ".tsx":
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
// import "package"
if strings.HasPrefix(trimmed, "import ") || strings.HasPrefix(trimmed, "import (") {
findings = append(findings, ds.extractGoImport(projectID, scanJobID, filePath, lineNum+1, line, lines, "go")...)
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
pkgName := rest[start+1 : start+1+end]
if !strings.HasPrefix(pkgName, ".") && !strings.HasPrefix(pkgName, "/") {
// It's an external package
f := ds.analyzeDependency(projectID, scanJobID, filePath, pkgName, "", ecosystem)
for i := range f {
f[i].LineNumber = lineNum
}
return f
}
return nil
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
pkgName := rest[start+1 : start+1+end]
if !strings.HasPrefix(pkgName, ".") && !strings.HasPrefix(pkgName, "/") {
f := ds.analyzeDependency(projectID, scanJobID, filePath, pkgName, "", ecosystem)
for i := range f {
f[i].LineNumber = lineNum
}
return f
}
return nil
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
pkgName := rest[start+1 : start+1+end]
if !strings.HasPrefix(pkgName, ".") && !strings.HasPrefix(pkgName, "/") {
f := ds.analyzeDependency(projectID, scanJobID, filePath, pkgName, "", ecosystem)
for i := range f {
f[i].LineNumber = lineNum
}
return f
}
return nil
}

func (ds *DependencyScanner) extractPythonImport(projectID, scanJobID int64, filePath string, lineNum int, line, ecosystem string) []models.DependencyFinding {
// import X, from X import Y
line = strings.TrimSuffix(line, "\\n")
line = strings.TrimSuffix(line, "\n")
rest := strings.TrimPrefix(line, "from ")
if rest != line {
// from X import Y
parts := strings.Fields(rest)
if len(parts) > 0 {
pkgName := strings.Split(parts[0], ".")[0] // top-level package only
f := ds.analyzeDependency(projectID, scanJobID, filePath, pkgName, "", ecosystem)
for i := range f {
f[i].LineNumber = lineNum
}
return f
}
} else {
rest = strings.TrimPrefix(line, "import ")
if rest != line {
parts := strings.Split(rest, ",")
for _, p := range parts {
pkgName := strings.Fields(strings.TrimSpace(p))[0]
pkgName = strings.Split(pkgName, ".")[0]
if pkgName != "" {
f := ds.analyzeDependency(projectID, scanJobID, filePath, pkgName, "", ecosystem)
for i := range f {
f[i].LineNumber = lineNum
}
return f
}
}
}
}
return nil
}

func (ds *DependencyScanner) extractGoImport(projectID, scanJobID int64, filePath string, lineNum int, currentLine string, allLines []string, ecosystem string) []models.DependencyFinding {
var findings []models.DependencyFinding
trimmed := strings.TrimSpace(currentLine)

if strings.HasPrefix(trimmed, "import (") {
// Multi-line import block
for i := lineNum; i < len(allLines); i++ {
impLine := strings.TrimSpace(allLines[i])
if impLine == ")" {
break
}
if strings.HasPrefix(impLine, "\"") || strings.Contains(impLine, "\"") {
start := strings.Index(impLine, "\"")
end := strings.LastIndex(impLine, "\"")
if start >= 0 && end > start+1 {
pkgName := impLine[start+1 : end]
if !strings.HasPrefix(pkgName, "golang.org/") && !strings.HasPrefix(pkgName, ".") {
f := ds.analyzeDependency(projectID, scanJobID, filePath, pkgName, "", ecosystem)
for j := range f {
f[j].LineNumber = i + 1
}
findings = append(findings, f...)
}
}
}
}
} else if strings.HasPrefix(trimmed, "import ") && strings.Contains(trimmed, "\"") {
// Single-line import
start := strings.Index(trimmed, "\"")
end := strings.LastIndex(trimmed, "\"")
if start >= 0 && end > start+1 {
pkgName := trimmed[start+1 : end]
if !strings.HasPrefix(pkgName, "golang.org/") && !strings.HasPrefix(pkgName, ".") {
f := ds.analyzeDependency(projectID, scanJobID, filePath, pkgName, "", ecosystem)
for j := range f {
f[j].LineNumber = lineNum
}
findings = append(findings, f...)
}
}
}
return findings
}

func (ds *DependencyScanner) extractJavaImport(projectID, scanJobID int64, filePath string, lineNum int, line, ecosystem string) []models.DependencyFinding {
line = strings.TrimSuffix(line, ";")
rest := strings.TrimPrefix(line, "import ")
if rest != line {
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
pkgName = strings.TrimSpace(pkgName)
if pkgName == "" || pkgName == "std" || pkgName == "core" || pkgName == "alloc" {
return nil
}

f := ds.analyzeDependency(projectID, scanJobID, filePath, pkgName, "", ecosystem)
for i := range f {
f[i].LineNumber = lineNum
}
return f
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

// analyzeDependency checks a single dependency against known malicious lists, typosquatting, and suspicious patterns.
func (ds *DependencyScanner) analyzeDependency(projectID, scanJobID int64, filePath, name, version, ecosystem string) []models.DependencyFinding {
var findings []models.DependencyFinding

cleanName := strings.TrimSpace(name)
if cleanName == "" {
return nil
}

// 1. Check known malicious packages list
for _, malicious := range knownMaliciousPackages {
if malicious.Ecosystem != ecosystem {
continue
}
if strings.EqualFold(cleanName, malicious.Name) ||
strings.Contains(strings.ToLower(cleanName), strings.ToLower(malicious.Name)) {
riskLevel := DependencyRisk(malicious.RiskLevel)
findings = append(findings, models.DependencyFinding{
ProjectID:          projectID,
ScanJobID:          scanJobID,
FilePath:           filePath,
DependencyName:     cleanName,
DependencyType:     ecosystem,
VersionSpecified:   version,
RiskLevel:          riskLevel,
RiskReason:         malicious.Description,
IsMalicious:        true,
KnownMaliciousMatch: malicious.Name,
})
return findings // No need to check further if it's known malicious
}
}

// 2. Check suspicious patterns in name
for _, pattern := range suspiciousPkgPatterns {
if strings.Contains(strings.ToLower(cleanName), strings.ToLower(pattern.Pattern)) {
findings = append(findings, models.DependencyFinding{
ProjectID:        projectID,
ScanJobID:        scanJobID,
FilePath:         filePath,
DependencyName:   cleanName,
DependencyType:   ecosystem,
VersionSpecified: version,
RiskLevel:        DependencyRisk(pattern.RiskLevel),
RiskReason:       pattern.Description,
IsMalicious:      false,
})
break
}
}

if len(findings) > 0 {
return findings
}

// 3. Check typosquatting against popular packages
popular, ok := popularPackages[ecosystem]
if !ok {
return nil
}

for _, popularPkg := range popular {
if strings.EqualFold(cleanName, popularPkg) {
continue // Exact match is legitimate
}
if isTyposquatting(cleanName, popularPkg) {
findings = append(findings, models.DependencyFinding{
ProjectID:        projectID,
ScanJobID:        scanJobID,
FilePath:         filePath,
DependencyName:   cleanName,
DependencyType:   ecosystem,
VersionSpecified: version,
RiskLevel:        models.DependencyRiskHigh,
RiskReason:       fmt.Sprintf("Typosquatting of popular package '%s' — possible supply-chain attack", popularPkg),
IsMalicious:      false,
})
return findings
}
}

// 4. Check for personal/individual developer repo patterns
// Detects dependencies that might come from a developer's personal repository
// which could later be claimed for payment if the developer leaves
if isPersonalRepoPackage(cleanName, version) {
findings = append(findings, models.DependencyFinding{
ProjectID:        projectID,
ScanJobID:        scanJobID,
FilePath:         filePath,
DependencyName:   cleanName,
DependencyType:   ecosystem,
VersionSpecified: version,
RiskLevel:        models.DependencyRiskMedium,
RiskReason:       "Package name matches personal/individual developer patterns — possible personal repo dependency",
IsMalicious:      false,
})
}

return findings
}

// isPersonalRepoPackage checks if a package name matches patterns commonly used by
// individual developers for personal projects (not official/organizational packages).
// This helps detect dependencies that a developer may have created personally and
// could later claim ownership/payment for.
func isPersonalRepoPackage(name, version string) bool {
lower := strings.ToLower(name)

// Common personal/individual naming patterns:
personalPatterns := []string{
"-util", "-utils", "-helper", "-helpers", "-lib", "-libs",
"-tool", "-tools", "-kit", "-custom", "-private",
"-dev", "-test", "-playground", "-sandbox", "-scratch",
"-draft", "-experiment", "-trial", "-prototype",
"-mono", "-micro", "-boilerplate", "-starter", "-template",
"-play", "-demo", "-sample", "-tutorial", "-example",
"-internal", "-personal", "-my", "-own",
"-fork", "-patch", "-hack", "-unofficial",
// Common firstname/lastname separator patterns
".utils", ".helpers", ".tools", ".lib",
// Personal project markers
"_test", "_dev", "_private",
}

for _, p := range personalPatterns {
if strings.Contains(lower, p) {
return true
}
}

// Check for single-word names that look like usernames (typical for personal repos)
// e.g., "johndoe-utils", "johns-lib" -> contains developer-like segments
words := strings.FieldsFunc(lower, func(r rune) bool {
return r == '-' || r == '_' || r == '.'
})

for _, word := range words {
// Very short words are likely not usernames
if len(word) < 3 {
continue
}
// Check if word looks like a name with common developer suffixes
if strings.HasSuffix(word, "dev") || strings.HasSuffix(word, "app") ||
strings.HasSuffix(word, "pro") || strings.HasSuffix(word, "io") ||
strings.HasSuffix(word, "lab") {
return true
}
// Check for names containing numbers (common in forked/personal repos)
if containsDigits(word) && !isVersionLike(word) {
return true
}
}

// Check version string for git references to personal accounts
if strings.Contains(version, "github.com/") {
parts := strings.Split(version, "/")
// github.com/{user}/{repo}
for i, part := range parts {
if part == "github.com" && i+2 < len(parts) {
user := parts[i+1]
// Single-word user names without org prefixes are suspicious
if !strings.Contains(user, "/") && !strings.Contains(user, ".") {
return true
}
}
}
}

// Check for packages installed directly from source control URLs (not from registries)
if strings.HasPrefix(version, "git+") || strings.HasPrefix(version, "git://") ||
strings.HasPrefix(version, "http://") || strings.HasPrefix(version, "https://") {
return true
}

return false
}

// containsDigits checks if a string contains any digit characters.
func containsDigits(s string) bool {
for _, c := range s {
if c >= '0' && c <= '9' {
return true
}
}
return false
}

// isVersionLike checks if a string looks like a semver version.
func isVersionLike(s string) bool {
parts := strings.Split(s, ".")
if len(parts) >= 2 {
for _, p := range parts {
if !containsOnlyDigits(p) {
return false
}
}
return true
}
return false
}

// containsOnlyDigits checks if a string contains only digits.
func containsOnlyDigits(s string) bool {
if len(s) == 0 {
return false
}
for _, c := range s {
if c < '0' || c > '9' {
return false
}
}
return true
}

// isTyposquatting checks if a name is a typosquatting variant of a popular package.
func isTyposquatting(name, popular string) bool {
n1 := strings.ToLower(name)
n2 := strings.ToLower(popular)

if n1 == n2 {
return false // exact match is not squating
}

// Levenshtein distance ≤ 2 counts as typosquatting
if levenshteinDistance(n1, n2) <= 2 {
return true
}

// Check common typosquatting techniques:
// 1. Double letters (gulpp vs gulp)
if strings.HasPrefix(n1, n2) && len(n1) == len(n2)+1 && n1[len(n2):] == string(n2[len(n2)-1]) {
return true
}
// 2. Missing letters (lodahs vs lodash)
if strings.HasPrefix(n2, n1) && len(n2) == len(n1)+1 {
return true
}
// 3. Substitution with similar characters (rn vs m, etc.)
if len(n1) == len(n2) {
diffs := 0
for i := 0; i < len(n1); i++ {
if n1[i] != n2[i] {
diffs++
}
}
if diffs == 1 {
return true
}
}

return false
}

// levenshteinDistance computes the edit distance between two strings.
func levenshteinDistance(s, t string) int {
if len(s) == 0 {
return len(t)
}
if len(t) == 0 {
return len(s)
}

d := make([][]int, len(s)+1)
for i := range d {
d[i] = make([]int, len(t)+1)
d[i][0] = i
}
for j := 0; j <= len(t); j++ {
d[0][j] = j
}

for i := 1; i <= len(s); i++ {
for j := 1; j <= len(t); j++ {
cost := 1
if s[i-1] == t[j-1] {
cost = 0
}
d[i][j] = min3(d[i-1][j]+1, d[i][j-1]+1, d[i-1][j-1]+cost)
}
}
return d[len(s)][len(t)]
}

// min3 returns the minimum of three integers.
func min3(a, b, c int) int {
if a < b {
if a < c {
return a
}
return c
}
if b < c {
return b
}
return c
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

// InsertDependencyFindings saves dependency findings to the database.
func (ds *DependencyScanner) InsertDependencyFindings(findings []models.DependencyFinding) error {
if len(findings) == 0 {
return nil
}
for _, f := range findings {
var err error
if ds.db.Type == "postgres" {
_, err = ds.db.Exec(
`INSERT INTO dependency_findings 
(project_id, scan_job_id, file_path, line_number, dependency_name, dependency_type, 
 version_specified, risk_level, risk_reason, is_malicious, known_malicious_match)
VALUES ($1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11)
ON CONFLICT DO NOTHING`,
f.ProjectID, f.ScanJobID, f.FilePath, f.LineNumber, f.DependencyName,
f.DependencyType, f.VersionSpecified, f.RiskLevel, f.RiskReason,
f.IsMalicious, f.KnownMaliciousMatch,
)
} else {
_, err = ds.db.Exec(
`INSERT OR IGNORE INTO dependency_findings 
(project_id, scan_job_id, file_path, line_number, dependency_name, dependency_type,
 version_specified, risk_level, risk_reason, is_malicious, known_malicious_match)
VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)`,
f.ProjectID, f.ScanJobID, f.FilePath, f.LineNumber, f.DependencyName,
f.DependencyType, f.VersionSpecified, f.RiskLevel, f.RiskReason,
f.IsMalicious, f.KnownMaliciousMatch,
)
}
if err != nil {
log.Printf("[DependencyScanner] Error inserting dependency finding: %v", err)
}
}
return nil
}
