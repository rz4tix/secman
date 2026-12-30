package scanner

// Dependency files are read by internal/deps, which says where each dependency
// comes from and what the policy thinks of that. This file feeds it the files of
// a scan and asks the public services about what it found.

import (
	"context"
	"errors"
	"fmt"
	"log"
	"strings"

	"github.com/rz4tix/secman/internal/deps"
	"github.com/rz4tix/secman/internal/gitlab"
)

// Limits on the dependency files of one scan.
const (
	maxDependencyFiles = 1000
	maxIncludedFiles   = 100
	maxProblemsListed  = 5
)

// SetLookups looks packages up at deps.dev and OSV, which sends the names and
// versions of public packages to those services.
func (s *Scanner) SetLookups(client *deps.Client) {
	s.lookups = client
}

// dependencyFile reports what a file means for dependency analysis. Copies of
// other projects are not looked at.
func dependencyFile(filePath string) deps.FileKind {
	if isVendored(filePath) {
		return deps.NotDependencyFile
	}
	return deps.Kind(filePath)
}

// fileReader reads the files of one commit within the limits of a scan.
type fileReader struct {
	client           *gitlab.Client
	project          int
	ref              string
	left             int64 // bytes that may still be read
	tooLarge, failed int
}

var errSizeLimit = errors.New("the size limit of a scan was reached")

func (f *fileReader) read(filePath string) ([]byte, error) {
	content, err := f.client.GetFileRawContent(f.project, filePath, f.ref)
	switch {
	case errors.Is(err, gitlab.ErrTooLarge):
		f.tooLarge++
	case errors.Is(err, context.DeadlineExceeded): // reported as a timeout
	case err != nil:
		log.Printf("[Scanner] Error reading %q: %v", filePath, err)
		f.failed++
	default:
		if f.left -= int64(len(content)); f.left < 0 {
			return nil, errSizeLimit
		}
	}
	return content, err
}

// addDependencyFile keeps what a dependency file says, up to a number of files.
func (r *scanResult) addDependencyFile(filePath string, content []byte) {
	if len(r.files) >= maxDependencyFiles {
		r.dependenciesCut[filePath] = true
		r.unfollowed = true // what it includes is not known
		return
	}
	r.files = append(r.files, deps.Parse(filePath, content))
}

// followIncludes reads the files that requirements files include, whatever
// their names are.
func (r *scanResult) followIncludes(ctx context.Context, reader *fileReader) {
	parsed := map[string]bool{}
	for _, file := range r.files {
		parsed[file.File] = true
	}
	included := 0
	for i := 0; i < len(r.files); i++ { // included files may include more
		from := r.files[i].File
		r.unfollowed = r.unfollowed || r.files[i].IncludesCut
		for _, include := range r.files[i].Includes {
			if parsed[include.Path] {
				continue
			}
			parsed[include.Path] = true
			if r.present != nil && !r.present[include.Path] {
				r.problems = append(r.problems, from+": includes "+include.Path+", which is not in the repository")
				continue
			}
			if included++; included > maxIncludedFiles {
				r.unfollowed = true
				r.notes = append(r.notes, fmt.Sprintf("only %d included files were read", maxIncludedFiles))
				return
			}
			content, err := reader.read(include.Path)
			if errors.Is(err, errSizeLimit) || ctx.Err() != nil {
				r.stopped = "stopped at a limit while reading included files"
				return
			}
			if err != nil {
				continue
			}
			r.files = append(r.files, deps.ParseIncluded(include.Path, content, include.Constraint))
			r.read[include.Path] = true
		}
	}
}

// supersededDependencies is superseded for stored dependencies. A file that was
// only read because another one included it is no longer looked at once the
// include is gone.
func (r *scanResult) supersededDependencies(filePath string) bool {
	if r.dependenciesCut[filePath] {
		return false
	}
	return r.superseded(filePath) || (r.complete && dependencyFile(filePath) == deps.NotDependencyFile)
}

// analyzeDependencies combines the dependency files and looks up what may be
// looked up.
func (s *Scanner) analyzeDependencies(ctx context.Context, r *scanResult) {
	r.dependencies = deps.Resolve(r.files)
	if len(r.dependencies) > maxDependenciesScan {
		for _, d := range r.dependencies[maxDependenciesScan:] {
			r.dependenciesCut[d.File] = true
		}
		r.dependencies = r.dependencies[:maxDependenciesScan]
	}
	if n := len(r.dependenciesCut); n > 0 {
		r.notes = append(r.notes, fmt.Sprintf("the limit of %d dependencies or %d dependency files was reached in %d file(s)",
			maxDependenciesScan, maxDependencyFiles, n))
	}

	for _, file := range r.files {
		for _, problem := range file.Problems {
			r.problems = append(r.problems, file.File+": "+problem)
		}
	}
	if n := len(r.problems); n > 0 {
		listed := strings.Join(r.problems[:min(n, maxProblemsListed)], "; ")
		if n > maxProblemsListed {
			listed += fmt.Sprintf("; and %d more", n-maxProblemsListed)
		}
		r.notes = append(r.notes, "not every dependency file was understood ("+listed+")")
	}

	if s.lookups == nil && s.osv == nil {
		return
	}
	// The policy says which names are internal. Without it nothing is sent.
	policy, err := s.dependencyStore.Policy()
	if err != nil {
		log.Printf("[Scanner] Error reading the dependency policy: %v", err)
		r.notes = append(r.notes, "the dependency policy could not be read, no package was looked up")
		r.keepVulnerabilities = true
		return
	}
	r.sendable = deps.PublicNames(r.dependencies, policy.Private)
	if s.lookups != nil {
		r.notes = append(r.notes, s.lookups.Check(ctx, r.dependencies, policy.Private)...)
	}
}
