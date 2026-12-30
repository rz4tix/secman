package scanner

import (
	"log"
	"runtime/debug"
	"time"

	"github.com/rz4tix/secman/internal/database"
	"github.com/rz4tix/secman/internal/models"
)

// ScanJob represents a job extracted from the database.
type ScanJob struct {
	ID        int64
	ProjectID int64
	Branch    string
	ScanType  string
	Status    models.ScanStatus
	CreatedAt time.Time
}

// Worker processes scan jobs from the database.
type Worker struct {
	db      *database.DB
	scanner *Scanner
	quit    chan struct{}
}

// NewWorker creates a new scan worker.
func NewWorker(db *database.DB, scanner *Scanner) *Worker {
	return &Worker{
		db:      db,
		scanner: scanner,
		quit:    make(chan struct{}),
	}
}

// Start begins the worker loop that polls for pending scan jobs.
func (w *Worker) Start(interval time.Duration) {
	log.Printf("[Worker] Starting scan worker (poll interval: %v)", interval)
	w.failInterruptedJobs()
	go func() {
		ticker := time.NewTicker(interval)
		defer ticker.Stop()

		// Do an immediate check on startup
		w.processPendingJobs()

		for {
			select {
			case <-ticker.C:
				w.processPendingJobs()
			case <-w.quit:
				log.Println("[Worker] Scan worker stopped")
				return
			}
		}
	}()
}

// Stop signals the worker to stop.
func (w *Worker) Stop() {
	close(w.quit)
}

// failInterruptedJobs closes jobs left "scanning" by a process that stopped.
// They would otherwise block new scans of the project.
func (w *Worker) failInterruptedJobs() {
	now := time.Now()
	_, err := w.db.Exec(w.db.Rebind(
		`UPDATE repositories SET scan_status = 'failed', updated_at = ?
		 WHERE project_id IN (SELECT project_id FROM scan_jobs WHERE status = 'scanning' AND scan_type = 'standard')`), now)
	if err != nil {
		log.Printf("[Worker] Error resetting interrupted repositories: %v", err)
	}
	_, err = w.db.Exec(w.db.Rebind(
		`UPDATE scan_jobs SET status = 'failed', completed_at = ?, error_message = 'Interrupted by a server restart'
		 WHERE status = 'scanning'`), now)
	if err != nil {
		log.Printf("[Worker] Error resetting interrupted jobs: %v", err)
	}
}

// processPendingJobs checks for pending scan jobs and processes them.
func (w *Worker) processPendingJobs() {
	jobs, err := w.fetchPendingJobs()
	if err != nil {
		log.Printf("[Worker] Error fetching pending jobs: %v", err)
		return
	}

	if len(jobs) == 0 {
		return
	}

	log.Printf("[Worker] Found %d pending scan job(s)", len(jobs))

	for _, job := range jobs {
		log.Printf("[Worker] Processing scan job %d (project %d)", job.ID, job.ProjectID)

		// Check if cancelled before starting
		if w.scanner.isJobCancelled(job.ID) {
			log.Printf("[Worker] Job %d was cancelled before processing — skipping", job.ID)
			continue
		}

		w.processJob(job)
	}
}

// fetchPendingJobs retrieves pending scan jobs from the database.
func (w *Worker) fetchPendingJobs() ([]ScanJob, error) {
	rows, err := w.db.Query(
		`SELECT id, project_id, status, created_at, COALESCE(branch, ''), scan_type
		 FROM scan_jobs
		 WHERE status = 'pending'
		 ORDER BY created_at ASC
		 LIMIT 10`)
	if err != nil {
		return nil, err
	}
	defer rows.Close()

	var jobs []ScanJob
	for rows.Next() {
		var job ScanJob
		if err := rows.Scan(&job.ID, &job.ProjectID, &job.Status, &job.CreatedAt, &job.Branch, &job.ScanType); err != nil {
			log.Printf("[Worker] Error scanning job row: %v", err)
			continue
		}
		jobs = append(jobs, job)
	}
	return jobs, rows.Err()
}

// finish records a job's outcome. An external source scan says nothing about
// the project's security scan, so only the job is updated for it.
func (w *Worker) finish(job ScanJob, status, message string) {
	if job.ScanType == models.ScanTypeExternalSource {
		now := time.Now()
		w.scanner.updateJobStatus(job.ID, status, &now, message)
		return
	}
	w.scanner.finish(job.ProjectID, job.ID, status, message)
}

// processJob processes a single scan job. A panic fails that job only; without
// this it would stop the whole server.
func (w *Worker) processJob(job ScanJob) {
	defer func() {
		if p := recover(); p != nil {
			log.Printf("[Worker] Scan job %d crashed: %v\n%s", job.ID, p, debug.Stack())
			w.finish(job, "failed", "Internal error while scanning, see the server log")
		}
	}()

	// Get project info from the database
	var gitlabID int
	var defaultBranch string
	err := w.db.QueryRow(w.db.Rebind(
		`SELECT p.gitlab_id, COALESCE(p.default_branch, 'main')
		 FROM gitlab_projects p
		 WHERE p.id = ?`), job.ProjectID).Scan(&gitlabID, &defaultBranch)
	if err != nil {
		log.Printf("[Worker] Error fetching project %d: %v", job.ProjectID, err)
		w.finish(job, "failed", "Project not found")
		return
	}

	// Use branch from job if set, otherwise fall back to default branch
	branch := job.Branch
	if branch == "" {
		branch = defaultBranch
		_, err := w.db.Exec(w.db.Rebind("UPDATE scan_jobs SET branch = ? WHERE id = ?"), branch, job.ID)
		if err != nil {
			log.Printf("[Worker] Error recording branch of job %d: %v", job.ID, err)
		}
	}

	if job.ScanType == models.ScanTypeExternalSource {
		w.scanner.ScanExternalSources(job.ProjectID, job.ID, gitlabID, branch)
		return
	}

	// Ensure repository record exists
	w.ensureRepository(job.ProjectID)

	// Quick check if the repository has any files — skip empty repos
	client, clientErr := w.scanner.getClient(w.scanner.fallback)
	if clientErr == nil && client != nil {
		tree, treeErr := client.GetRepositoryTree(gitlabID, "", branch)
		if treeErr != nil {
			log.Printf("[Worker] Error checking tree for project %d (branch: %s): %v", job.ProjectID, branch, treeErr)
			// Fall through and let ScanProject handle the error
		} else if len(tree) == 0 {
			log.Printf("[Worker] Skipping scan for project %d (branch: %s) — no files found", job.ProjectID, branch)
			w.finish(job, "skipped", "No source files found in this repository branch")
			return
		}
	}

	// Run the scan
	if _, err := w.scanner.ScanProject(job.ProjectID, job.ID, gitlabID, branch); err != nil {
		log.Printf("[Worker] Scan failed for project %d (branch: %s): %v", job.ProjectID, branch, err)
		// Job status already set to failed by ScanProject
	}
}

// ensureRepository ensures a repository record exists for the project.
func (w *Worker) ensureRepository(projectID int64) {
	_, err := w.db.Exec(w.db.Rebind(
		`INSERT INTO repositories (project_id, scan_status)
		 VALUES (?, 'pending')
		 ON CONFLICT (project_id) DO NOTHING`), projectID)
	if err != nil {
		log.Printf("[Worker] Error ensuring repository for project %d: %v", projectID, err)
	}
}
