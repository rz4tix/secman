package scanner

import (
	"log"
	"time"

	"github.com/rz4tix/secman/internal/database"
	"github.com/rz4tix/secman/internal/models"
)

// ScanJob represents a job extracted from the database.
type ScanJob struct {
	ID        int64
	ProjectID int64
	Branch    string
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
		var jobStatus string
		err := w.db.QueryRow("SELECT status FROM scan_jobs WHERE id = $1", job.ID).Scan(&jobStatus)
		if err == nil && jobStatus == "cancelled" {
			log.Printf("[Worker] Job %d was cancelled before processing — skipping", job.ID)
			continue
		}

		w.processJob(job)
	}
}

// fetchPendingJobs retrieves pending scan jobs from the database.
func (w *Worker) fetchPendingJobs() ([]ScanJob, error) {
	rows, err := w.db.Query(
		`SELECT id, project_id, status, created_at, COALESCE(branch, '') 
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
		if err := rows.Scan(&job.ID, &job.ProjectID, &job.Status, &job.CreatedAt, &job.Branch); err != nil {
			log.Printf("[Worker] Error scanning job row: %v", err)
			continue
		}
		jobs = append(jobs, job)
	}
	return jobs, rows.Err()
}

// processJob processes a single scan job.
func (w *Worker) processJob(job ScanJob) {
	// Get project info from the database
	var gitlabID int
	var defaultBranch string
	err := w.db.QueryRow(
		`SELECT p.gitlab_id, COALESCE(p.default_branch, 'main')
		 FROM gitlab_projects p
		 WHERE p.id = $1`, job.ProjectID).Scan(&gitlabID, &defaultBranch)
	if err != nil {
		log.Printf("[Worker] Error fetching project %d: %v", job.ProjectID, err)
		w.scanner.updateJobStatus(job.ID, "failed", nil, "Project not found: "+err.Error())
		return
	}

	// Use branch from job if set, otherwise fall back to default branch
	branch := job.Branch
	if branch == "" {
		branch = defaultBranch
	}

	// Ensure repository record exists
	w.ensureRepository(job.ProjectID)

	// Quick check if the repository has any files — skip empty repos
	client, clientErr := w.scanner.getClient(nil)
	if clientErr == nil && client != nil {
		tree, treeErr := client.GetRepositoryTree(gitlabID, "", branch)
		if treeErr != nil {
			log.Printf("[Worker] Error checking tree for project %d (branch: %s): %v", job.ProjectID, branch, treeErr)
			// Fall through and let ScanProject handle the error
		} else if len(tree) == 0 {
			log.Printf("[Worker] Skipping scan for project %d (branch: %s) — no files found", job.ProjectID, branch)
			w.scanner.updateJobStatus(job.ID, "skipped", nil, "No source files found in this repository branch")
			return
		}
	}

	// Run the scan
	_, err = w.scanner.ScanProject(job.ProjectID, job.ID, gitlabID, branch)
	if err != nil {
		log.Printf("[Worker] Scan failed for project %d (branch: %s): %v", job.ProjectID, branch, err)
		// Job status already set to failed by ScanProject
	}
}

// ensureRepository ensures a repository record exists for the project.
func (w *Worker) ensureRepository(projectID int64) {
	_, err := w.db.Exec(
		`INSERT INTO repositories (project_id, scan_status)
		 VALUES ($1, 'pending')
		 ON CONFLICT (project_id) DO NOTHING`, projectID)
	if err != nil {
		log.Printf("[Worker] Error ensuring repository for project %d: %v", projectID, err)
	}
}
