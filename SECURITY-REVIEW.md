# SecMan security review

**Date:** 2026-12-30 · **Commit:** `2465289` · **Scope:** whole repository (Go backend, React frontend, Docker, nginx, dependencies, git history)

> The problems below exist in commit `2465289`, including any deployment built from it. The fixes described under "Fix status" are not committed. Do not commit this file to a public repository until every deployment is upgraded.

## Fix status

All 15 findings were addressed in the working tree on 2026-12-30. The sections after this one describe the code **before** the fixes, so their line links no longer match.

| ID | Status | What changed |
|----|--------|--------------|
| S-01 | Fixed | Registration route removed. |
| S-02 | Fixed | Empty entries skipped; a panic fails one file or job, not the process; interrupted jobs are failed at startup. |
| S-03 | Fixed | Admin only; URLs validated; link-local and metadata addresses refused when connecting; no upstream bodies returned. Private addresses stay allowed for self-hosted services. |
| S-04 | Fixed | Tokens carry their use, a unique ID and a session ID. |
| S-05 | Fixed | Sessions end on password reset, role change and deletion, including access tokens already issued. |
| S-06 | Fixed | An admin is created only when none exists, with a `DEFAULT_PASSWORD` the operator chooses. `admin123` is refused for a new admin and reported for an existing one. |
| S-07 | Fixed | Values masked before storage; stored rows redacted by a migration. **Rotate secrets that the old version found**, because it exposed them. |
| S-08 | Fixed | Sync, scan, cancel and LLM summary are admin only. |
| S-09 | Fixed | Users see only projects an admin assigns to them (`PROJECT_ACCESS=assigned`, the default). This is not derived from GitLab permissions. |
| S-10 | Fixed | HTTPS only; API port bound to `127.0.0.1`; no built-in passwords in Compose. An existing database keeps the password it was created with. |
| S-11 | Fixed | 5 failures per user and address, 30 per address, in 15 minutes. Kept in memory per process. Docker Desktop may show all clients as one address. |
| S-12 | Fixed | AES-256-GCM with `SECRETS_KEY`; existing rows are encrypted at startup. |
| S-13 | Fixed | Limits on requests, files, GitLab and LLM responses and branch size; server timeouts. |
| S-14 | Fixed | Secret length check, trusted-proxy handling, token re-entry on URL change, non-root container, `.dockerignore`, pinned nginx, CSP and HSTS, no tokens in `localStorage`. |
| S-15 | Improved | Whole tree scanned, more file types, narrower suppression, corrected built-in list, opt-in OSV. It is still a pattern scanner that reads manifests, not lock files: a clean result is not proof. |

**Verified by:** `go test -race ./...` (SQLite); API tests on PostgreSQL 18; 90 seconds of parser fuzzing; upgrade of SQLite and PostgreSQL databases created by the original code; the Compose stack in a browser with a fake GitLab; `govulncheck` and `npm audit` (no known vulnerabilities).

**Not verified:** a real GitLab or LLM provider, the OSV client against the live service, a Linux Docker host, and remote clients.

Refresh and logout now use a cookie, so the "CSRF: not applicable" note below no longer holds. Both require `SameSite=Strict` cookies and a custom header.

## Summary (before the fixes)

**SecMan should not be reachable by untrusted people in its current state.** Anyone who can reach the API can create an account and read every finding, including detected secrets. Separately, a one-line file in a scanned repository crashes the server.

| ID | Severity | Issue | Evidence |
|----|----------|-------|----------|
| S-01 | Critical | Open registration gives anyone access to all scan data | Reproduced |
| S-02 | High | A file in a scanned repository crashes the server | Reproduced |
| S-03 | High | Any user can make the server request any URL (SSRF) | Reproduced |
| S-04 | High | Refresh tokens work as access tokens and survive logout | Reproduced |
| S-05 | High | Access is not revoked on password reset, demotion or deletion | Reproduced |
| S-06 | High | `admin` / `admin123` is recreated after renaming the admin | Reproduced |
| S-07 | High | Detected secrets are stored and shown to every user | Reproduced |
| S-08 | Medium | Normal users can sync, scan, cancel and spend LLM calls | Reproduced |
| S-09 | Medium | Users see all projects, whatever their GitLab permissions | Code |
| S-10 | Medium | Unsafe deployment defaults | Code |
| S-11 | Medium | No limit on password guessing | Reproduced |
| S-12 | Medium | GitLab tokens and LLM keys stored unencrypted | Code |
| S-13 | Medium | No size limits on requests or fetched files | Partly reproduced |
| S-14 | Low | Hardening gaps | Code |
| S-15 | Assurance | The scanner misses secrets it should find | Code and test |

## Findings

### S-01 Critical: open registration

**Where:** [router.go:55](internal/api/router.go#L55)

`POST /api/v1/auth/register` needs no authentication. The new account can read all findings, dependencies, projects and connection URLs, and can use everything in S-03 and S-08. The web UI has no registration screen, so this route looks unintended, although the README lists it.

**Fix:** remove the route, or put it behind a setting that is off by default. Admins can already create users.

### S-02 High: repository content crashes the server

**Where:** [dependency.go:493](internal/scanner/dependency.go#L493), [worker.go:39](internal/scanner/worker.go#L39)

A `.py` file at the repository root containing the line `import ,` causes `index out of range` in `extractPythonImport`. The worker goroutine has no `recover`, so the whole process exits, API included. Anyone who can commit to a scanned repository can do this. The next scan of that branch crashes it again. With SQLite the server then cannot restart, because migrations fail on a second start ([migrations.go:302](internal/database/migrations.go#L302)).

**Fix:** skip empty entries before indexing `strings.Fields(...)`. Also add `recover` around each job and mark the job failed.

### S-03 High: server-side request forgery

**Where:** [gitlab_connections.go:248](internal/api/handlers/gitlab_connections.go#L248), [client.go:301](internal/gitlab/client.go#L301)

`POST /api/v1/gitlab-connections/test` is open to any user. A URL ending in `?x=` turns the appended `/api/v4/user` into a query value, so the caller controls host, path and query. In the test, an internal server received the chosen path and its `403` body came back to a normal user. Bodies of `200` responses are not returned, but the caller still learns that the address answered.

**Fix:** make the route admin-only, reject URLs with a query or fragment, and do not return upstream bodies. Self-hosted GitLab often lives on private addresses, so block loopback and link-local rather than all private ranges.

### S-04 High: refresh and access tokens are interchangeable

**Where:** [jwt.go:42](internal/auth/jwt.go#L42), [middleware/auth.go:42](internal/api/middleware/auth.go#L42)

Both tokens carry identical claims apart from expiry. A refresh token is accepted on admin routes for 7 days, and still is after logout. Identical claims also make two logins within one second produce the same token, so the second fails (18 of 20 in a loop).

**Fix:** add a token type claim and a unique `jti`. Accept only access tokens in the middleware and only refresh tokens at `/auth/refresh`.

### S-05 High: access is not revoked

**Where:** [service.go:159](internal/auth/service.go#L159), [service.go:475](internal/auth/service.go#L475), [service.go:495](internal/auth/service.go#L495), [db.go:52](internal/database/db.go#L52)

- After an admin resets a password, the old refresh token still works. Changing your own password does not end other sessions either.
- A demoted admin refreshes and stays admin, because the role is copied from the old token.
- **SQLite:** a deleted admin can still refresh, list users and create a new admin. `PRAGMA foreign_keys` is set on only one pooled connection, and connections are recycled every 5 minutes, so sessions are not cascade-deleted. The test forced that recycling.
- **PostgreSQL** (from code): sessions are removed with the user, but the access token stays valid for up to 15 minutes.

**Fix:** delete the user's sessions on password change, role change and deletion. Read the role from the database at refresh and in the admin check. For SQLite, enable foreign keys in the DSN (`_foreign_keys=1`) so every connection has it.

### S-06 High: default admin comes back

**Where:** [service.go:234](internal/auth/service.go#L234)

`CreateDefaultAdmin` only checks whether the configured *username* exists. If you rename `admin`, a good practice, the next startup creates `admin` / `admin123` again with admin rights. This assumes startup calls the function, as its purpose suggests; `main.go` is not in the repository.

**Fix:** create it only when no admin exists. Require `DEFAULT_PASSWORD`, or generate a random one and print it once.

### S-07 High: detected secrets are copied and exposed

**Where:** [secret.go:134](internal/scanner/secret.go#L134), [secret.go:189](internal/scanner/secret.go#L189)

Matches of 20 characters or fewer are stored whole (a full AWS access key in the test). Longer ones keep 20 characters. Every signed-in user can read them, so the scanner spreads the secrets it finds.

**Fix:** store a short masked prefix and a hash for matching. Purge or re-mask existing rows.

### S-08 Medium: no role check on actions

**Where:** [router.go:85](internal/api/router.go#L85)

A normal user can call project sync, scan, scan-all, job cancel, cancel-all and LLM summary. Cancel-all lets any user stop security scanning. The README marks sync and scan start as admin-only.

**Fix:** require admin, or add an operator role.

### S-09 Medium: no per-project access control

All findings are fetched with one stored GitLab token and shown to every SecMan user, including people with no access to that project in GitLab.

**Fix:** decide whether this is intended. If not, map project visibility to users or teams.

### S-10 Medium: deployment defaults

**Where:** [docker-compose.yml](docker-compose.yml), [nginx.conf](nginx.conf)

- nginx serves plain HTTP only, so passwords and tokens cross the network unencrypted.
- The API port 8080 is published on all interfaces, bypassing nginx.
- `admin123` and `secman123` are silent defaults. PostgreSQL itself is correctly bound to `127.0.0.1`.

**Fix:** terminate TLS, stop publishing 8080 (or bind it to `127.0.0.1`), and make both passwords required.

### S-11 Medium: unlimited password guessing

60 wrong passwords in a row were all processed, with no delay, lockout or `429`.

**Fix:** throttle by IP and username, in the app or with nginx `limit_req`.

### S-12 Medium: stored credentials are not encrypted

The `token` column in `gitlab_connections` and `api_key` in `llm_providers` are plain text. A database copy gives GitLab access. The API correctly never returns them.

**Fix:** encrypt with a key supplied through the environment.

### S-13 Medium: no size limits

**Where:** [response.go:36](internal/api/response/response.go#L36), [client.go:304](internal/gitlab/client.go#L304)

An unauthenticated 30 MB login body was read and processed. Behind nginx its 1 MB default applies, but port 8080 does not go through nginx. From code: repository files and LLM responses are read without a cap, and `SCAN_MAX_REPO_SIZE` is unused.

**Fix:** use `http.MaxBytesReader` and `io.LimitReader`, and set server timeouts when `main.go` is restored.

### S-14 Low: hardening

- Any non-empty JWT secret is accepted except the placeholder. Require at least 32 random bytes.
- `RealIP` trusts `X-Forwarded-For` from any caller, so logged IPs can be faked.
- Editing only a connection or provider URL sends the stored token to the new address. Require the token again.
- The container runs as root, there is no `.dockerignore`, and `nginx:alpine` is unpinned.
- No Content-Security-Policy or HSTS; tokens are kept in `localStorage`.
- Normal users can read GitLab and LLM endpoint URLs.

### S-15 Assurance: a clean scan proves little

- Only the repository root is read, up to 100 entries ([scanner.go:123](internal/scanner/scanner.go#L123)). Reproduced.
- `.pem`, `.key`, `.env.local` and `.env.production` files are never checked for secrets ([secret.go:97](internal/scanner/secret.go#L97)).
- Any line containing "example" or "sample" is ignored, which also lets someone hide a secret with a comment ([secret.go:171](internal/scanner/secret.go#L171)).
- Single-line `require` statements in `go.mod` are skipped.
- The vulnerability list has 12 hard-coded entries.

**Fix:** walk the whole tree with pagination, broaden the file list, narrow the suppression to the matched value, and use a maintained source such as OSV.

## Checked, no problem found

- **SQL injection:** user input is passed as parameters; injection probes returned no rows.
- **Token forgery:** `alg=none` and wrong-secret tokens were rejected.
- **Admin routes:** all 12 admin-only routes returned `403` to a normal user (41 routes tested anonymously and as a user).
- **Credential leakage:** password hashes, GitLab tokens and LLM keys are not in API responses; request logs omit bodies and tokens.
- **XSS:** no `dangerouslySetInnerHTML`; the one external link relies on React 19, which blocks `javascript:` URLs.
- **CSRF:** not applicable, since authentication uses a header rather than cookies.
- **Code execution and file access:** no process execution, user-controlled file paths or unsafe deserialisation.
- **Dependencies:** `govulncheck` and `npm audit` reported no known vulnerabilities.
- **Git history:** no keys, tokens or `.env` files found by pattern search.

## Method and limits

The real router, worker and scanner were run against a fake GitLab, from a scratch copy of the repository using a pure-Go SQLite driver in place of `go-sqlite3`. "Code" in the table means read but not executed.

**Not covered:** a running PostgreSQL, the Docker and nginx deployment, browser testing, a real GitLab or LLM provider, and startup code (`cmd/secman` is missing).

## Suggested fix order

1. **S-02 and S-01.** Both are small changes with the largest effect.
2. **S-04, S-05 and S-06.** Sessions and accounts, fixed together.
3. **S-03 and S-08.** Role checks and URL handling.
4. **S-07.** Mask new findings and clean up stored ones.
5. **S-10 to S-13**, then S-14 and S-15.

Add a regression test with each fix; the repository has none today.
