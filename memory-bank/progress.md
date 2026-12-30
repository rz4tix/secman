# SecMan — Project Progress

## Purpose
Security scanner dashboard for GitLab projects. Discovers projects, scans for vulnerabilities (secrets, misconfigurations, dependencies), and tracks supply-chain risks with optional LLM-powered analysis.

## Stack
| Layer | Technology |
|-------|-----------|
| Backend | Go 1.27, chi router, pgx (PostgreSQL) / go-sqlite3 |
| Frontend | React 19, TypeScript 5, Vite 8, react-router-dom 7 |
| Auth | JWT: access token in memory, refresh token in an HttpOnly cookie |
| DB | PostgreSQL 18 / SQLite 3 |

---

## Wild West Pixel Art Theme

### Colors
| Token | Value | Usage |
|-------|-------|-------|
| `--parchment` | `#e8d5a9` | Page background |
| `--parchment-light` | `#f5ecda` | Card / input background |
| `--parchment-dark` | `#d4be8c` | Table border |
| `--dark-wood` | `#4a2c17` | Sidebar, buttons, table header |
| `--wood-mid` | `#6b3f21` | Button hover |
| `--leather` | `#8b5a2b` | Secondary buttons |
| `--leather-light` | `#a87c4a` | Secondary hover |
| `--rust` | `#8c2f1b` | Accent / danger |
| `--ink` | `#2b1d0e` | Text |
| `--gold` | `#c9a34a` | Brand, active nav |
| `--ink-muted` | `#6b5b46` | Secondary text |
| `--burnt` | `#a2491a` | High severity |
| `--cactus` | `#3b5a2a` | Success |
| `--wood-line` | `#3a2212` | Heavy borders |
| `--bg-card-pixel` | `#b8a080` | Login card background |

### Fonts
| Token | Font | Usage |
|-------|------|-------|
| `--font-heading` | **Rye** | Page titles (`h1`), stat values, section headings |
| `--font-body` | **IM Fell English** | Body text, paragraphs, italic descriptions |
| `--font-mono` | **DM Mono** | Code, file paths, dependency names |
| `--font-pixel` | **Press Start 2P** | Labels, buttons, login page |

### Components & Classes
- **`.page`** — Outer wrapper, max-width 1200px, padded
- **`.page-header`** — 3px double border-bottom with diamond ornaments
- **`.card`** — Parchment background, 3px pixel border, hard shadow
- **`.stat-card`** — WANTED poster style, rotated, star ornament, hover lift
- **`.data-table`** — Dark wood header, dashed row borders, alternating rows
- **`.modal`** — Native `<dialog>` (`components/Modal.tsx`), parchment, double border
- **`.btn-primary`** — Dark wood, pixel font, hard shadow, active pushes down
- **`.btn-secondary`** — Leather, pixel font, matching interaction
- **`.field input`** — Parchment, 3px pixel border, inset hard shadow
- **`.field label`** — Pixel font, uppercase
- **`.empty-state`** — Centered, dashed border, italic description
- **`.badge-on` / `.badge-off`** — Status badges
- **`.toast`** — Border-left accent, slide-in animation
- **`.stamp`** — Severity (`sev-*`) and scan status (`status-*`) labels
- **`.tabs`, `.toolbar`, `.control`** — Tabs and filter rows
- **`.board`, `.wanted`, `.tally`** — Dashboard "Most Wanted" board and severity counts
- **`.data-table.stack`** — One card per row on phones; each cell needs `data-label`
- Icons are pixel art SVGs in `components/PixelIcon.tsx` (no emoji)
- Shared pieces: `components/ui.tsx`, `components/tables.tsx`, `lib/{types,format,hooks}.ts`

### Image Paths (public/western/)
| File | Usage |
|------|-------|
| `background.jpg` | Login page background |
| `cowboy.png` | Login decoration (left) |
| `horse.png` | Login decoration (right) |

### Animation Rules
- All animations respect `prefers-reduced-motion: reduce`
- Stat cards tilt on hover; login cowboy/horse pixelBob
- Buttons use hard pixel transforms (no blur/smooth transitions)
- ~~Tumbleweed~~ — removed permanently, will not be re-added

---

## Completed Pages

| Page | Route | Status |
|------|-------|--------|
| Login | `/login` | ✅ Pixel art Wild West theme (reference) |
| Dashboard | `/dashboard` | ✅ Most Wanted board, severity tally, scans, stat posters, sync |
| Projects | `/projects` | ✅ Search, status filter, sort, scan and cancel per project |
| Project Detail | `/projects/:id` | ✅ Tabs (findings, dependencies, external sources, branches, history), LLM summary |
| Findings | `/findings` | ✅ Findings + dependencies tabs, filters |
| External Sources | `/external-sources` | ✅ Sources found, trusted hosts, CSV export |
| Policy | `/policy` | Admin: mode, rules, internal package patterns, change log (not built yet) |
| GitLab Connections | `/gitlab-connections` | ✅ CRUD, test connection |
| LLM Providers | `/llm-providers` | ✅ CRUD, verify_tls toggle |
| Profile | `/profile` | ✅ Update username, change password |
| Admin Users | `/admin/users` | ✅ CRUD, password reset, project access |

Filters and tabs are kept in the URL. Project lists and scan states refresh by themselves while a scan runs.

### Infrastructure
- ✅ Shared CSS design tokens (pixel borders/shadows/fonts)
- ✅ All pages use unified Wild West pixel theme
- ✅ Responsive breakpoints (960px, 900px, 768px, 760px, 480px)

---

## Security fixes (2026-12-30)
All findings in `SECURITY-REVIEW.md` (S-01 to S-15) were addressed, at the owner's request, including auth flow and backend changes. Status per finding is in that file.
- Registration removed. Sessions are revoked on password reset, role change and deletion.
- Non-admins see only assigned projects (Users → Projects). `PROJECT_ACCESS=all` restores the old behaviour.
- Compose serves HTTPS only (`nginx/`). `SECRETS_KEY` is required.
- `cmd/secman/main.go` was rewritten (the original was never committed).
- Tests: `go test ./...` (needs CGO; `TEST_POSTGRES_DSN` runs the API tests on PostgreSQL). There are no frontend tests.

## UI and bug fixes (2026-12-30)
Requested by the owner, including backend changes.
- Fixed: findings order by severity, dashboard dependency count, per-project scan cancel, scan history per project, LLM endpoints that already end in `/v1`, project scan status.
- External Sources routes are registered again (lost in a merge) and now require sign-in.
- Checked: `go test -race ./...`, API tests on PostgreSQL 18, frontend build and lint, browser walkthrough (desktop, tablet and phone widths) and the production build behind nginx with its CSP.

## Dependency source analysis (2026-12-30)
Parsers, classification and the allow/deny policy are in `internal/deps`; see the README section.
- **Nothing from this work was compiled, linted or tested.** Tests were written but never run.
- Next: `go build ./...`, `go vet ./...`, `go test ./...`, `cd web && npm run build && npm run lint`, then a browser check of the Dependencies tabs and the Policy page.
- `EXTERNAL_LOOKUPS` defaults to true: public package names and versions go to deps.dev and osv.dev.

## Remaining / Not Started
- All planned pages are implemented.
- Finding status (triage) cannot be changed: there is no API for it.

### Known limits
- Only the first (oldest) GitLab connection is used.
- A password with an unencoded `/`, `?` or `#` makes an address invalid; common forms are redacted, but a digits-only start followed by a single-label host is read as a port.

---

## Do NOT Change
- **Auth flow**: JWT login/refresh/logout, token storage, `AuthContext`
- **API calls**: All `api.get/post/put/delete` patterns, endpoints, error handling
- **Routing**: `BrowserRouter`, `Routes`, `ProtectedRoute`, `PublicRoute`
- **State management**: React hooks (`useState`, `useEffect`), component-local state
- **Backend**: Go handlers, models, database queries, migrations
- **Business logic**: Scan scheduling, LLM summaries, sync workflows
