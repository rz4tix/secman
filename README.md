# SecMan — Security Scanner Platform

> **Wanted: Zero Security Flaws.** 🤠🔫

SecMan is an enterprise-grade security scanning platform that detects malicious dependencies, supply chain attacks, suspicious code patterns, and unauthorized integrations across your GitLab repositories.

![License](https://img.shields.io/badge/license-MIT-blue.svg)
![Go Version](https://img.shields.io/badge/go-1.21+-blue.svg)
![Status](https://img.shields.io/badge/status-active-green.svg)

---

## Features

- **🔍 GitLab Integration** — Discover groups, projects, and repositories
- **🛡️ Security Scanning** — Dependency analysis, secret detection, code review
- **🤖 LLM Analysis** — Optional AI-powered code review (OpenAI-compatible API)
- **📊 Dashboard** — Western-themed React frontend with real-time stats
- **🔐 Authentication** — JWT-based auth with refresh tokens & bcrypt passwords
- **👥 RBAC** — Admin and user role management
- **📦 Multi-Database** — SQLite (dev) or PostgreSQL (production)
- **🐳 Docker Ready** — Full Docker Compose setup

## Quick Start

### Prerequisites

- Go 1.21+
- Node.js 20+ (for frontend development)
- Docker & Docker Compose (optional, for production)

### Clone & Setup

```bash
git clone https://github.com/yourusername/secman.git
cd secman

# Copy environment template
cp .env.example .env
# Edit .env: set API_JWT_SECRET (required), GITLAB_TOKEN (optional)
```

### Development (API only, SQLite)

```bash
go run ./cmd/secman
# Server starts at http://localhost:8080
```

### Development (API + Frontend)

```bash
# Terminal 1: Start the API
go run ./cmd/secman

# Terminal 2: Start the frontend dev server
cd web
npm install
npm run dev
# Frontend at http://localhost:5173
```

### Production (Docker Compose)

```bash
# Build frontend
cd web && npm install && npm run build && cd ..

# Start all services
docker compose up -d

# Frontend: http://localhost:3000
# API:      http://localhost:8080
```

Default credentials: `admin` / `admin123` (**change immediately**)

## Project Structure

```
secman/
├── cmd/secman/          # Entry point, server startup
├── internal/
│   ├── api/             # HTTP API (handlers, middleware, router)
│   ├── auth/            # JWT + bcrypt authentication
│   ├── config/          # Viper-based configuration
│   ├── database/        # Database connection & migrations
│   ├── models/          # Data models
│   └── scanner/         # Scanning engine
├── pkg/                 # Shared Go packages
├── web/                 # React frontend (Vite + React)
│   ├── src/             # Components, pages, contexts
│   └── public/          # Static assets
├── certs/               # Custom CA certificates (optional)
├── data/                # Runtime data (SQLite DB, temp files)
├── Dockerfile           # Multi-stage Go build
├── docker-compose.yml   # API + PostgreSQL + Nginx
└── nginx.conf           # Frontend reverse proxy config
```

## API Endpoints

### Authentication

| Method | Endpoint | Auth | Description |
|--------|----------|------|-------------|
| POST | `/api/v1/auth/register` | No | Register new user |
| POST | `/api/v1/auth/login` | No | Login, get tokens |
| POST | `/api/v1/auth/refresh` | No | Refresh access token |
| POST | `/api/v1/auth/logout` | Yes | Invalidate session |
| GET | `/api/v1/auth/me` | Yes | Current user info |

### Operations

| Method | Endpoint | Auth | Description |
|--------|----------|------|-------------|
| GET | `/api/v1/health` | No | Health check |
| GET | `/api/v1/stats` | Yes | Platform statistics |
| GET | `/api/v1/gitlab/groups` | Yes | List GitLab groups |
| GET | `/api/v1/gitlab/projects` | Yes | List GitLab projects |
| POST | `/api/v1/scan/start` | Admin | Start a scan |
| GET | `/api/v1/scan/jobs` | Yes | Scan history |

### Example

```bash
# Login
TOKEN=$(curl -s -X POST \
  -H "Content-Type: application/json" \
  -d '{"username":"admin","password":"admin123"}' \
  http://localhost:8080/api/v1/auth/login | jq -r '.data.access_token')

# Use token
curl -H "Authorization: Bearer $TOKEN" http://localhost:8080/api/v1/stats
```

## Configuration

See [.env.example](.env.example) for all options. Key variables:

| Variable | Default | Required | Description |
|----------|---------|----------|-------------|
| `API_JWT_SECRET` | — | ✅ | Secure random value for JWT signing |
| `DB_TYPE` | `sqlite` | — | `sqlite` or `postgres` |
| `DB_DSN` | `./data/secman.db` | — | Database connection string |
| `DEFAULT_USER` | `admin` | — | Default admin username |
| `DEFAULT_PASSWORD` | `admin123` | — | Default admin password |
| `GITLAB_URL` | `https://gitlab.com` | — | GitLab instance URL |
| `GITLAB_TOKEN` | — | — | GitLab personal access token |
| `LLM_ENABLED` | `false` | — | Enable LLM analysis feature |
| `LLM_ENDPOINT` | — | — | OpenAI-compatible API endpoint |
| `FRONTEND_URL` | `http://localhost:3000` | — | CORS origin for frontend |

## Tech Stack

| Layer | Technology |
|-------|-----------|
| **Backend** | Go 1.21+ (chi router, pgx, go-sqlite3) |
| **Frontend** | React 18 + TypeScript + Vite |
| **Database** | PostgreSQL 18 / SQLite 3 |
| **Auth** | JWT (HMAC-SHA256) + bcrypt |
| **Container** | Docker + Docker Compose |
| **Web Server** | Nginx (alpine) |

## Screenshots

> *Login page with pixel-art Wild West theme — gün batımı çöl manzarası, kovboy ve at siluetleri.*

## Security

- Passwords hashed with bcrypt (cost 10)
- JWT signed with HMAC-SHA256
- Refresh tokens stored in DB for invalidation
- RBAC: `admin` and `user` roles
- CORS configured for frontend origin
- Graceful shutdown on SIGINT/SIGTERM

## License

MIT — see [LICENSE](LICENSE) (if applicable).

---

*Made with 🤠 by the SecMan team.*

