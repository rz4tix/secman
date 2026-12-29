# SecMan — Security Scanner Platform

> **Wanted: Zero Security Flaws.** 🤠🔫
> *Vahşi Batı temalı, kurumsal sınıf güvenlik tarama platformu.*

![License](https://img.shields.io/badge/license-MIT-blue.svg)
![Go Version](https://img.shields.io/badge/go-1.27+-blue.svg)
![Status](https://img.shields.io/badge/status-active-green.svg)
![React](https://img.shields.io/badge/React-19-61DAFB?logo=react)
![TypeScript](https://img.shields.io/badge/TypeScript-5-3178C6?logo=typescript)

---

## 📋 İçindekiler

- [Özellikler](#-özellikler)
- [Hızlı Başlangıç](#-hızlı-başlangıç)
- [Proje Yapısı](#-proje-yapısı)
- [API Referansı](#-api-referansı)
- [Konfigürasyon](#-konfigürasyon)
- [Tech Stack](#-tech-stack)
- [Tema & Stil Rehberi](#-tema--stil-rehberi)
- [Güvenlik](#-güvenlik)
- [Geliştirme](#-geliştirme)
- [Docker](#-docker)
- [Lisans](#-lisans)

---

## 🔍 Özellikler

| Özellik | Açıklama |
|---------|----------|
| **🔗 GitLab Entegrasyonu** | Group/proje keşfi, repository listeleme, branch yönetimi |
| **🛡️ Güvenlik Taraması** | Bağımlılık analizi, secret taraması, kod incelemesi |
| **🤖 LLM Analizi** | OpenAI uyumlu API ile AI destekli kod review (isteğe bağlı) |
| **📊 Dashboard** | Vahşi Batı temalı React arayüz, gerçek zamanlı istatistikler |
| **🔐 Kimlik Doğrulama** | JWT tabanlı auth (access + refresh token), bcrypt şifreleme |
| **👥 RBAC** | Admin ve kullanıcı rolleri |
| **🗄️ Çoklu Veritabanı** | SQLite (geliştirme) veya PostgreSQL (üretim) |
| **🐳 Docker Desteği** | Tam Docker Compose kurulumu (API + PostgreSQL + Nginx) |

## 🚀 Hızlı Başlangıç

### Gereksinimler

- Go 1.21+
- Node.js 20+ (frontend geliştirme için)
- Docker & Docker Compose (opsiyonel, üretim için)

### 1. Kurulum

```bash
git clone https://github.com/rz4tix/secman.git
cd secman

# Ortam değişkenlerini kopyala
cp .env.example .env
# .env dosyasını düzenle: API_JWT_SECRET zorunlu, GITLAB_TOKEN isteğe bağlı
```

### 2. Geliştirme Ortamı

#### Sadece API (SQLite)

```bash
go run ./cmd/secman
# API: http://localhost:8080
```

#### API + Frontend

```bash
# Terminal 1: API'yi başlat
go run ./cmd/secman

# Terminal 2: Frontend dev server'ı başlat
cd web
npm install
npm run dev
# Frontend: http://localhost:5173
# API proxy: http://localhost:8080
```

### 3. Üretim (Docker Compose)

```bash
# Frontend'i derle
cd web && npm install && npm run build && cd ..

# Tüm servisleri başlat
docker compose up -d

# Frontend: http://localhost:3000
# API:      http://localhost:8080
```

> Varsayılan giriş: `admin` / `admin123` (**hemen değiştirin**)

---

## 📁 Proje Yapısı

```
secman/
├── cmd/secman/              # Giriş noktası, sunucu başlatma
│   └── main.go
├── internal/
│   ├── api/                 # HTTP API katmanı
│   │   ├── handlers/        #   Endpoint handler'ları
│   │   ├── middleware/      #   Auth, CORS, logging middleware
│   │   └── router.go        #   Chi router tanımları
│   ├── auth/                # JWT + bcrypt kimlik doğrulama
│   │   ├── jwt.go           #   Token oluşturma/doğrulama
│   │   └── password.go      #   Şifre hash'leme
│   ├── config/              # Viper tabanlı konfigürasyon
│   ├── database/            # Veritabanı bağlantısı & migration'lar
│   │   ├── migrations.go    #   SQL migration'ları
│   │   └── postgres.go / sqlite.go
│   ├── models/              # Veri modelleri (User, Project, Finding...)
│   └── scanner/             # Tarama motoru
│       ├── dependencies/    #   Bağımlılık analizi
│       ├── secrets/         #   Secret taraması
│       └── llm/             #   LLM kod incelemesi
├── pkg/                     # Paylaşılan Go paketleri
├── web/                     # React frontend (Vite + TypeScript)
│   ├── src/
│   │   ├── components/      # Paylaşılan bileşenler (Layout, Toast, ...)
│   │   ├── contexts/        # React context'leri (AuthContext)
│   │   ├── pages/           # Sayfa bileşenleri (Dashboard, Projects, ...)
│   │   ├── api/             # API istemcisi (axios wrapper)
│   │   └── App.tsx          # Router + uygulama girişi
│   ├── public/
│   │   └── western/         # Vahşi Batı temalı görseller
│   └── package.json
├── certs/                   # Özel CA sertifikaları (opsiyonel)
├── data/                    # Çalışma zamanı verileri (SQLite DB, geçici dosyalar)
├── Dockerfile               # Multi-stage Go build
├── docker-compose.yml       # API + PostgreSQL + Nginx
├── nginx.conf               # Frontend reverse proxy config
├── .env.example             # Ortam değişkenleri şablonu
├── memory-bank/             # Proje durumu dokümantasyonu
└── README.md
```

## 📡 API Referansı

Tüm API çağrıları `/api/v1/` ön eki ile yapılır. Kimlik doğrulama gerektiren endpoint'ler `Authorization: Bearer <token>` header'ı ile korunur.

### Kimlik Doğrulama

| Metot | Endpoint | Auth | Açıklama |
|--------|----------|------|----------|
| `POST` | `/api/v1/auth/register` | ❌ | Yeni kullanıcı kaydı |
| `POST` | `/api/v1/auth/login` | ❌ | Giriş, access + refresh token döner |
| `POST` | `/api/v1/auth/refresh` | ❌ | Refresh token ile yeni access token |
| `POST` | `/api/v1/auth/logout` | ✅ | Oturumu sonlandır |
| `GET` | `/api/v1/auth/me` | ✅ | Mevcut kullanıcı bilgisi |

### Sistem

| Metot | Endpoint | Auth | Açıklama |
|--------|----------|------|----------|
| `GET` | `/api/v1/health` | ❌ | Sağlık kontrolü |
| `GET` | `/api/v1/stats` | ✅ | Platform istatistikleri |

### GitLab Bağlantıları

| Metot | Endpoint | Auth | Açıklama |
|--------|----------|------|----------|
| `GET` | `/api/v1/gitlab-connections` | ✅ | Bağlantıları listele |
| `POST` | `/api/v1/gitlab-connections` | Admin | Yeni bağlantı ekle |
| `PUT` | `/api/v1/gitlab-connections/:id` | Admin | Bağlantıyı güncelle |
| `DELETE` | `/api/v1/gitlab-connections/:id` | Admin | Bağlantıyı sil |
| `POST` | `/api/v1/gitlab-connections/test` | ✅ | Bağlantı test et |

### GitLab İşlemleri

| Metot | Endpoint | Auth | Açıklama |
|--------|----------|------|----------|
| `GET` | `/api/v1/gitlab/groups` | ✅ | Grupları listele |
| `GET` | `/api/v1/gitlab/projects` | ✅ | Projeleri listele (sayfalanmış) |
| `POST` | `/api/v1/gitlab/sync` | Admin | Tüm bağlantıları senkronize et |

### Projeler

| Metot | Endpoint | Auth | Açıklama |
|--------|----------|------|----------|
| `GET` | `/api/v1/projects` | ✅ | Projeleri listele (sayfalanmış) |
| `GET` | `/api/v1/projects/:id` | ✅ | Proje detayı |
| `GET` | `/api/v1/projects/:id/findings` | ✅ | Proje bulguları |
| `GET` | `/api/v1/projects/:id/dependencies` | ✅ | Proje bağımlılıkları |
| `GET` | `/api/v1/projects/:id/branches` | ✅ | Proje branch'leri |
| `GET` | `/api/v1/projects/:id/scan-history` | ✅ | Tarama geçmişi |

### Tarama

| Metot | Endpoint | Auth | Açıklama |
|--------|----------|------|----------|
| `POST` | `/api/v1/scan/start` | Admin | Tarama başlat |
| `GET` | `/api/v1/scan/jobs` | ✅ | Tarama geçmişi |
| `GET` | `/api/v1/scan/jobs/:id` | ✅ | Tarama detayı |
| `GET` | `/api/v1/findings` | ✅ | Tüm bulgular (filtrelenebilir) |

### LLM Sağlayıcıları

| Metot | Endpoint | Auth | Açıklama |
|--------|----------|------|----------|
| `GET` | `/api/v1/llm-providers` | ✅ | Sağlayıcıları listele |
| `POST` | `/api/v1/llm-providers` | Admin | Yeni sağlayıcı ekle |
| `PUT` | `/api/v1/llm-providers/:id` | Admin | Sağlayıcıyı güncelle |
| `DELETE` | `/api/v1/llm-providers/:id` | Admin | Sağlayıcıyı sil |

### Kullanıcı Yönetimi

| Metot | Endpoint | Auth | Açıklama |
|--------|----------|------|----------|
| `GET` | `/api/v1/users` | Admin | Kullanıcıları listele |
| `POST` | `/api/v1/users` | Admin | Kullanıcı oluştur |
| `PUT` | `/api/v1/users/:id` | Admin | Kullanıcıyı güncelle |
| `DELETE` | `/api/v1/users/:id` | Admin | Kullanıcıyı sil |
| `PUT` | `/api/v1/users/:id/password` | Admin | Şifre sıfırlama |
| `PUT` | `/api/v1/profile` | ✅ | Profil güncelle (kendi) |
| `PUT` | `/api/v1/profile/password` | ✅ | Şifre değiştir (kendi) |

### Örnek Kullanım

```bash
# Giriş yap
TOKEN=$(curl -s -X POST \
  -H "Content-Type: application/json" \
  -d '{"username":"admin","password":"admin123"}' \
  http://localhost:8080/api/v1/auth/login | jq -r '.data.access_token')

# Token ile istek
curl -H "Authorization: Bearer $TOKEN" http://localhost:8080/api/v1/stats

# Projeleri listele (sayfa 1, 20 adet)
curl -H "Authorization: Bearer $TOKEN" "http://localhost:8080/api/v1/projects?page=1&per_page=20"
```

---

## ⚙️ Konfigürasyon

Tüm konfigürasyon `.env` dosyası veya ortam değişkenleri ile yapılır.

| Değişken | Varsayılan | Zorunlu | Açıklama |
|----------|-----------|---------|----------|
| `API_JWT_SECRET` | — | ✅ | JWT imzalama için rastgele anahtar |
| `API_HOST` | `0.0.0.0` | — | API sunucu adresi |
| `API_PORT` | `8080` | — | API sunucu portu |
| `DB_TYPE` | `sqlite` | — | `sqlite` veya `postgres` |
| `DB_DSN` | `./data/secman.db` | — | Veritabanı bağlantı dizesi |
| `DEFAULT_USER` | `admin` | — | Varsayılan admin kullanıcı adı |
| `DEFAULT_PASSWORD` | `admin123` | — | Varsayılan admin şifresi |
| `GITLAB_URL` | `https://gitlab.com` | — | GitLab instance URL'si |
| `GITLAB_TOKEN` | — | — | GitLab kişisel access token |
| `LLM_ENABLED` | `false` | — | LLM analizini etkinleştir |
| `LLM_ENDPOINT` | — | — | OpenAI uyumlu API endpoint |
| `LLM_VERIFY_TLS` | `true` | — | LLM TLS doğrulaması |
| `FRONTEND_URL` | `http://localhost:3000` | — | CORS için frontend origin |

---

## 🛠 Tech Stack

| Katman | Teknoloji |
|--------|-----------|
| **Backend** | Go 1.27 (chi router, pgx, go-sqlite3) |
| **Frontend** | React 19, TypeScript 5, Vite 8 |
| **Router** | react-router-dom 7 |
| **Auth** | JWT (HMAC-SHA256) + bcrypt |
| **Database** | PostgreSQL 18 / SQLite 3 |
| **Container** | Docker + Docker Compose |
| **Web Server** | Nginx (alpine) |
| **Fontlar** | Rye, IM Fell English, DM Mono, Press Start 2P |

---

## 🎨 Tema & Stil Rehberi

### Vahşi Batı Pixel Art Teması

Tüm arayüz, login sayfasındaki pixel art Wild West temasını kullanır.

**Renk Paleti:**

| Token | Değer | Kullanım |
|-------|-------|----------|
| `--parchment` | `#e8d5a9` | Sayfa arka planı |
| `--dark-wood` | `#4a2c17` | Sidebar, butonlar, tablo başlığı |
| `--rust` | `#8c2f1b` | Vurgu / tehlike renkleri |
| `--ink` | `#2b1d0e` | Metin rengi |
| `--gold` | `#c9a34a` | Marka, aktif navigasyon |

**Yazı Tipleri:**
- **Rye** — Başlıklar (`h1`), istatistik değerleri
- **IM Fell English** — Gövde metni, paragraflar
- **DM Mono** — Kod, dosya yolları
- **Press Start 2P** — Etiketler, butonlar, login sayfası (pixel font)

**Bileşen Stilleri:**
- Hard shadow (blur yok, pixel gölge) — `box-shadow: 4px 4px 0 #1a0f08`
- 3px kalın border — `border: 3px solid #3a2212`
- Butonlar tıklanınca 3px aşağı kayar
- Tablolarda ahşap koyu başlık, kesik çizgi border

**Görseller:** `web/public/western/` klasöründe
- `background.jpg` — Login sayfası çöl arka planı
- `cowboy.png` — Login sayfası kovboy silüeti (sol)
- `horse.png` — Login sayfası at silüeti (sağ)

---

## 🔒 Güvenlik

- Şifreler bcrypt (cost 10) ile hash'lenir
- JWT HMAC-SHA256 ile imzalanır
- Refresh token'lar veritabanında saklanır, iptal edilebilir
- RBAC: `admin` ve `user` rolleri
- CORS sadece `FRONTEND_URL` için yapılandırılır
- Graceful shutdown (SIGINT/SIGTERM)
- LLM isteğe bağlı TLS doğrulaması

---

## 💻 Geliştirme

### Frontend Geliştirme

```bash
cd web
npm install
npm run dev      # Geliştirme sunucusu (Vite HMR)
npm run build    # Üretim derlemesi
npm run preview  # Derlenmiş sürümü önizle
```

### Backend Geliştirme

```bash
# SQLite ile geliştirme
go run ./cmd/secman

# PostgreSQL ile (docker)
docker compose up -d postgres
DB_TYPE=postgres DB_DSN="postgresql://secman:secman123@localhost:5432/secman?sslmode=disable" go run ./cmd/secman
```

### Test

```bash
# Backend testleri
go test ./...

# Frontend (henüz yapılandırılmadıysa)
cd web && npx vitest
```

---

## 🐳 Docker

### Prodüksiyon Dağıtımı

```bash
# 1. Frontend'i derle
cd web && npm install && npm run build && cd ..

# 2. Ortam değişkenlerini ayarla (.env)
# 3. Servisleri başlat
docker compose up -d

# 4. Logları izle
docker compose logs -f

# 5. Servisleri durdur
docker compose down
```

### Servisler

| Servis | Port | Açıklama |
|--------|------|----------|
| `secman-db` | 5432 | PostgreSQL 18 |
| `secman-api` | 8080 | Go API sunucusu |
| `secman-frontend` | 3000 | Nginx (derlenmiş frontend) |

### Container Yönetimi

```bash
# Container'ları yeniden başlat
docker compose restart

# Veya tek tek
docker restart secman-db secman-api secman-frontend

# Sıfırdan başlat (volume'leri temizle)
docker compose down -v && docker compose up -d
```

---

## 📄 Lisans

MIT — bkz. [LICENSE](LICENSE).

---

*Made with 🤠 by the SecMan team.*

