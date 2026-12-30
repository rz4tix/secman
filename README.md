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
- [Bağımlılık Analizi ve Politika](#-bağımlılık-analizi-ve-politika)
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
| **🛡️ Güvenlik Taraması** | Secret taraması, bilinen açıklar, kod incelemesi |
| **📦 Bağımlılık Kaynağı Analizi** | Her paketin nereden geldiğini sınıflandırır, zararlı paket kayıtlarını ve dependency confusion'ı işaretler, CSV/JSON dışa aktarır |
| **📜 İzin/Engel Politikası** | Global veya proje bazlı allow/deny kuralları, dahili paket kalıpları, monitor ve strict mod, denetim kaydı |
| **🤖 LLM Analizi** | OpenAI uyumlu API ile AI destekli kod review (isteğe bağlı) |
| **🧭 Harici Kaynaklar** | Güvenilen host listesi dışından gelen kod, paket ve imajları listeler, CSV olarak dışa aktarır |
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
# .env dosyasını düzenle. Zorunlu: API_JWT_SECRET, SECRETS_KEY, POSTGRES_PASSWORD
# ve ilk kurulumda DEFAULT_PASSWORD.
# Her anahtar için ayrı bir değer üretin: openssl rand -hex 32
```

### 2. Geliştirme Ortamı

SQLite sürücüsü CGO gerektirir (bir C derleyicisi kurulu olmalı).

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
docker compose up -d --build

# Frontend: https://localhost:3000
# API:      http://127.0.0.1:8080  (yalnızca bu makineden)
```

İlk açılışta:

- `tls/` klasöründe self-signed bir sertifika üretilir, tarayıcı uyarı verir. Kendi sertifikanızı `tls/server.crt` ve `tls/server.key` olarak koyup frontend'i yeniden başlatın.
- İlk admin `DEFAULT_USER` (`admin`) adı ve `DEFAULT_PASSWORD` şifresiyle oluşturulur. Hiç admin yokken `DEFAULT_PASSWORD` zorunludur (en az 8 karakter). İlk girişten sonra şifreyi değiştirin.

### Eski sürümden yükseltme

- `.env` dosyasına `SECRETS_KEY` ekleyin ve `API_JWT_SECRET` değerini en az 32 rastgele karakter yapın. Aksi halde API başlamaz.
- Herkesin yeniden giriş yapması gerekir (eski oturumlar silinir).
- Normal kullanıcılar artık yalnızca kendilerine atanan projeleri görür. Admin, **Users → Projects** ekranından atama yapar. Eski davranış için `PROJECT_ACCESS=all`.
- Arayüz artık HTTPS üzerinden çalışır (`https://localhost:3000`).
- Mevcut PostgreSQL verisi eski şifresini korur. Değiştirmek isterseniz önce veritabanında değiştirin (`ALTER USER secman PASSWORD '...'`), sonra `.env` dosyasında.
- Admin hâlâ `admin123` kullanıyorsa API her açılışta uyarır. Şifreyi **Profile** ekranından değiştirin.
- `/api/v1/auth/register` kaldırıldı, kullanıcıları admin oluşturur.
- Arayüz yeni endpoint'ler kullanır. Güncellerken frontend'i yeniden derleyin **ve** API imajını yenileyin (`docker compose up -d --build`).
- `/api/v1/external-source/*` artık giriş ister. Host ekleme, silme ve tarama yalnızca admin içindir.
- API istemcileri: refresh token artık yanıt gövdesinde dönmez, `secman_refresh` cookie'si olarak gelir. `refresh` ve `logout` istekleri `X-Requested-With` header'ı ister.
- API container'ı root olmayan bir kullanıcıyla (UID 10001) çalışır. `secman-data` volume'unda root'a ait eski dosyalar varsa sahipliğini değiştirin.
- **Bağımlılık analizi:** yükseltmeden sonra public paket adları ve versiyonları varsayılan olarak `api.deps.dev` ve `api.osv.dev`'e gönderilir. İstemiyorsanız başlatmadan önce `EXTERNAL_LOOKUPS=false` yapın.
- Bağımlılık listesi ilk yeni taramadan sonra dolar. Eski `dependency_findings` tablosu silinmez ama artık gösterilmez. Ada bakan eski zararlı paket ve typosquat kuralları kaldırıldı.
- `/api/v1/dependencies` yanıtındaki alanlar ve filtreler değişti (aşağıya bakın).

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
│   ├── deps/                # Bağımlılık parser'ları, sınıflandırma, politika, dış sorgular
│   └── scanner/             # Tarama motoru
│       ├── dependencies.go  #   Bağımlılık dosyalarını toplama
│       ├── secret.go        #   Secret taraması
│       └── external_source*.go  # Harici kaynak tespiti
├── web/                     # React frontend (Vite + TypeScript)
│   ├── src/
│   │   ├── components/      # Paylaşılan bileşenler (Layout, Toast, ...)
│   │   ├── contexts/        # React context'leri (AuthContext)
│   │   ├── pages/           # Sayfa bileşenleri (Dashboard, Projects, ...)
│   │   ├── api/             # API istemcisi (axios wrapper)
│   │   ├── lib/             # Ortak tipler, biçimlendirme ve hook'lar
│   │   └── App.tsx          # Router + uygulama girişi
│   ├── public/
│   │   └── western/         # Vahşi Batı temalı görseller
│   └── package.json
├── certs/                   # Özel CA sertifikaları (opsiyonel)
├── data/                    # Çalışma zamanı verileri (SQLite DB, geçici dosyalar)
├── Dockerfile               # Multi-stage Go build
├── docker-compose.yml       # API + PostgreSQL + Nginx
├── nginx.conf               # Frontend reverse proxy config
├── nginx/                   # HTTPS'li nginx imajı
├── tls/                     # Sertifika ve anahtar (git'e girmez)
├── .env.example             # Ortam değişkenleri şablonu
├── memory-bank/             # Proje durumu dokümantasyonu
└── README.md
```

## 📦 Bağımlılık Analizi ve Politika

Her branch taraması, bağımlılık dosyalarını okur, her paketin **nereden geldiğine** bakar ve izin/engel politikasını uygular. Sonuçlar arayüzde **Dependencies** sekmelerinde, politika ise yalnızca adminin gördüğü **Policy** sayfasındadır.

### Tarama durumu

| Durum | Anlamı |
|-------|--------|
| `completed` | Her şey okundu ve kontrol edildi. **Yalnızca bu durum, bulgu yoksa "temiz" demektir** |
| `partial` | Bazı dosyalar, sorgular veya branch'ler tamamlanamadı. Sebep tarama geçmişinde yazar |
| `failed` | Tarama yapılamadı (sebebiyle birlikte) |
| `no_manifests` | Desteklenen manifest veya lockfile yok |
| `skipped_empty` | GitLab `empty_repo=true` döndürdü, tarama atlandı |

### Nasıl okunur

- Dosya listesi tek bir commit SHA'sında, keyset sayfalama ile özyinelemeli alınır.
- `node_modules`, `vendor`, `.venv`, `dist`, `build`, `third_party`, `bower_components` altındaki bağımlılık dosyaları okunmaz (secret taraması okur).
- Sınırlar: dosya başına 5 MB, 50.000 dosya listesi girdisi, 1.000 bağımlılık dosyası, 20.000 bağımlılık, toplamda `SCAN_MAX_REPO_SIZE`. Aşılırsa durum `partial` olur.
- Paket yöneticisi veya depo kodu çalıştırılmaz, dosyalardaki adreslere bağlanılmaz.
- Kaynak adreslerinden kullanıcı adı, şifre, sorgu ve fragment çıkarılır; dosyada yazan ifadedeki kimlik bilgileri de saklanmadan, loglanmadan ve gösterilmeden önce gizlenir. Güvenilir okunamayan bir adres `[unreadable address]` olarak gösterilir ve hiçbir kural onu onaylayamaz.

### Desteklenen dosyalar

| Ekosistem | Dosyalar |
|-----------|----------|
| npm | `package.json`, `package-lock.json`, `npm-shrinkwrap.json`, `yarn.lock`, `pnpm-lock.yaml`, `.npmrc`, `.yarnrc`, `.yarnrc.yml` |
| Python | `requirements*.txt`, `requirements*.in`, constraints, `pyproject.toml`, `Pipfile`, `Pipfile.lock`, `poetry.lock`, `uv.lock`, `setup.cfg`, `pip.conf`, `pip.ini` |
| Go | `go.mod`, `go.work` |
| Maven / Gradle | `pom.xml`, `*.gradle`, `*.gradle.kts`, `libs.versions.toml` |
| NuGet | `*.csproj`, `*.fsproj`, `*.vbproj`, `packages.config`, `packages.lock.json`, `Directory.Packages.props`, `Directory.Build.props`, `nuget.config` |
| Cargo | `Cargo.toml`, `Cargo.lock` |
| RubyGems | `Gemfile`, `gems.rb`, `Gemfile.lock`, `gems.locked` |
| Composer | `composer.json`, `composer.lock` |
| Git | `.gitmodules` |

**Desteklenmeyenler** (tarama `partial` olur): `setup.py`, `*.gemspec`, `build.sbt`, `Package.swift`, `pubspec.yaml`, `mix.exs`, `bun.lock(b)`, `conanfile.*`, `paket.dependencies`, `deps.edn`, `project.clj`, `cpanfile`, `Podfile`, `Cartfile` ve Gradle'ın dinamik tanımları.
**Okunmayanlar:** `go.sum`, `.cargo/config`, `pnpm-workspace.yaml`, conda ortam dosyaları.

### Önem derecesi

| Derece | Sebep (`category`) |
|--------|--------------------|
| `critical` | `malicious` (OSV `MAL-` kaydı), `denied`, `dependency_confusion` |
| `high` | `unapproved_registry`, `not_found`, `local_outside_repo`, okunamayan adres (`ambiguous_source`) |
| `medium` | `direct_source` (git, URL, fork), `ambiguous_source` (birden fazla kaynak), `possibly_malicious`, `not_allowed` (strict mod) |
| `low` | `unknown` (kontrol edilemedi) |
| `info` | `official`, `approved`, `local` |

Şifresiz indirme (`http://`, `git://`) veya tam commit SHA'sına sabitlenmemiş git referansı dereceyi bir kademe yükseltir. Sıralama isme göre değil, dereceye göredir.

### Politika

- **Kural:** `allow` | `deny`, ekosistem (boş = hepsi), eşleşme türü (`registry_host`, `url_prefix`, `git_owner`, `package_exact`, `package_glob`, `advisory`), isteğe bağlı versiyon, global veya proje kapsamı, sebep, oluşturan, isteğe bağlı bitiş tarihi, açık/kapalı.
- **Dahili paket kalıpları** (örn. `@myorg/*`): bu adlar dışarı gönderilmez; public registry'den geliyorsa `dependency_confusion` olur.
- **Mod:** `monitor` (varsayılan) riskli olanı işaretler. `strict` açıkça izin verilmeyen her şeyi işaretler.
- **Öncelik:** deny > malicious > public registry'den gelen dahili ad > proje allow > global allow ve güvenilen host'lar > kaynağa göre sınıflandırma.
- Proje allow kuralı global deny'ı geçemez. Zararlı paket kaydı yalnızca o advisory ID ve versiyon için `advisory` kuralıyla bastırılabilir.
- Allow kuralı, paketin alınabileceği **tüm** kaynakları kapsamalıdır.
- Host'lar ayrıştırılmış adla birebir karşılaştırılır (`registry.npmjs.org.evil.com` ve `registry.npmjs.org@evil.com` npm sayılmaz).
- Her sonuçta karar veren kural saklanır. Politika değişince saklanan bağımlılıklar yeni tarama olmadan yeniden değerlendirilir. Değişiklikler yalnızca admin yapabilir ve denetim kaydına yazılır.

### Dış sorgular

`EXTERNAL_LOOKUPS=true` (**varsayılan**) iken public paketlerin **adı ve versiyonu** şu servislere gönderilir:

- `api.deps.dev` (v3): paket var mı. Yalnızca 404 `not_found` sayılır; timeout, 429 ve 5xx `unknown` + `partial` olur.
- `api.osv.dev` (`/v1/querybatch`): `MAL-` kayıtları zararlı sayılır, geri çekilmiş kayıtlar yok sayılır, versiyon kontrol edilir.

Dahili, özel, git ve yerel paket adları gönderilmez. Bir paketin özel olduğu depodan veya politikadan anlaşılamıyorsa (örn. registry ayarı depo dışındaysa veya private bir GitHub Go modülüyse) adı **dahili paket kalıbı** olarak ekleyin. Hiçbir şey göndermemek için `EXTERNAL_LOOKUPS=false` yapın; bu durumda zararlı paket ve varlık kontrolü yapılmaz.

Ayrıca: adminin elle başlattığı **LLM özeti**, işaretlenen bağımlılıkların adlarını (dahili olanlar dahil) yapılandırdığınız LLM sağlayıcısına gönderir.

---

## 📡 API Referansı

Tüm API çağrıları `/api/v1/` ön eki ile yapılır. Kimlik doğrulama gerektiren endpoint'ler `Authorization: Bearer <access token>` header'ı ile korunur.

**Auth sütunu:** ❌ herkese açık, ✅ giriş yapmış kullanıcı (proje verisi kullanıcının görebildiği projelerle sınırlıdır), Admin yalnızca admin.

### Kimlik Doğrulama

| Metot | Endpoint | Auth | Açıklama |
|--------|----------|------|----------|
| `POST` | `/api/v1/auth/login` | ❌ | Giriş: access token döner, refresh token cookie olarak gelir |
| `POST` | `/api/v1/auth/refresh` | Cookie | Yeni access token (`X-Requested-With` gerekli) |
| `POST` | `/api/v1/auth/logout` | Cookie | Oturumu sonlandır (`X-Requested-With` gerekli) |
| `GET` | `/api/v1/auth/me` | ✅ | Mevcut kullanıcı bilgisi |
| `PUT` | `/api/v1/auth/profile` | ✅ | Kullanıcı adını güncelle |
| `PUT` | `/api/v1/auth/change-password` | ✅ | Şifre değiştir (diğer oturumlar kapanır) |

### Sistem

| Metot | Endpoint | Auth | Açıklama |
|--------|----------|------|----------|
| `GET` | `/api/v1/health` | ❌ | Sağlık kontrolü |
| `GET` | `/api/v1/stats` | ✅ | Platform istatistikleri |

### Projeler ve Bulgular

| Metot | Endpoint | Auth | Açıklama |
|--------|----------|------|----------|
| `GET` | `/api/v1/projects` | ✅ | Projeleri listele |
| `GET` | `/api/v1/projects/:id` | ✅ | Proje detayı |
| `GET` | `/api/v1/projects/:id/branches` | ✅ | Proje branch'leri |
| `GET` | `/api/v1/projects/:id/findings` | ✅ | Proje bulguları |
| `GET` | `/api/v1/projects/:id/dependencies` | ✅ | Proje bağımlılıkları |
| `GET` | `/api/v1/findings` | ✅ | Tüm bulgular (filtrelenebilir) |
| `GET` | `/api/v1/dependencies` | ✅ | Tüm projelerin bağımlılıkları |
| `GET` | `/api/v1/dependencies/export` | ✅ | Aynı filtrelerle `format=csv` veya `json` |
| `GET` | `/api/v1/scan-jobs` | ✅ | Tarama geçmişi |
| `GET` | `/api/v1/scan-jobs/:id` | ✅ | Tarama detayı |

Listeler `page` ve `per_page` (en fazla 100) ile sayfalanır. Bulgular en ciddisi önce sıralanır. Filtreler:

- Bulgular: `project_id`, `severity`, `status`, `type`, `branch`, `q` (metin araması)
- Bağımlılıklar: `project_id`, `branch`, `severity`, `category`, `ecosystem`, `source_type`, `direct=true|false`, `flagged=true` (`info` hariç), `malicious_only=true`, `q`
- Tarama geçmişi: `project_id`, `status`

### Harici Kaynaklar

| Metot | Endpoint | Auth | Açıklama |
|--------|----------|------|----------|
| `GET` | `/api/v1/external-source/findings` | ✅ | Harici kaynaklar (`project_id`, `risk_level`, `source_type`, `q`) |
| `GET` | `/api/v1/external-source/projects/:id/findings` | ✅ | Bir projenin harici kaynakları |
| `GET` | `/api/v1/external-source/export` | ✅ | Aynı filtrelerle CSV |
| `GET` | `/api/v1/external-source/allowlist` | ✅ | Güvenilen host'lar |
| `POST` | `/api/v1/external-source/allowlist` | Admin | Güvenilen host ekle |
| `DELETE` | `/api/v1/external-source/allowlist/:id` | Admin | Güvenilen host'u kaldır |
| `POST` | `/api/v1/external-source/projects/:id/scan` | Admin | Yalnızca harici kaynak kontrolü |

### Politika

| Metot | Endpoint | Auth | Açıklama |
|--------|----------|------|----------|
| `GET` | `/api/v1/policy` | Admin | Mod, kurallar, dahili paket kalıpları |
| `POST` | `/api/v1/policy/rules` | Admin | Kural ekle |
| `PUT` | `/api/v1/policy/rules/:id` | Admin | Kuralı değiştir |
| `DELETE` | `/api/v1/policy/rules/:id` | Admin | Kuralı sil |
| `POST` | `/api/v1/policy/internal-packages` | Admin | Dahili paket kalıbı ekle |
| `DELETE` | `/api/v1/policy/internal-packages/:id` | Admin | Kalıbı kaldır |
| `PUT` | `/api/v1/policy/mode` | Admin | `monitor` veya `strict` |
| `GET` | `/api/v1/policy/audit` | Admin | Politika değişiklik kaydı |

### Tarama İşlemleri

| Metot | Endpoint | Auth | Açıklama |
|--------|----------|------|----------|
| `POST` | `/api/v1/projects/sync` | Admin | GitLab'dan projeleri al |
| `POST` | `/api/v1/projects/scan-all` | Admin | Tüm projeleri tara |
| `POST` | `/api/v1/projects/:id/scan` | Admin | Projeyi tara |
| `POST` | `/api/v1/projects/:id/cancel` | Admin | Projenin bekleyen ve süren taramalarını iptal et |
| `POST` | `/api/v1/projects/:id/llm-summary` | Admin | LLM özeti üret |
| `POST` | `/api/v1/scan-jobs/:id/cancel` | Admin | Taramayı iptal et |
| `POST` | `/api/v1/scan-jobs/cancel-all` | Admin | Tüm taramaları iptal et |

### GitLab Bağlantıları

| Metot | Endpoint | Auth | Açıklama |
|--------|----------|------|----------|
| `GET` | `/api/v1/gitlab-connections` | Admin | Bağlantıları listele |
| `GET` | `/api/v1/gitlab-connections/:id` | Admin | Bağlantı detayı |
| `POST` | `/api/v1/gitlab-connections` | Admin | Yeni bağlantı ekle |
| `PUT` | `/api/v1/gitlab-connections/:id` | Admin | Bağlantıyı güncelle |
| `DELETE` | `/api/v1/gitlab-connections/:id` | Admin | Bağlantıyı sil |
| `POST` | `/api/v1/gitlab-connections/test` | Admin | Bağlantı test et |

### LLM Sağlayıcıları

| Metot | Endpoint | Auth | Açıklama |
|--------|----------|------|----------|
| `GET` | `/api/v1/llm-providers` | Admin | Sağlayıcıları listele |
| `GET` | `/api/v1/llm-providers/:id` | Admin | Sağlayıcı detayı |
| `POST` | `/api/v1/llm-providers` | Admin | Yeni sağlayıcı ekle |
| `PUT` | `/api/v1/llm-providers/:id` | Admin | Sağlayıcıyı güncelle |
| `DELETE` | `/api/v1/llm-providers/:id` | Admin | Sağlayıcıyı sil |

### Kullanıcı Yönetimi

| Metot | Endpoint | Auth | Açıklama |
|--------|----------|------|----------|
| `GET` | `/api/v1/admin/users` | Admin | Kullanıcıları listele |
| `GET` | `/api/v1/admin/users/:id` | Admin | Kullanıcı detayı |
| `POST` | `/api/v1/admin/users` | Admin | Kullanıcı oluştur |
| `PUT` | `/api/v1/admin/users/:id` | Admin | Kullanıcıyı güncelle |
| `DELETE` | `/api/v1/admin/users/:id` | Admin | Kullanıcıyı sil |
| `POST` | `/api/v1/admin/users/:id/reset-password` | Admin | Şifre sıfırlama |
| `GET` | `/api/v1/admin/users/:id/projects` | Admin | Kullanıcıya atanan projeler |
| `PUT` | `/api/v1/admin/users/:id/projects` | Admin | Proje atamalarını değiştir |

### Örnek Kullanım

```bash
# Giriş yap
TOKEN=$(curl -s -X POST \
  -H "Content-Type: application/json" \
  -d '{"username":"admin","password":"<şifreniz>"}' \
  http://localhost:8080/api/v1/auth/login | jq -r '.data.access_token')

# Token ile istek
curl -H "Authorization: Bearer $TOKEN" http://localhost:8080/api/v1/stats

# Bulguları listele (sayfa 1, 20 adet)
curl -H "Authorization: Bearer $TOKEN" "http://localhost:8080/api/v1/findings?page=1&per_page=20"
```

---

## ⚙️ Konfigürasyon

Tüm konfigürasyon `.env` dosyası veya ortam değişkenleri ile yapılır. GitLab ve LLM bağlantıları arayüzden tanımlanır.

| Değişken | Varsayılan | Zorunlu | Açıklama |
|----------|-----------|---------|----------|
| `API_JWT_SECRET` | — | ✅ | JWT imzalama anahtarı (en az 32 karakter) |
| `SECRETS_KEY` | — | ✅ | Saklanan GitLab token'larını ve LLM anahtarlarını şifreler (en az 32 karakter). Kaybolursa bu bilgiler okunamaz |
| `POSTGRES_PASSWORD` | — | Compose | PostgreSQL şifresi |
| `API_HOST` | `0.0.0.0` | — | API sunucu adresi |
| `API_PORT` | `8080` | — | API sunucu portu |
| `DB_TYPE` | `sqlite` | — | `sqlite` veya `postgres` |
| `DB_DSN` | `./data/secman.db` | — | Veritabanı bağlantı dizesi |
| `DEFAULT_USER` | `admin` | — | İlk admin kullanıcı adı |
| `DEFAULT_PASSWORD` | — | İlk kurulum | Hiç admin yokken zorunlu (en az 8 karakter), sonrasında kullanılmaz |
| `PROJECT_ACCESS` | `assigned` | — | `assigned`: kullanıcılar atanan projeleri görür. `all`: herkes her şeyi görür |
| `FRONTEND_URL` | `https://localhost:3000` | — | CORS için frontend origin |
| `COOKIE_SECURE` | `true` | — | Yalnızca localhost dışında düz HTTP kullanılacaksa `false` |
| `TRUSTED_PROXIES` | boş | — | `X-Real-IP` header'ına güvenilen proxy adresleri |
| `ALLOW_LOOPBACK_GITLAB` | `false` | — | Aynı makinedeki GitLab'a izin ver |
| `EXTERNAL_LOOKUPS` | `true` | — | Public paket adları ve versiyonları `api.deps.dev` ve `api.osv.dev`'e sorulur (varlık ve zararlı paket kontrolü). `false` ise bu iki servise hiçbir şey gönderilmez |
| `OSV_ENABLED` | `false` | — | Bilinen açık (vulnerability) bulguları için api.osv.dev sorgusu. `false` ise kısa, yerleşik bir liste kullanılır. `EXTERNAL_LOOKUPS=false` iken etkisizdir |
| `SCAN_TIMEOUT` | `5m` | — | Bir branch taramasının süre sınırı |
| `SCAN_MAX_REPO_SIZE` | `500` | — | Bir branch'ten okunan dosyaların toplam boyutu (MB) |
| `HTTPS_PORT` | `3000` | — | Compose: arayüzün yayınlandığı port |
| `PROXY_SUBNET_PREFIX` | `172.30.57` | — | Compose: iç ağ aralığı doluysa değiştirin |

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
- Tablolarda ahşap koyu başlık, kesik çizgi border. Telefonda her satır bir karta dönüşür
- Önem derecesi ve tarama durumu "damga" etiketleriyle gösterilir
- Dashboard'daki **Most Wanted** panosu en ciddi açık bulguları listeler
- İkonlar `PixelIcon` bileşenindeki pixel art SVG'lerdir

**Görseller:** `web/public/western/` klasöründe
- `background.jpg` — Login sayfası çöl arka planı
- `cowboy.png` — Login sayfası kovboy silüeti (sol)
- `horse.png` — Login sayfası at silüeti (sağ)

---

## 🔒 Güvenlik

- Şifreler bcrypt (cost 10) ile hash'lenir
- Başarısız girişler sınırlanır (15 dakikada kullanıcı ve adres başına 5, adres başına 30)
- Access token yalnızca bellekte tutulur. Refresh token `HttpOnly`, `SameSite=Strict` cookie'dedir, her kullanımda değişir ve veritabanında yalnızca hash'i saklanır
- Şifre sıfırlama, rol değişikliği ve kullanıcı silme oturumları hemen sonlandırır
- RBAC: `admin` ve `user` rolleri, kullanıcı başına proje erişimi
- GitLab token'ları ve LLM anahtarları AES-256-GCM ile şifrelenir
- Taramada bulunan secret değerleri saklanmaz, maskelenir
- Bağımlılık taraması paket yöneticisi veya depo kodu çalıştırmaz, dosyalardaki adreslere bağlanmaz, adreslerdeki kimlik bilgilerini siler
- CSV dışa aktarımlarında formül enjeksiyonu engellenir
- Link-local ve cloud metadata adreslerine bağlanılmaz
- nginx yalnızca HTTPS sunar, HSTS ve Content-Security-Policy uygular
- CORS sadece `FRONTEND_URL` için yapılandırılır
- Graceful shutdown (SIGINT/SIGTERM)
- LLM ve GitLab için TLS doğrulaması bağlantı bazında kapatılabilir (varsayılan: açık)

---

## 💻 Geliştirme

### Frontend Geliştirme

```bash
cd web
npm install
npm run dev      # Geliştirme sunucusu (Vite HMR)
npm run build    # Üretim derlemesi
npm run lint     # Lint
npm run preview  # Derlenmiş sürümü önizle
```

### Backend Geliştirme

```bash
# SQLite ile geliştirme
go run ./cmd/secman

# PostgreSQL ile (docker)
docker compose up -d postgres
DB_TYPE=postgres DB_DSN="postgresql://secman:<POSTGRES_PASSWORD>@localhost:5432/secman?sslmode=disable" go run ./cmd/secman
```

### Test

```bash
# Backend testleri (SQLite testleri CGO ister)
go test ./...

# API testlerini PostgreSQL'e karşı çalıştır
TEST_POSTGRES_DSN="postgresql://secman:<POSTGRES_PASSWORD>@localhost:5432/secman?sslmode=disable" go test ./internal/api/

# Frontend kontrolleri
cd web && npm run build && npm run lint
```

---

## 🐳 Docker

### Prodüksiyon Dağıtımı

```bash
# 1. Frontend'i derle
cd web && npm install && npm run build && cd ..

# 2. Ortam değişkenlerini ayarla (.env)
# 3. Servisleri başlat
docker compose up -d --build

# 4. Logları izle
docker compose logs -f

# 5. Servisleri durdur
docker compose down
```

### Servisler

| Servis | Port | Açıklama |
|--------|------|----------|
| `secman-db` | 127.0.0.1:5432 | PostgreSQL 18 |
| `secman-api` | 127.0.0.1:8080 | Go API sunucusu |
| `secman-frontend` | 3000 (HTTPS) | Nginx (derlenmiş frontend) |

### Container Yönetimi

```bash
# Container'ları yeniden başlat
docker compose restart

# Veya tek tek
docker restart secman-db secman-api secman-frontend

# Sıfırdan başlat (DİKKAT: tüm verileri siler)
docker compose down -v && docker compose up -d --build
```

---

## 📄 Lisans

MIT — bkz. [LICENSE](LICENSE).

---

*Made with 🤠 by the SecMan team.*

