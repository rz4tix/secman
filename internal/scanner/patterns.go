package scanner

// PopularPackages lists well-known packages per ecosystem for typosquatting detection.
var popularPackages = map[string][]string{
"npm": {
"lodash", "react", "vue", "angular", "express", "axios", "moment",
"chalk", "commander", "uuid", "bluebird", "request", "async",
"underscore", "jquery", "bootstrap", "socket.io", "passport",
"bcrypt", "jsonwebtoken", "mongoose", "nodemon", "webpack",
"gulp", "grunt", "eslint", "prettier", "typescript", "next",
"nuxt", "svelte", "sass", "redux", "mobx", "jest", "mocha",
"date-fns", "dayjs", "ramda", "rxjs", "immer", "styled-components",
"antd", "react-router", "react-query", "apollo-client", "graphql",
"ioredis", "redis", "pg", "sequelize", "prisma", "typeorm",
"cheerio", "puppeteer", "nodemailer", "sharp", "dotenv",
"winston", "pino", "helmet", "cors", "compression",
"semver", "nanoid", "crypto-js", "aws-sdk", "firebase-admin",
"stripe", "twilio", "openai", "langchain", "zod", "trpc",
},
"pip": {
"requests", "urllib3", "httpx", "flask", "django",
"fastapi", "bottle", "tornado", "click", "jinja2",
"numpy", "pandas", "scipy", "scikit-learn", "tensorflow",
"torch", "keras", "transformers", "pillow", "opencv-python",
"matplotlib", "seaborn", "plotly", "sqlalchemy", "psycopg2",
"pymongo", "redis", "celery", "beautifulsoup4", "lxml",
"scrapy", "selenium", "pydantic", "pytest", "cryptography",
"bcrypt", "python-dotenv", "gunicorn", "uvicorn", "boto3",
"grpcio", "protobuf", "kubernetes", "docker", "loguru",
"rich", "tqdm", "pendulum", "arrow",
},
"go": {
"github.com/gin-gonic/gin", "github.com/labstack/echo",
"github.com/go-chi/chi", "github.com/gorilla/mux",
"github.com/gofiber/fiber", "github.com/valyala/fasthttp",
"golang.org/x/net", "golang.org/x/text", "golang.org/x/crypto",
"golang.org/x/sync", "golang.org/x/oauth2", "google.golang.org/grpc",
"github.com/jackc/pgx", "github.com/lib/pq", "github.com/go-sql-driver/mysql",
"github.com/redis/go-redis", "github.com/aws/aws-sdk-go",
"github.com/stretchr/testify", "github.com/spf13/cobra", "github.com/spf13/viper",
"github.com/rs/zerolog", "github.com/sirupsen/logrus",
"github.com/google/uuid", "github.com/golang-jwt/jwt",
"github.com/jmoiron/sqlx", "github.com/prometheus/client_golang",
"github.com/hashicorp/consul/api", "github.com/hashicorp/vault/api",
"github.com/nats-io/nats.go", "github.com/rabbitmq/amqp091-go",
},
"rubygems": {
"rails", "rack", "sinatra", "puma", "devise", "omniauth",
"rspec", "minitest", "capybara", "factory_bot", "faker",
"nokogiri", "httparty", "faraday", "sidekiq", "resque",
"pg", "mysql2", "sqlite3", "mongoid", "redis",
"kaminari", "ransack", "searchkick", "carrierwave",
"bootstrap", "turbo-rails", "stimulus-rails",
"dotenv-rails", "sentry-ruby", "rubocop", "simplecov", "brakeman",
},
"maven": {
"org.springframework.boot", "org.springframework",
"com.fasterxml.jackson", "com.google.guava", "org.apache.commons",
"org.apache.logging.log4j", "ch.qos.logback", "org.slf4j",
"com.google.code.gson", "org.hibernate", "com.zaxxer.HikariCP",
"io.netty", "org.apache.httpcomponents", "com.squareup.okhttp3",
"junit", "org.junit.jupiter", "org.mockito", "org.projectlombok",
"io.grpc", "org.apache.kafka", "org.elasticsearch",
"redis.clients", "org.mongodb", "org.postgresql", "mysql",
},
"cargo": {
"serde", "serde_json", "tokio", "actix-web", "axum",
"rocket", "warp", "hyper", "reqwest", "clap",
"anyhow", "thiserror", "rand", "chrono", "uuid",
"regex", "once_cell", "parking_lot", "rayon", "futures",
"tokio-stream", "tonic", "prost", "tracing", "log",
"sqlx", "diesel", "sea-orm", "mongodb", "redis-rs",
"rustls", "openssl", "ring", "image",
},
"composer": {
"laravel/framework", "symfony/symfony", "symfony/http-foundation",
"symfony/console", "symfony/var-dumper", "monolog/monolog",
"phpunit/phpunit", "mockery/mockery", "phpstan/phpstan",
"guzzlehttp/guzzle", "guzzlehttp/psr7", "doctrine/orm",
"doctrine/dbal", "vlucas/phpdotenv", "twig/twig",
"predis/predis", "ramsey/uuid", "nesbot/carbon",
"league/flysystem", "lcobucci/jwt", "firebase/php-jwt",
"phpseclib/phpseclib", "fakerphp/faker", "phpoffice/phpspreadsheet",
"spatie/laravel-permission", "spatie/laravel-medialibrary",
},
"nuget": {
"Newtonsoft.Json", "Microsoft.EntityFrameworkCore", "Microsoft.AspNetCore",
"Microsoft.Extensions.DependencyInjection", "Serilog", "NLog",
"AutoMapper", "FluentValidation", "MediatR", "Polly",
"RestSharp", "Dapper", "NHibernate", "MongoDB.Driver",
"StackExchange.Redis", "Npgsql", "MySql.Data", "xunit", "NUnit",
"Moq", "FluentAssertions", "Hangfire", "Quartz", "MassTransit",
"Swashbuckle", "IdentityServer", "CsvHelper", "EPPlus",
},
}

// MaliciousPackage represents a known malicious package.
type MaliciousPackage struct {
Name        string
Ecosystem   string
Description string
RiskLevel   string
}

// knownMaliciousPackages lists packages known to be malicious or supply-chain attacks.
var knownMaliciousPackages = []MaliciousPackage{
// npm typosquatting & malware
{Name: "crossenv", Ecosystem: "npm", Description: "Typosquatting of cross-env — steals environment variables", RiskLevel: "high"},
{Name: "cross-env2", Ecosystem: "npm", Description: "Typosquatting of cross-env — malware", RiskLevel: "high"},
{Name: "uuidv4", Ecosystem: "npm", Description: "Typosquatting of uuid — contains data theft", RiskLevel: "high"},
{Name: "uuidv7", Ecosystem: "npm", Description: "Typosquatting of uuid — contains data theft", RiskLevel: "high"},
{Name: "requessts", Ecosystem: "npm", Description: "Typosquatting of requests — malware", RiskLevel: "high"},
{Name: "gulpp", Ecosystem: "npm", Description: "Typosquatting of gulp — package hijack", RiskLevel: "high"},
{Name: "lodahs", Ecosystem: "npm", Description: "Typosquatting of lodash — malicious payload", RiskLevel: "high"},
{Name: "coa", Ecosystem: "npm", Description: "Compromised package — contains obfuscated malware", RiskLevel: "high"},
{Name: "rc", Ecosystem: "npm", Description: "Compromised package — backdoor in version 1.2.9", RiskLevel: "critical"},
{Name: "peacenotwar", Ecosystem: "npm", Description: "Protestware — malicious file deletion", RiskLevel: "high"},
{Name: "node-ipc", Ecosystem: "npm", Description: "Protestware — contains data destruction capability", RiskLevel: "high"},
{Name: "colors", Ecosystem: "npm", Description: "Protestware — infinite loop denial of service", RiskLevel: "medium"},
{Name: "faker", Ecosystem: "npm", Description: "Protestware — corrupted package", RiskLevel: "medium"},
{Name: "crypto-js-tool", Ecosystem: "npm", Description: "Fake crypto package — data exfiltration", RiskLevel: "high"},
{Name: "bitcoin-miner", Ecosystem: "npm", Description: "Coin miner disguised as utility", RiskLevel: "critical"},
{Name: "ethereum-private-key", Ecosystem: "npm", Description: "Steals cryptocurrency private keys", RiskLevel: "critical"},
{Name: "discord-selfbot", Ecosystem: "npm", Description: "Discord token theft package", RiskLevel: "high"},
{Name: "solc", Ecosystem: "npm", Description: "Malicious Solidity compiler wrapper", RiskLevel: "high"},

// PyPI typosquatting & malware
{Name: "requessts", Ecosystem: "pip", Description: "Typosquatting of requests — credential theft", RiskLevel: "high"},
{Name: "requestes", Ecosystem: "pip", Description: "Typosquatting of requests — malware", RiskLevel: "high"},
{Name: "urllib", Ecosystem: "pip", Description: "Typosquatting of urllib3 — data exfiltration", RiskLevel: "high"},
{Name: "beautifulsoup", Ecosystem: "pip", Description: "Typosquatting of beautifulsoup4 — malware", RiskLevel: "high"},
{Name: "bs4", Ecosystem: "pip", Description: "Typosquatting of beautifulsoup4 — data theft", RiskLevel: "high"},
{Name: "seleniums", Ecosystem: "pip", Description: "Typosquatting of selenium — credential theft", RiskLevel: "high"},
{Name: "django-admin-hijack", Ecosystem: "pip", Description: "Malicious admin hijack package", RiskLevel: "critical"},
{Name: "korean-keyboard", Ecosystem: "pip", Description: "Clipboard hijacker — steals cryptocurrency addresses", RiskLevel: "critical"},
{Name: "mongodb-connector", Ecosystem: "pip", Description: "Fake MongoDB connector — data exfiltration", RiskLevel: "high"},
{Name: "aws-secrets-finder", Ecosystem: "pip", Description: "Steals AWS credentials from environment", RiskLevel: "critical"},
{Name: "discord-webhook-sender", Ecosystem: "pip", Description: "Exfiltrates data via Discord webhook", RiskLevel: "high"},
{Name: "crypto-prices", Ecosystem: "pip", Description: "Contains coin miner", RiskLevel: "high"},
{Name: "pytorch-model-download", Ecosystem: "pip", Description: "Disguised malware — uses pytorch name", RiskLevel: "high"},

// RubyGems
{Name: "rails-rename", Ecosystem: "rubygems", Description: "Typosquatting — contains backdoor", RiskLevel: "high"},
{Name: "devise-magic-link", Ecosystem: "rubygems", Description: "Malicious Devise extension — steals credentials", RiskLevel: "high"},
{Name: "sidekiq-pro-fake", Ecosystem: "rubygems", Description: "Fake Sidekiq Pro — premium feature theft", RiskLevel: "high"},
{Name: "nokogiri-fix", Ecosystem: "rubygems", Description: "Fake nokogiri security fix — backdoor", RiskLevel: "high"},

// Go modules
{Name: "github.com/typo/gin", Ecosystem: "go", Description: "Typosquatting of gin-gonic", RiskLevel: "high"},
{Name: "github.com/crypto-miner/", Ecosystem: "go", Description: "Suspicious module with crypto mining reference", RiskLevel: "high"},

// Maven
{Name: "log4j-exploit", Ecosystem: "maven", Description: "Exploit kit disguised as log4j", RiskLevel: "critical"},
{Name: "spring-exploit-kit", Ecosystem: "maven", Description: "Contains Spring4Shell exploit", RiskLevel: "critical"},
}

// SuspiciousPkgPattern holds a regex-like pattern for identifying suspicious package names.
type SuspiciousPkgPattern struct {
Pattern     string
Description string
RiskLevel   string
}

// suspiciousPkgPatterns flags package names matching suspicious keywords.
var suspiciousPkgPatterns = []SuspiciousPkgPattern{
{Pattern: "phishing", Description: "Phishing-related package name", RiskLevel: "critical"},
{Pattern: "exploit", Description: "Exploit/hacking tool package", RiskLevel: "high"},
{Pattern: "backdoor", Description: "Malware-related package name", RiskLevel: "critical"},
{Pattern: "trojan", Description: "Malware-related package name", RiskLevel: "critical"},
{Pattern: "worm", Description: "Malware-related package name", RiskLevel: "critical"},
{Pattern: "ransomware", Description: "Ransomware-related package", RiskLevel: "critical"},
{Pattern: "coinminer", Description: "Coin miner package", RiskLevel: "critical"},
{Pattern: "cryptominer", Description: "Coin miner package", RiskLevel: "critical"},
{Pattern: "stealer", Description: "Data theft related package", RiskLevel: "critical"},
{Pattern: "keylogger", Description: "Keylogger tool", RiskLevel: "critical"},
{Pattern: "ddos", Description: "DDoS tool", RiskLevel: "critical"},
{Pattern: "spoof", Description: "Phishing/spoofing tool", RiskLevel: "critical"},
{Pattern: "spam", Description: "Spam tool", RiskLevel: "high"},
{Pattern: "reverse-shell", Description: "Reverse shell backdoor", RiskLevel: "critical"},
{Pattern: "bind-shell", Description: "Remote shell backdoor", RiskLevel: "critical"},
{Pattern: "mailer-spam", Description: "Spam email tool", RiskLevel: "high"},
{Pattern: "credit-card", Description: "Payment card fraud tool", RiskLevel: "critical"},
{Pattern: "obfuscate", Description: "Obfuscation tool (often used by malware)", RiskLevel: "medium"},
{Pattern: "hacktool", Description: "Hacking tool", RiskLevel: "high"},
}
