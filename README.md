# PhishGuard — Scam & Phishing Detection Platform

An evidence-based web application for analysing suspicious **URLs**, **domains**, **SMS/email/chat messages** and pasted text. It combines rule-based heuristics, SSRF-protected redirect inspection and optional threat-intelligence providers into an explainable report.

> **Honest claim:** PhishGuard does **not** prove that anything is safe. A `Safe` result means *no significant threat indicators were detected by the checks that could be performed*. Every report carries this disclaimer, and unavailable checks are listed explicitly instead of being treated as clean results.

---

## Contents

1. [Features](#features)
2. [Architecture](#architecture)
3. [Quick start](#quick-start)
4. [Configuration](#configuration)
5. [Threat-intelligence providers](#threat-intelligence-providers)
6. [API reference](#api-reference)
7. [How classification works](#how-classification-works)
8. [Security controls](#security-controls)
9. [Testing & QA results](#testing--qa-results)
10. [Deployment](#deployment)
11. [Known limitations](#known-limitations)
12. [Project structure](#project-structure)

---

## Features

- **URL scanner** — parses URLs/domains/IP literals/shorteners; detects punycode and homograph tricks, misleading subdomains, brand impersonation, abused TLDs, credential-bearing query strings, unusual ports and plain HTTP. Follows redirects safely and flags cross-domain redirects and HTTPS downgrades.
- **Message scanner** — detects urgency, threats, prize claims, impersonation, credential/payment requests, secrecy requests, obfuscated links (`hxxp`, `[.]`) and generic greetings. Extracts links and analyses each one independently.
- **Explainable risk scoring** — every indicator carries a visible weight and a source (`heuristic`, `network`, `intel`). Confirmed provider matches are labelled separately from heuristic warnings.
- **Four-way verdict** — `Malicious`, `Suspicious`, `Safe`, `Unknown`, plus a `low`/`medium`/`high` confidence indicator and explicit check coverage.
- **Reports** — full structured report with copy-to-clipboard and JSON/TXT download.
- **History** — persistent SQLite storage, search, classification/type filters, pagination, view, rescan, per-record delete and clear-all.
- **UI** — six routed pages, light/dark themes with persistence, responsive from 320px to 1920px, loading skeletons, reduced-motion support and keyboard shortcuts (`Ctrl+K`, `/`, `?`, `Ctrl+Enter`, `Esc`).
- **No fabricated results** — unconfigured or failing providers are reported as `not_configured` / `unavailable`, never as a clean match.

---

## Architecture

```
Browser (React 19 + TypeScript + Tailwind, Vite)
   │  fetch /api/...  (Vite dev proxy → FastAPI)
   ▼
FastAPI  ── CORS · rate limit · security headers
   ├── POST /api/scan/url | /api/scan/message
   ├── GET/DELETE /api/history...
   └── GET /api/status | /api/health | /api/history/stats
          │
          ├── detection/engine.py        orchestration + report assembly
          │     ├── url_analysis.py      domain/URL heuristics
          │     ├── message_analysis.py  language heuristics + link extraction
          │     ├── network.py           SSRF-safe redirect/transport inspection
          │     ├── threat_intel.py      GSB · VirusTotal · URLhaus
          │     └── scoring.py           risk score, verdict, confidence
          └── db/scan_store.py           SQLAlchemy persistence (SQLite default)
```

The frontend has no direct database access and holds no API keys. All secrets stay in the backend environment.

---

## Quick start

### Prerequisites

- Python **3.12+**
- Node.js **20+** and npm
- (Optional) Docker + Docker Compose

### 1. Backend

```bash
# macOS / Linux
cd scam-phishing-detection-platform/backend
python -m venv .venv && source .venv/bin/activate
pip install -r requirements-dev.txt
cp .env.example .env
python -m uvicorn app.main:app --host 127.0.0.1 --port 8000
```

```powershell
# Windows PowerShell
cd scam-phishing-detection-platform\backend
python -m venv .venv; .\.venv\Scripts\Activate.ps1
pip install -r requirements-dev.txt
Copy-Item .env.example .env
python -m uvicorn app.main:app --host 127.0.0.1 --port 8000
```

API docs: <http://127.0.0.1:8000/api/docs> · health: <http://127.0.0.1:8000/api/health>

### 2. Frontend

```bash
cd scam-phishing-detection-platform/frontend
npm install
cp .env.example .env      # optional; default is /api
npm run dev
```

Open <http://127.0.0.1:5173>. Vite proxies `/api` to `http://127.0.0.1:8000`.

### 3. Production build (frontend)

```bash
npm run build      # type-check + Vite production bundle in dist/
npm run preview    # serve the bundle locally on :4173
```

---

## Configuration

All settings live in `backend/.env` (see `backend/.env.example`). None are required for the app to function; heuristics work without any key.

| Variable | Default | Purpose |
|---|---|---|
| `APP_NAME` | `PhishGuard` | Display name in API metadata |
| `ENVIRONMENT` | `development` | Reported by `/api/status` |
| `DATABASE_URL` | `sqlite:///./data/scans.db` | SQLAlchemy DSN (SQLite or PostgreSQL) |
| `CORS_ORIGINS` | localhost:5173 | Comma-separated allowed browser origins |
| `RATE_LIMIT_PER_MINUTE` | `60` | Per-client-IP process-local limit |
| `REQUEST_TIMEOUT_SECONDS` | `5` | Timeout for outbound provider/redirect checks |
| `ENABLE_NETWORK_CHECKS` | `true` | Set `false` to disable all outbound HTTP/DNS checks |
| `MAX_REDIRECTS` | `5` | Redirect hop cap |
| `CACHE_TTL_SECONDS` | `1800` | Threat-intel result cache TTL |
| `MAX_URL_LENGTH` | `2048` | Input validation limit |
| `MAX_MESSAGE_LENGTH` | `20000` | Input validation limit |
| `MAX_LINKS_PER_MESSAGE` | `5` | Links extracted per message |
| `STORE_RAW_CONTENT` | `true` | Store raw input so records can be rescanned; `false` stores only a redacted preview + SHA-256 hash |
| `GOOGLE_SAFE_BROWSING_KEY` | empty | Google Safe Browsing API key |
| `VIRUSTOTAL_API_KEY` | empty | VirusTotal API key |
| `URLHAUS_ENABLED` | `true` | Enables the URLhaus provider |
| `URLHAUS_AUTH_KEY` | empty | Free abuse.ch Auth-Key (required since 2025) |

Frontend: `VITE_API_URL` (default `/api`). When deploying the SPA on a different origin, point it at the API's absolute URL.

---

## Threat-intelligence providers

| Provider | Key | Behaviour |
|---|---|---|
| Google Safe Browsing | `GOOGLE_SAFE_BROWSING_KEY` | v4 `threatMatches:find`; classifies MALWARE / SOCIAL_ENGINEERING / etc. |
| VirusTotal | `VIRUSTOTAL_API_KEY` | v3 URL report; `malicious > 0` engines → confirmed match; 404 → not in dataset |
| URLhaus | `URLHAUS_AUTH_KEY` | v1 `/url/` query with `Auth-Key` header; `query_status=ok` → confirmed malware URL |

Providers are queried concurrently with a short TTL cache. A failure returns `unavailable` (or `rate_limited`) and is shown in the report. **No key → `not_configured`, never `no_match`.** The app remains fully usable with heuristics alone.

Obtain keys from:
- Google Safe Browsing: <https://developers.google.com/safe-browsing/>
- VirusTotal: <https://www.virustotal.com/gui/my-apikey>
- URLhaus Auth-Key (free): <https://auth.abuse.ch/>

---

## API reference

| Method | Path | Description |
|---|---|---|
| `POST` | `/api/scan/url` | `{ "input": string, "save": boolean }` → `{ report, saved }` |
| `POST` | `/api/scan/message` | Same shape; analyses text and embedded links |
| `GET` | `/api/history` | `search`, `classification`, `scan_type`, `limit` (1–100), `offset` |
| `GET` | `/api/history/stats` | Counts by classification |
| `GET` | `/api/history/{id}` | Full record: report + raw content (if retained) |
| `DELETE` | `/api/history/{id}` | Delete one record |
| `DELETE` | `/api/history` | Clear all records |
| `GET` | `/api/status` | Provider configuration and feature flags — **no secret values** |
| `GET` | `/api/health`, `/health` | Liveness checks |

Interactive OpenAPI docs: `/api/docs`.

---

## How classification works

1. Each heuristic/network/intel check adds an `Indicator` with an explicit weight:
   `info 0 · low 6 · medium 16 · high 30 · critical 55`.
2. `risk_score = min(100, sum(weights))`.
3. Verdict:
   - **Malicious** — confirmed critical intel match, or score ≥ 75.
   - **Suspicious** — score ≥ 35.
   - **Safe** — score < 35 and at least one check produced usable evidence.
   - **Unknown** — too little evidence to judge. This includes targets whose outbound inspection was deliberately blocked (e.g. internal addresses or failed DNS) when no strong heuristic or intel evidence exists.
4. Confidence is raised by confirmed intel, multiple strong signals, or complete clean check coverage; lowered when key checks were unavailable.

Weights, thresholds and the "never claim absolute safety" rule are implemented in `backend/app/detection/scoring.py`.

---

## Security controls

- API keys are backend-only environment variables; `/api/status` reports only configured/not configured.
- Strict Pydantic input validation and length limits; React never injects user text as HTML.
- SSRF protection: http(s) only, ports 80/443 only, no credentials in URL, internal hostnames blocked, **all** resolved A/AAAA records must be globally routable, re-validated at every redirect hop, redirect cap, headers-only streaming, no response body read, no page execution.
- Short timeouts, per-provider exception isolation, concurrency limits and a TTL result cache.
- CORS allow-list, `nosniff`, `X-Frame-Options: DENY`, restrictive CSP, `Referrer-Policy`, `Permissions-Policy`, COOP/CORP, HSTS on HTTPS.
- Process-local rate limiting (replace with a shared store for multi-worker deployments).
- Local SQLite by default; history list returns redacted previews, and raw text can be disabled with `STORE_RAW_CONTENT=false`.

---

## Testing & QA results

Run the automated suite:

```bash
# From the project root (pytest.ini puts backend/ on the import path)
cd scam-phishing-detection-platform
pip install -r backend/requirements-dev.txt
python -m pytest
# → 18 passed

# Or from backend/: python -m pytest -q

cd frontend
npm install
npm run build        # tsc --noEmit && vite build
npm audit            # 0 vulnerabilities
```

**QA actually performed in this environment (Chromium, in-app browser):**

- Dashboard, URL Scanner, Message Scanner, Scan Report, Scan History and Help & Settings all render with no console errors.
- URL scan of a brand-impersonation URL → `Suspicious`, score 60, correct indicators; full report shows domain decomposition, provider statuses, unavailable checks and recommendations.
- Message scan of a prize/credential scam → `Malicious`, score 100, high confidence; extracted link analysed independently.
- A URL pointing at a loopback address returns `Unknown` (blocked inspection) rather than a misleading `Safe`.
- Rescan from History and from the report navigates to a new report; filters, search, per-record delete and clear-all verified against the API.
- Copy-to-clipboard (including the non-secure-context fallback) and JSON download verified.
- Light/dark toggle persists across reload; keyboard shortcuts `Ctrl+K`, `/`, `?` verified.
- Layout checked at 320, 375, 430, 768, 1024, 1280, 1440 and 1920 CSS px: **no horizontal overflow** on any route. A real grid min-width overflow found during testing was fixed with `minmax(0, 1fr)` tracks.

**Not verified here:** Firefox, Safari and Edge; physical devices; live responses from GSB/VirusTotal/URLhaus (no API keys were available — URLhaus correctly reported `unavailable` when called without a key, which is why the current Auth-Key requirement was implemented).

---

## Deployment

### Docker Compose

```bash
cd scam-phishing-detection-platform
cp backend/.env.example backend/.env    # optionally add API keys
docker compose up --build -d
```

Frontend: <http://localhost:5173> · API: <http://localhost:8000/api/docs>.
Compose substitutes secrets from a root `.env` (never commit it) into the backend container.

### Manual production

```bash
# Backend (behind a TLS reverse proxy)
uvicorn app.main:app --host 127.0.0.1 --port 8000 --workers 2

# Frontend
npm run build
# serve dist/ with nginx; proxy /api/ to the backend
```

For a multi-worker or multi-host deployment:
- set `DATABASE_URL` to PostgreSQL and install `psycopg[binary]`;
- replace the in-memory rate limiter and intel cache with Redis/shared storage;
- enforce network egress allow-listing as defence in depth against DNS rebinding;
- terminate TLS at the proxy (HSTS is already emitted on HTTPS requests).

---

## Known limitations

- Heuristics can produce false positives/negatives. Abused-TLD and brand lists are indicative, not authoritative.
- No email authentication headers (SPF/DKIM/DMARC) are parsed; sender identity cannot be verified.
- Redirect inspection validates DNS at each hop but cannot fully eliminate DNS rebinding between validation and connection.
- The rate limiter and intel cache are process-local.
- `STORE_RAW_CONTENT=true` keeps raw message text locally to enable rescan; set it to `false` in privacy-sensitive deployments (message records then cannot be rescanned).
- No user accounts or multi-tenancy: the local history is shared by anyone with access to the instance.

---

## Project structure

```
scam-phishing-detection-platform/
├── backend/
│   ├── app/
│   │   ├── main.py                 # FastAPI app, middleware, lifespan
│   │   ├── schemas.py              # validated request/response models
│   │   ├── core/                   # config, database, cache, security middleware
│   │   ├── detection/              # url_analysis, message_analysis, network,
│   │   │                           # threat_intel, scoring, engine, models
│   │   ├── db/scan_store.py        # history persistence
│   │   └── api/routes/             # scan, history, meta
│   ├── tests/                      # 18 pytest tests
│   ├── requirements.txt
│   ├── requirements-dev.txt
│   ├── .env.example
│   └── Dockerfile
├── frontend/
│   ├── src/
│   │   ├── components/             # Layout, ScanForm, ReportView, badges, gauges...
│   │   ├── context/ThemeContext.tsx
│   │   ├── lib/                    # api client, formatting, report export
│   │   ├── pages/                  # six routed pages
│   │   ├── App.tsx / main.tsx / types.ts / index.css
│   ├── vite.config.ts / tailwind.config.js / tsconfig.json
│   ├── .env.example / Dockerfile / nginx.conf
├── docker-compose.yml
├── .gitignore
└── README.md
```
