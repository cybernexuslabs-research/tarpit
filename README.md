# TarPit Honeypot

A Flask-based web honeypot designed to detect, log, and alert on unauthorized access attempts. Captures credentials, file probes, API scraping, and scanning activity — then ships real-time alerts to Slack.

---

## Features

- **Fake login pages** — Generic, WordPress, and phpMyAdmin login forms that capture submitted credentials
- **Honeytoken fields** — Hidden form fields that only bots fill, flagging automated attacks
- **Fake admin panels** — `/admin`, `/wp-admin`, `/phpmyadmin`, `/cpanel`, `/administrator`
- **Sensitive file traps** — Serves realistic fake content for `.env`, `wp-config.php`, `.htpasswd`, `.git/config`, `/etc/passwd`, `config.php`, and backup files
- **Fake API endpoints** — `/api/v1/users`, `/api/v1/config`, `/api/keys` return plausible data including canary tokens
- **Canary tokens** — Fake AWS keys, API keys, DB passwords, Stripe keys, and SendGrid keys embedded in responses. If these appear in external services, you know they were stolen.
- **Scanner detection** — Flags IPs exceeding a configurable request threshold within a time window
- **GeoIP enrichment** — Every logged event includes country, city, ISP, and proxy/hosting detection
- **Slack alerting** — Real-time webhook alerts with cooldown to prevent spam
- **Structured logging** — JSON-lines log files per category for easy parsing

---

## Project Structure

```
TarPit/
├── app.py              # Main Flask app — all routes and trap logic
├── config.py           # Environment-based configuration
├── geoip.py            # IP enrichment via ip-api.com (LRU cached)
├── alerts.py           # Slack webhook alerts with per-IP cooldown
├── logger.py           # Structured JSON log writers
├── tracker.py          # In-memory scanner/rate detection
├── requirements.txt
├── .env.example        # Copy to .env and configure
├── .gitignore
├── templates/
│   ├── login.html      # Generic login page
│   ├── admin.html      # Fake admin dashboard
│   └── wp_login.html   # WordPress-style login page
└── logs/               # Auto-created; one .log file per event category
```

---

## Setup

### 1. Clone and install dependencies

```bash
git clone <your-repo-url> TarPit
cd TarPit
python3 -m venv venv
source venv/bin/activate
pip install -r requirements.txt
```

### 2. Configure environment

```bash
cp .env.example .env
```

Edit `.env`:

```env
SLACK_WEBHOOK_URL=https://hooks.slack.com/services/YOUR/WEBHOOK/URL
SECRET_KEY=replace-with-a-long-random-string
LOG_DIR=logs
SCANNER_THRESHOLD=10
SCANNER_WINDOW=60
ALERT_COOLDOWN=300
```

### 3. Create a Slack Webhook

1. Go to [api.slack.com/apps](https://api.slack.com/apps) → **Create New App** → **From scratch**
2. Under **Features**, select **Incoming Webhooks** → enable it
3. Click **Add New Webhook to Workspace** → choose a channel
4. Copy the webhook URL into `.env`

### 4. Run

**Development:**
```bash
python app.py
```

**Production (recommended):**
```bash
gunicorn -w 4 -b 0.0.0.0:80 app:app
```

> Run as a service using systemd, Docker, or your cloud provider's process manager.

---

## Slack Alerts

### Always fires (every hit)
| Event | Color |
|---|---|
| Login credential captured | 🔴 Red |
| WP login credential captured | 🔴 Red |
| phpMyAdmin credential captured | 🔴 Red |
| `.env` file probe | 🔴 Red |
| `wp-config.php` probe | 🔴 Red |
| `config.php` probe | 🔴 Red |
| `/api/config` or `/api/keys` hit (canary tokens exposed) | 🔴 Red |
| `.htpasswd` probe | 🟠 Orange |
| `.git/config` probe | 🟠 Orange |
| `/etc/passwd` probe | 🟠 Orange |
| Backup file probe (`.zip`, `.sql`) | 🟠 Orange |
| `xmlrpc.php` probe | 🟠 Orange |

### Fires with cooldown (default: once per IP per 5 minutes)
| Event | Color |
|---|---|
| Admin panel access | 🟠 Orange |
| WP-admin / wp-login.php access | 🟠 Orange |
| phpMyAdmin / cPanel page visit | 🟠 Orange |
| Scanner detected | 🔴 Red |
| Interesting catch-all path | 🟡 Yellow |
| API endpoint hit | 🟡 Yellow |

---

## Log Files

All logs are written to the `logs/` directory as JSON lines. Each entry includes timestamp, IP, method, path, user-agent, referer, and GeoIP data.

| File | Contents |
|---|---|
| `credentials.log` | All captured usernames and passwords |
| `probes.log` | File and directory probe attempts |
| `api_hits.log` | Fake API endpoint hits |
| `admin_hits.log` | Admin panel page visits |
| `general.log` | Scanner detections and catch-all requests |
| `canary_tokens.log` | Canary token values generated at startup |

### Example log entry

```json
{
  "timestamp": "2026-01-15T04:32:11Z",
  "event": "credential_capture",
  "ip": "203.0.113.42",
  "method": "POST",
  "path": "/login",
  "user_agent": "Mozilla/5.0 ...",
  "username": "admin",
  "password": "password123",
  "bot_field_filled": false,
  "scanner": false,
  "geo": {
    "country": "China",
    "regionName": "Beijing",
    "city": "Beijing",
    "isp": "China Telecom",
    "proxy": false,
    "hosting": false
  }
}
```

---

## Canary Tokens

On every startup, TarPit generates unique fake credentials and logs them to `logs/canary_tokens.log`:

- **AWS Access Key** — embedded in `.env` and `/api/config`
- **AWS Secret Key** — embedded in `.env` and `/api/config`
- **Generic API Key** — embedded in `/api/keys` and `config.php`
- **Database Password** — embedded in `.env`, `wp-config.php`, and `config.php`
- **Stripe Secret Key** — embedded in `.env` and `/api/keys`
- **SendGrid API Key** — embedded in `.env` and `/api/config`

If any of these values appear in AWS CloudTrail, Stripe logs, or other external services, an attacker exfiltrated and used them. Cross-reference `canary_tokens.log` to confirm.

---

## Fake Response Headers

All responses include misleading server headers to attract exploit attempts targeting specific stacks:

```
Server: Apache/2.4.41 (Ubuntu)
X-Powered-By: PHP/7.4.3
```

---

## Scanner Detection

TarPit tracks request counts per IP in a rolling time window. When an IP exceeds `SCANNER_THRESHOLD` requests within `SCANNER_WINDOW` seconds, it is flagged as a scanner. The flag appears in log entries (`"scanner": true`) and triggers a Slack alert.

Configurable via `.env`:
```env
SCANNER_THRESHOLD=10   # hits before flagging
SCANNER_WINDOW=60      # rolling window in seconds
```

---

## Deployment Notes

- Place behind a reverse proxy (nginx, Caddy) for TLS termination
- Set `X-Forwarded-For` passthrough so real attacker IPs are captured
- Consider a dedicated low-cost VPS or cloud instance with a fresh IP
- Do **not** run `DEBUG=true` in production
- The `logs/` directory and `.env` file are excluded from git via `.gitignore`
