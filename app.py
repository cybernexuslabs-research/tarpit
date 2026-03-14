import json
import os
import random
import string
from datetime import datetime

from flask import Flask, Response, jsonify, render_template, request

from alerts import send_slack
from config import SCANNER_WINDOW, SECRET_KEY
from logger import (
    admin_logger,
    api_logger,
    canary_logger,
    credential_logger,
    general_logger,
    get_ip,
    log_event,
    probe_logger,
)
from tracker import is_scanner, record_hit

app = Flask(__name__)
app.secret_key = SECRET_KEY


# ── Canary Token Generation ────────────────────────────────────────────────────
# Generated once at startup. Logged to logs/canary_tokens.log.
# If these values appear in external services (AWS, Stripe, etc.) you've been breached.

def _rnd(chars: str, n: int) -> str:
    return "".join(random.choices(chars, k=n))

_AZ09 = string.ascii_uppercase + string.digits
_az09 = string.ascii_letters + string.digits

CANARY_AWS_KEY     = "AKIA" + _rnd(_AZ09, 16)
CANARY_AWS_SECRET  = _rnd(_az09 + "/+", 40)
CANARY_API_KEY     = "sk-" + _rnd(_az09, 48)
CANARY_DB_PASS     = _rnd(_az09 + "!@#$%^&*", 24)
CANARY_STRIPE_KEY  = "sk_live_" + _rnd(_az09, 32)
CANARY_SG_KEY      = "SG." + _rnd(_az09, 22) + "." + _rnd(_az09, 43)

canary_logger.info(json.dumps({
    "generated_at":     datetime.utcnow().isoformat() + "Z",
    "canary_aws_key":    CANARY_AWS_KEY,
    "canary_aws_secret": CANARY_AWS_SECRET,
    "canary_api_key":    CANARY_API_KEY,
    "canary_db_pass":    CANARY_DB_PASS,
    "canary_stripe_key": CANARY_STRIPE_KEY,
    "canary_sg_key":     CANARY_SG_KEY,
}))


# ── Fake response content ──────────────────────────────────────────────────────

def _env_content() -> str:
    return f"""APP_ENV=production
DEBUG=false
SECRET_KEY=a8f5f167f44f4964e6c998dee827110c
DATABASE_URL=postgresql://app_user:{CANARY_DB_PASS}@db.internal.corp:5432/appdb
REDIS_URL=redis://cache.internal.corp:6379/0
AWS_ACCESS_KEY_ID={CANARY_AWS_KEY}
AWS_SECRET_ACCESS_KEY={CANARY_AWS_SECRET}
STRIPE_SECRET_KEY={CANARY_STRIPE_KEY}
SENDGRID_API_KEY={CANARY_SG_KEY}
MAIL_FROM=noreply@internal.corp
SESSION_LIFETIME=86400
"""

def _wpconfig_content() -> str:
    return f"""<?php
define( 'DB_NAME', 'wordpress_prod' );
define( 'DB_USER', 'wp_user' );
define( 'DB_PASSWORD', '{CANARY_DB_PASS}' );
define( 'DB_HOST', 'db.internal.corp' );
define( 'DB_CHARSET', 'utf8mb4' );
define( 'DB_COLLATE', '' );
define( 'AUTH_KEY',         '{_rnd(_az09, 40)}' );
define( 'SECURE_AUTH_KEY',  '{_rnd(_az09, 40)}' );
define( 'LOGGED_IN_KEY',    '{_rnd(_az09, 40)}' );
define( 'NONCE_KEY',        '{_rnd(_az09, 40)}' );
$table_prefix = 'wp_';
define( 'WP_DEBUG', false );
if ( ! defined( 'ABSPATH' ) ) {{
    define( 'ABSPATH', __DIR__ . '/' );
}}
require_once ABSPATH . 'wp-settings.php';
"""

_HTPASSWD = (
    "admin:$apr1$rBKqzjFt$N8MoVANs4LMGV5TJZ3Niy.\n"
    "webmaster:$apr1$Qd8BVTB4$xGnuA5vMK5KQmSjp7LhOR0\n"
    "deploy:$apr1$Yx3mNpLq$zGOb0fJHaKMnE8uT1sVvt.\n"
)

_GIT_CONFIG = """[core]
\trepositoryformatversion = 0
\tfilemode = true
\tbare = false
\tlogallrefupdates = true
[remote "origin"]
\turl = git@github.com:internal-corp/main-app.git
\tfetch = +refs/heads/*:refs/remotes/origin/*
[branch "main"]
\tremote = origin
\tmerge = refs/heads/main
[user]
\temail = deploy@internal.corp
\tname = Deploy Bot
"""

_PASSWD = """root:x:0:0:root:/root:/bin/bash
daemon:x:1:1:daemon:/usr/sbin:/usr/sbin/nologin
www-data:x:33:33:www-data:/var/www:/usr/sbin/nologin
app:x:1000:1000:App User:/home/app:/bin/bash
postgres:x:111:117:PostgreSQL administrator,,,:/var/lib/postgresql:/bin/bash
redis:x:112:118::/var/lib/redis:/usr/sbin/nologin
"""

_FAKE_USERS = [
    {"id": 1, "username": "admin",   "email": "admin@internal.corp",   "role": "administrator", "created": "2021-03-15", "active": True},
    {"id": 2, "username": "jsmith",  "email": "j.smith@internal.corp",  "role": "manager",       "created": "2021-04-22", "active": True},
    {"id": 3, "username": "dbaker",  "email": "d.baker@internal.corp",  "role": "developer",     "created": "2022-01-10", "active": True},
    {"id": 4, "username": "mwilson", "email": "m.wilson@internal.corp", "role": "user",          "created": "2022-06-05", "active": True},
    {"id": 5, "username": "rlee",    "email": "r.lee@internal.corp",    "role": "developer",     "created": "2023-02-18", "active": False},
]

_PHPMYADMIN_PAGE = """<!DOCTYPE html>
<html><head><title>phpMyAdmin</title>
<style>body{font-family:sans-serif;background:#f3f3f3;display:flex;align-items:center;justify-content:center;height:100vh;margin:0}
.box{background:#fff;padding:2rem;border:1px solid #ccc;width:320px}h1{font-size:1.2rem;margin-bottom:1rem;color:#333}
label{display:block;margin-bottom:.25rem;font-size:.85rem}
input[type=text],input[type=password],select{width:100%;padding:.4rem;margin-bottom:.75rem;border:1px solid #aaa;box-sizing:border-box}
input[type=submit]{background:#4272db;color:#fff;border:none;padding:.5rem 1rem;cursor:pointer;width:100%}</style>
</head><body><div class="box"><h1>phpMyAdmin</h1>
<form method="post">
<label>Server</label><input type="text" name="pma_servername" value="localhost">
<label>Username</label><input type="text" name="pma_username">
<label>Password</label><input type="password" name="pma_password">
<label>Auth type</label><select name="server"><option>MySQL</option></select>
<input type="submit" value="Go"></form></div></body></html>"""


# ── Fake response headers ──────────────────────────────────────────────────────

@app.after_request
def add_fake_headers(response):
    response.headers["Server"] = "Apache/2.4.41 (Ubuntu)"
    response.headers["X-Powered-By"] = "PHP/7.4.3"
    return response


# ── Login ─────────────────────────────────────────────────────────────────────

@app.route("/", methods=["GET"])
@app.route("/login", methods=["GET"])
def login_page():
    return render_template("login.html", error=None)


@app.route("/login", methods=["POST"])
def login_post():
    ip    = get_ip(request)
    count = record_hit(ip)

    username  = request.form.get("username", "").strip()
    password  = request.form.get("password", "").strip()
    bot_field = request.form.get("email_address", "")
    is_bot    = bool(bot_field)
    scanner   = is_scanner(ip)

    entry = log_event(credential_logger, "credential_capture", request, extra={
        "username":         username,
        "password":         password,
        "bot_field_filled": is_bot,
        "hit_count":        count,
        "scanner":          scanner,
    })

    label = "LOGIN ATTEMPT CAPTURED"
    if is_bot:    label += " (BOT)"
    if scanner:   label += " (SCANNER)"
    send_slack(label, entry, color="#ff0000", always=True)

    return render_template("login.html", error="Invalid username or password. Please try again.")


# ── Admin Panels ───────────────────────────────────────────────────────────────

@app.route("/admin", methods=["GET"])
@app.route("/admin/", methods=["GET"])
@app.route("/admin/<path:subpath>", methods=["GET", "POST"])
def admin_panel(subpath=""):
    ip    = get_ip(request)
    count = record_hit(ip)
    entry = log_event(admin_logger, "admin_access", request, extra={
        "hit_count": count,
        "scanner":   is_scanner(ip),
    })
    send_slack("ADMIN PANEL ACCESS", entry, color="#ff6600")
    return render_template("admin.html")


@app.route("/wp-admin", methods=["GET"])
@app.route("/wp-admin/", methods=["GET"])
@app.route("/wp-admin/<path:subpath>", methods=["GET", "POST"])
def wp_admin(subpath=""):
    ip    = get_ip(request)
    count = record_hit(ip)
    entry = log_event(admin_logger, "wp_admin_access", request, extra={
        "hit_count": count,
        "scanner":   is_scanner(ip),
    })
    send_slack("WP-ADMIN ACCESS", entry, color="#ff6600")
    return render_template("wp_login.html", error=None)


@app.route("/wp-login.php", methods=["GET", "POST"])
def wp_login():
    ip    = get_ip(request)
    count = record_hit(ip)

    if request.method == "POST":
        username  = request.form.get("log", "").strip()
        password  = request.form.get("pwd", "").strip()
        is_bot    = bool(request.form.get("website", ""))
        entry = log_event(credential_logger, "wp_credential_capture", request, extra={
            "username":         username,
            "password":         password,
            "bot_field_filled": is_bot,
            "hit_count":        count,
        })
        send_slack("WP LOGIN ATTEMPT CAPTURED", entry, color="#ff0000", always=True)
        return render_template(
            "wp_login.html",
            error="<strong>ERROR</strong>: The username <strong>{}</strong> is not registered on this site. If you are unsure of your username, try your email address instead.".format(username or "admin"),
        )

    entry = log_event(admin_logger, "wp_login_access", request, extra={"hit_count": count})
    send_slack("WP-LOGIN.PHP ACCESS", entry, color="#ffaa00")
    return render_template("wp_login.html", error=None)


@app.route("/phpmyadmin", methods=["GET", "POST"])
@app.route("/phpmyadmin/", methods=["GET", "POST"])
@app.route("/phpmyadmin/<path:subpath>", methods=["GET", "POST"])
def phpmyadmin(subpath=""):
    ip    = get_ip(request)
    count = record_hit(ip)

    if request.method == "POST":
        username = request.form.get("pma_username", "").strip()
        password = request.form.get("pma_password", "").strip()
        entry = log_event(credential_logger, "phpmyadmin_credential_capture", request, extra={
            "username":  username,
            "password":  password,
            "hit_count": count,
        })
        send_slack("PHPMYADMIN LOGIN ATTEMPT CAPTURED", entry, color="#ff0000", always=True)
    else:
        entry = log_event(admin_logger, "phpmyadmin_access", request, extra={
            "hit_count": count,
            "scanner":   is_scanner(ip),
        })
        send_slack("PHPMYADMIN ACCESS", entry, color="#ff6600")

    return Response(_PHPMYADMIN_PAGE, mimetype="text/html")


@app.route("/cpanel", methods=["GET"])
@app.route("/cpanel/", methods=["GET"])
@app.route("/administrator", methods=["GET"])
@app.route("/administrator/", methods=["GET"])
def other_admin():
    ip    = get_ip(request)
    count = record_hit(ip)
    entry = log_event(admin_logger, "admin_panel_access", request, extra={
        "hit_count": count,
        "scanner":   is_scanner(ip),
    })
    send_slack(f"ADMIN PANEL ACCESS: {request.path}", entry, color="#ff6600")
    return render_template("login.html", error=None)


# ── Fake API Endpoints ─────────────────────────────────────────────────────────

@app.route("/api/v1/users", methods=["GET", "POST"])
@app.route("/api/users", methods=["GET", "POST"])
def api_users():
    ip    = get_ip(request)
    count = record_hit(ip)
    entry = log_event(api_logger, "api_users_hit", request, extra={
        "hit_count": count,
        "body":      request.get_data(as_text=True)[:500],
    })
    send_slack("FAKE API /users HIT", entry, color="#ffd700")
    return jsonify({"status": "ok", "count": len(_FAKE_USERS), "users": _FAKE_USERS})


@app.route("/api/v1/config", methods=["GET"])
@app.route("/api/config", methods=["GET"])
def api_config():
    ip    = get_ip(request)
    count = record_hit(ip)
    entry = log_event(api_logger, "api_config_hit", request, extra={"hit_count": count})
    send_slack("FAKE API /config HIT — CANARY TOKENS EXPOSED", entry, color="#ff0000", always=True)
    return jsonify({
        "environment": "production",
        "debug": False,
        "database": {
            "host":     "db.internal.corp",
            "port":     5432,
            "name":     "appdb",
            "username": "app_user",
            "password": CANARY_DB_PASS,
        },
        "cache":  {"host": "redis.internal.corp", "port": 6379},
        "aws": {
            "region":            "us-east-1",
            "access_key_id":     CANARY_AWS_KEY,
            "secret_access_key": CANARY_AWS_SECRET,
            "bucket":            "company-prod-backups",
        },
        "email": {
            "provider": "sendgrid",
            "api_key":  CANARY_SG_KEY,
        },
    })


@app.route("/api/v1/keys", methods=["GET"])
@app.route("/api/keys", methods=["GET"])
def api_keys():
    ip    = get_ip(request)
    count = record_hit(ip)
    entry = log_event(api_logger, "api_keys_hit", request, extra={"hit_count": count})
    send_slack("FAKE API /keys HIT — CANARY TOKENS EXPOSED", entry, color="#ff0000", always=True)
    return jsonify({
        "api_keys": [
            {"name": "production", "key": CANARY_API_KEY, "created": "2023-01-15", "last_used": "2024-12-01"},
            {"name": "stripe",     "key": CANARY_STRIPE_KEY, "created": "2023-01-15"},
        ]
    })


@app.route("/api/v1/admin", methods=["GET", "POST"])
def api_admin():
    ip    = get_ip(request)
    count = record_hit(ip)
    entry = log_event(api_logger, "api_admin_hit", request, extra={
        "hit_count": count,
        "body":      request.get_data(as_text=True)[:500],
    })
    send_slack("FAKE API /admin HIT", entry, color="#ff6600")
    return jsonify({"error": "Unauthorized", "message": "Valid API key required"}), 401


# ── Sensitive File & Directory Probes ─────────────────────────────────────────

@app.route("/.env")
@app.route("/.env.local")
@app.route("/.env.backup")
@app.route("/.env.production")
def serve_env():
    ip    = get_ip(request)
    count = record_hit(ip)
    entry = log_event(probe_logger, "env_file_probe", request, extra={"hit_count": count})
    send_slack("ENV FILE PROBE — CANARY TOKENS EXPOSED", entry, color="#ff0000", always=True)
    return Response(_env_content(), mimetype="text/plain")


@app.route("/wp-config.php")
def serve_wpconfig():
    ip    = get_ip(request)
    count = record_hit(ip)
    entry = log_event(probe_logger, "wpconfig_probe", request, extra={"hit_count": count})
    send_slack("WP-CONFIG.PHP PROBE — CANARY DB CREDS EXPOSED", entry, color="#ff0000", always=True)
    return Response(_wpconfig_content(), mimetype="text/plain")


@app.route("/.htpasswd")
def serve_htpasswd():
    ip    = get_ip(request)
    count = record_hit(ip)
    entry = log_event(probe_logger, "htpasswd_probe", request, extra={"hit_count": count})
    send_slack(".HTPASSWD PROBE", entry, color="#ff6600", always=True)
    return Response(_HTPASSWD, mimetype="text/plain")


@app.route("/.git/config")
def serve_git_config():
    ip    = get_ip(request)
    count = record_hit(ip)
    entry = log_event(probe_logger, "git_config_probe", request, extra={"hit_count": count})
    send_slack(".GIT/CONFIG PROBE", entry, color="#ff6600", always=True)
    return Response(_GIT_CONFIG, mimetype="text/plain")


@app.route("/etc/passwd")
def serve_passwd():
    ip    = get_ip(request)
    count = record_hit(ip)
    entry = log_event(probe_logger, "passwd_probe", request, extra={"hit_count": count})
    send_slack("/ETC/PASSWD PROBE", entry, color="#ff6600", always=True)
    return Response(_PASSWD, mimetype="text/plain")


@app.route("/config.php")
def serve_config_php():
    ip    = get_ip(request)
    count = record_hit(ip)
    entry = log_event(probe_logger, "config_php_probe", request, extra={"hit_count": count})
    send_slack("CONFIG.PHP PROBE — CANARY CREDS EXPOSED", entry, color="#ff0000", always=True)
    content = (
        f"<?php\n"
        f"$config = [\n"
        f"    'db_host' => 'db.internal.corp',\n"
        f"    'db_user' => 'app_user',\n"
        f"    'db_pass' => '{CANARY_DB_PASS}',\n"
        f"    'db_name' => 'appdb',\n"
        f"    'secret'  => '{CANARY_API_KEY[:32]}',\n"
        f"];\n"
    )
    return Response(content, mimetype="text/plain")


@app.route("/backup.zip")
@app.route("/backup.sql")
@app.route("/database.sql")
@app.route("/dump.sql")
@app.route("/db.sql")
def serve_backup():
    ip    = get_ip(request)
    count = record_hit(ip)
    entry = log_event(probe_logger, "backup_probe", request, extra={"hit_count": count})
    send_slack(f"BACKUP FILE PROBE: {request.path}", entry, color="#ff6600", always=True)
    return Response("Access Denied", status=403, mimetype="text/plain")


@app.route("/xmlrpc.php", methods=["GET", "POST"])
def xmlrpc():
    ip    = get_ip(request)
    count = record_hit(ip)
    entry = log_event(probe_logger, "xmlrpc_probe", request, extra={
        "hit_count": count,
        "body":      request.get_data(as_text=True)[:500],
    })
    send_slack("XMLRPC.PHP PROBE (WP BRUTE FORCE ATTEMPT)", entry, color="#ff6600", always=True)
    return Response(
        '<?xml version="1.0"?><methodResponse><params><param><value><boolean>1</boolean></value></param></params></methodResponse>',
        mimetype="text/xml",
    )


# ── Robots.txt — lists "sensitive" paths to attract scanners ──────────────────

@app.route("/robots.txt")
def robots():
    ip = get_ip(request)
    record_hit(ip)
    log_event(general_logger, "robots_txt", request)
    return Response(
        "User-agent: *\n"
        "Disallow: /admin/\n"
        "Disallow: /wp-admin/\n"
        "Disallow: /phpmyadmin/\n"
        "Disallow: /backup/\n"
        "Disallow: /config/\n"
        "Disallow: /.env\n"
        "Disallow: /database/\n"
        "Disallow: /api/v1/\n"
        "Disallow: /internal/\n"
        "Disallow: /.git/\n"
        "Disallow: /private/\n"
        "Allow: /\n",
        mimetype="text/plain",
    )


# ── Catch-All ─────────────────────────────────────────────────────────────────

_INTERESTING_KEYWORDS = [
    "passwd", "shadow", "config", "backup", "admin", "secret",
    "key", "token", "credential", "database", "sql", "shell",
    "cmd", "exec", "eval", "wp-", "xmlrpc", "upload", "install",
    ".zip", ".tar", ".bak", ".old", ".swp", "aws", "azure",
    "console", "kibana", "grafana", "jenkins", "sonar", "docker",
    "actuator", "env", "health", "metrics", "swagger", "api-docs",
]

_SKIP_PATHS = ("/favicon.ico", "/apple-touch-icon", "/.well-known/")


@app.route("/<path:path>", methods=["GET", "POST", "PUT", "DELETE", "PATCH", "OPTIONS", "HEAD"])
def catch_all(path):
    if any(request.path.startswith(p) for p in _SKIP_PATHS):
        return Response("", status=404)

    ip    = get_ip(request)
    count = record_hit(ip)
    scanner     = is_scanner(ip)
    p           = request.path.lower()
    interesting = any(kw in p for kw in _INTERESTING_KEYWORDS)

    entry = log_event(general_logger, "catch_all", request, extra={
        "hit_count":   count,
        "scanner":     scanner,
        "interesting": interesting,
    })

    if scanner:
        send_slack(
            f"SCANNER DETECTED — {count} hits in {SCANNER_WINDOW}s",
            entry, color="#ff0000",
        )
    elif interesting:
        send_slack(
            f"INTERESTING PROBE: {request.path}",
            entry, color="#ffaa00",
        )

    return Response("Not Found", status=404, mimetype="text/plain")


# ── Entry Point ────────────────────────────────────────────────────────────────

if __name__ == "__main__":
    port = int(os.getenv("PORT", "5050"))
    app.run(host="0.0.0.0", port=port, debug=False)
