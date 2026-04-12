# smtp-filter-proxy

A lightweight SMTP proxy that:

- Stores every incoming message in a **Maildir** before any processing (save-first guarantee)
- Enforces **sender and recipient whitelists** with exact, domain-wildcard, and regex matching
- Relays approved mail to a downstream SMTP server over TLS
- Writes two separate **JSONL audit logs**: one on receipt, one after processing

---

## Requirements

- [uv](https://docs.astral.sh/uv/) (manages Python and dependencies)
- Python 3.14+ (downloaded automatically by `uv sync`)

---

## Quick start (development)

```sh
# 1. Clone and enter the project directory
git clone <repo-url> smtp-filter-proxy
cd smtp-filter-proxy

# 2. Install runtime + dev dependencies
uv sync --group dev

# 3. Copy the example config and edit it
cp config.toml.example config.toml
chmod 600 config.toml          # credentials are stored here
$EDITOR config.toml

# 4. Generate a password hash for each user in [auth.users]
uv run smtp-filter-proxy --hash-password

# 5. Start the proxy
uv run smtp-filter-proxy config.toml
```

The proxy listens on `127.0.0.1:2025` by default.

---

## Configuration reference (`config.toml`)

```toml
[server]
listen_address = "127.0.0.1"   # bind address; use 127.0.0.1, never 0.0.0.0
listen_port    = 2025           # use a port > 1024 to avoid running as root
maildir_path   = "./my_maildir" # all mail is saved here before filtering
log_received   = "received.jsonl"   # pre-filter receipt log
log_processed  = "processed.jsonl"  # post-filter outcome log
delivery_enabled = true         # omit or set false to store/filter without relaying (default: false)
mta_hostname   = "mail.example.com" # FQDN used in Received headers (RFC 3848)
server_secret  = "replace-with-at-least-32-char-random-string"  # HMAC key for auth IDs; min 32 chars

# Local SMTP auth (for clients connecting TO this proxy)
[auth]
required = true

[auth.users]
# Generate hashes with: uv run smtp-filter-proxy --hash-password
"my-user" = "sha256$<salt_hex>$<hash_hex>"

[filters]
sender_whitelist    = ["me@example.com", "@trusted-corp.com"]
recipient_whitelist = ["client@example.com", "@work.com", '/^vip[0-9]+@vip\.org$/']

# Relay credentials (independent of [auth] above)
[downstream]
host     = "smtp.your-provider.com"
port     = 465       # 465 = implicit TLS (SMTPS); use 587 for STARTTLS
username = "your_username"
password = "your_app_password"
```

### Whitelist entry formats

Each entry in `sender_whitelist` or `recipient_whitelist` uses one of three formats:

| Format | Example | Matches |
|--------|---------|---------|
| **Exact** | `"user@example.com"` | That full address only (local part is case-sensitive per RFC 5321) |
| **Domain wildcard** | `"@example.com"` | Any address whose domain is `example.com` (domain comparison is case-insensitive) |
| **Regex** | `'/^ops-.*@example\.com$/'` | Full-match regex, case-sensitive by default |

**Regex entries** must be enclosed in `/…/`.  In TOML, use single-quoted (literal)
strings to avoid double-escaping backslashes:

```toml
# TOML literal string — backslash is literal, no escaping needed:
recipient_whitelist = ['/^vip[0-9]+@vip\.org$/']

# TOML basic string — backslash must be doubled:
recipient_whitelist = ["/^vip[0-9]+@vip\\.org$/"]
```

Regex patterns are matched with `fullmatch` (anchored at both ends) and are
subject to a 200-character pattern length limit.  Keep patterns simple to avoid
[ReDoS](https://owasp.org/www-community/attacks/Regular_expression_Denial_of_Service_-_ReDoS).
To match case-insensitively, embed the inline flag: `'/(?i)^admin@example\.com$/'`.

### Local SMTP authentication (`[auth]`)

Clients connecting **to** this proxy may authenticate with `AUTH PLAIN` or
`AUTH LOGIN`.  These credentials are completely independent of the downstream
relay credentials in `[downstream]`.

**Mechanism security notes:**

| Mechanism | How credentials are sent | Risk without TLS |
|-----------|--------------------------|------------------|
| `AUTH PLAIN` | `\0username\0password` base64-encoded in one step | Recoverable by anyone who can read the TCP stream |
| `AUTH LOGIN` | Username, then password, each base64-encoded in a challenge–response exchange | Same — base64 is encoding, not encryption |

Both mechanisms are effectively plaintext without TLS, which is why the proxy
only allows `[auth.users]` when `listen_address` is a loopback address.  For
non-loopback deployments, place a TLS terminator (e.g. stunnel, nginx) in front.

> **smtplib compatibility note:** some versions of Python's `smtplib` retry
> authentication with `AUTH LOGIN` after a `535` failure on `AUTH PLAIN`, using
> the same (already-closed) connection.  If clients exhibit timeouts after a
> wrong-password attempt, configure them to use `AUTH PLAIN` only.

**Generate a password hash** (salted SHA-256, fast for loopback use):

```sh
uv run smtp-filter-proxy --hash-password
```

Paste the output into `[auth.users]`:

```toml
[auth]
required = true

[auth.users]
"alice" = "sha256$<salt_hex>$<hash_hex>"
```

There are three modes:

| `required` | `[auth.users]` | Behaviour |
|-----------|----------------|-----------|
| absent / `false` | absent | Auth disabled; no AUTH in EHLO. |
| `false` | populated | **Optional auth**: AUTH advertised and accepted. Unauthenticated clients also proceed. |
| `true` | populated | **Required auth**: clients must authenticate before `MAIL FROM`. |

Every message receives a `Received` header (RFC 3848) before Maildir storage.
The `with` clause uses `ESMTPA` for authenticated sessions and `ESMTP` for unauthenticated
ones. The `id` field embeds a tamper-evident, opaque identity token:

```
# Authenticated — ESMTPA, id u.<µs>.<counter>.<HMAC-SHA256 truncated to 12 hex chars>
Received: from [127.0.0.1] (client.example.com) by mail.example.com with ESMTPA id u.1744382400000000.0.abc123456789; Fri, 11 Apr 2026 12:00:00 GMT

# Unauthenticated — ESMTP, id a.<µs>.<counter>
Received: from [127.0.0.1] (client.example.com) by mail.example.com with ESMTP id a.1744382400000001.1; Fri, 11 Apr 2026 12:00:00 GMT
```

The `id` hash is `HMAC-SHA256(username, server_secret)` truncated to 12 hex characters.
The header is stripped from the message before it is relayed to the downstream MX
(egress stripping).

**Resolving an identity from a stored message** (`--resolve-sender`):

```sh
uv run smtp-filter-proxy --resolve-sender <id_string> [config.toml]
```

Pass the full `id` value from a `Received` header.  The tool iterates over
`[auth.users]` and recomputes the HMAC for each entry until one matches, then
prints the username.

```sh
$ uv run smtp-filter-proxy --resolve-sender u.1744382400000000.0.abc123456789 config.toml
alice
```

Exit code `0` = match found (username printed to stdout).  
Exit code `1` = no match (unauthenticated session, user not in config, or
`server_secret` has changed since the message was received).

**Security constraints enforced at startup:**

- Any `[auth.users]` table (optional or required) is rejected if `listen_address`
  is not a loopback address (`127.0.0.1`, `::1`, or `localhost`).  AUTH
  credentials are transmitted as base64 — without TLS they are effectively
  plaintext.  Place a TLS terminator (stunnel, nginx) in front for non-loopback use.
- Empty `[auth.users]` is rejected when `required = true`.
- `server_secret` must be at least 32 characters when `[auth.users]` is configured.
  Generate one with: `python -c "import secrets; print(secrets.token_hex(32))"`
- Invalid hash format (and non-hex salt/hash values) are detected at startup, not at first login.

### Protecting credentials

```sh
chmod 600 config.toml
```

The proxy will print a warning on startup if the file is readable by group or others.

---

## Running tests

Install the dev group first if you haven't already:

```sh
uv sync --group dev
```

### Unit tests only (fast, no server required)

With the built-in `unittest` runner:

```sh
uv run python -m unittest tests/test_whitelist.py tests/test_config.py tests/test_auth.py -v
```

With `pytest`:

```sh
uv run pytest tests/test_whitelist.py tests/test_config.py tests/test_auth.py -v
```

### Integration tests (auto-starts a proxy subprocess)

The integration test suite launches a real proxy on port **12525**, sends all
test messages, verifies the Maildir and audit logs, then stops the proxy.
No manual setup is required.

```sh
uv run python -m unittest tests/test_integration.py -v
```

or

```sh
uv run pytest tests/test_integration.py -v
```

### Full suite

```sh
# unittest
uv run python -m unittest discover -s tests -v

# pytest
uv run pytest tests/ -v
```

### Test coverage summary

| File | Coverage |
|------|----------|
| `tests/test_whitelist.py` | `Whitelist` class — exact, domain, regex matching; edge cases |
| `tests/test_config.py` | `_validate_config` — ports, path traversal, regex, delivery, auth |
| `tests/test_auth.py` | `hash_password`, `verify_password`, `ProxyAuthenticator` — SHA-256 format, timing equalization, mechanism handling |
| `tests/test_integration.py` | Auth rejection (530/535), 11 whitelist end-to-end SMTP cases, audit-log/Maildir integrity |

---

## Audit log format

### `received.jsonl` — written immediately on DATA receipt

```json
{
  "timestamp":     "2026-04-09T13:00:00.000000+00:00",
  "event":         "RECEIVE",
  "peer":          "127.0.0.1",
  "envelope_from": "sender@example.com",
  "envelope_to":   ["recipient@example.com"],
  "size_bytes":    312
}
```

### `processed.jsonl` — written after filtering and optional relay

```json
{
  "timestamp":   "2026-04-09T13:00:00.015000+00:00",
  "event":       "PROCESS_RESULT",
  "maildir_id":  "1775739986.M324701P1234Q1.hostname",
  "from":        "sender@example.com",
  "status":      "DELIVERED",
  "reason":      null,
  "error":       null,
  "duration_ms": 154.13
}
```

`status` values: `SIMULATED_OK`, `DELIVERED`, `REJECTED`, `RELAY_FAILED`, `STORAGE_FAILED`, `CANCELLED`.

Every `received.jsonl` entry always has a corresponding `processed.jsonl` entry.
Phase 5 runs inside a `finally` block and writes synchronously, so the processed
entry is guaranteed even when the server is shut down mid-message (`CANCELLED`)
or Maildir storage fails (`STORAGE_FAILED`).
An entry in `received.jsonl` with no matching entry in `processed.jsonl` indicates
a crash (e.g. `kill -9`) between the two phases — useful for incident investigation.

---

## Secured production setup (non-privileged user)

### 1. Create a dedicated system user

```sh
sudo useradd --system --no-create-home --shell /sbin/nologin smtp-proxy
```

### 2. Install the application

```sh
sudo mkdir -p /opt/smtp-filter-proxy
sudo cp -r . /opt/smtp-filter-proxy/
sudo chown -R smtp-proxy:smtp-proxy /opt/smtp-filter-proxy
cd /opt/smtp-filter-proxy

# Build the virtualenv as the service user
sudo -u smtp-proxy uv sync --no-dev
```

### 3. Harden the configuration file

```sh
sudo cp config.toml.example /opt/smtp-filter-proxy/config.toml
sudo chown smtp-proxy:smtp-proxy /opt/smtp-filter-proxy/config.toml
sudo chmod 600 /opt/smtp-filter-proxy/config.toml
sudo -u smtp-proxy $EDITOR /opt/smtp-filter-proxy/config.toml
```

Use absolute paths for `maildir_path`, `log_received`, and `log_processed`:

```toml
maildir_path   = "/opt/smtp-filter-proxy/maildir"
log_received   = "/opt/smtp-filter-proxy/logs/received.jsonl"
log_processed  = "/opt/smtp-filter-proxy/logs/processed.jsonl"
```

Create the log directory:

```sh
sudo mkdir -p /opt/smtp-filter-proxy/logs
sudo chown smtp-proxy:smtp-proxy /opt/smtp-filter-proxy/logs
sudo chmod 750 /opt/smtp-filter-proxy/logs
```

### 4. Install the systemd service

```sh
sudo cp smtp-filter-proxy.service /etc/systemd/system/
sudo systemctl daemon-reload
sudo systemctl enable --now smtp-filter-proxy
```

Check the status:

```sh
sudo systemctl status smtp-filter-proxy
sudo journalctl -u smtp-filter-proxy -f
```

### 5. Verify the service user cannot escalate

```sh
# The process should have no capabilities
sudo -u smtp-proxy capsh --print
# The process should own only files under /opt/smtp-filter-proxy/
sudo find / -user smtp-proxy 2>/dev/null
```

### Listening on a low port (< 1024)

The default port is `2025`, which does not require elevated privileges.
If you must use port 25, do **not** run as root.  Instead, use `authbind`:

```sh
sudo apt install authbind
sudo touch /etc/authbind/byport/25
sudo chown smtp-proxy /etc/authbind/byport/25
sudo chmod 500 /etc/authbind/byport/25
# Update ExecStart in the service file:
ExecStart=authbind --deep /opt/smtp-filter-proxy/.venv/bin/smtp-filter-proxy config.toml
```

---

## Security notes

| Concern | Mitigation |
|---|---|
| Credential exposure | `config.toml` created/warned with `chmod 600` |
| Log file exposure | Log files created with mode `0600` via `os.open` |
| Downstream password in logs | Relay errors log exception type only (no message text) |
| BCC abuse | Entire envelope validated; hidden recipients cannot bypass the whitelist |
| SMTP response injection | Reason strings stripped of CRLF and truncated to 200 chars |
| Privilege escalation | systemd `NoNewPrivileges=yes`, `CapabilityBoundingSet=` empty |
| Filesystem access | systemd `ProtectSystem=strict`, `ProtectHome=yes` |
| Log injection | All values serialised through `json.dumps`; control characters are escaped |
| Path traversal in config | `..` components in `maildir_path` are rejected at startup |
| Recipient flooding | Hard cap of 100 recipients per message (`452` response if exceeded) |
| Save-before-filter | Maildir write occurs before whitelist check; no message is lost on crash |
| ReDoS via regex | Patterns capped at 200 chars; use `fullmatch` (anchored); keep patterns simple |
| AUTH without TLS | Any `[auth.users]` config is rejected at startup unless `listen_address` is loopback |
| Weak HMAC key | `server_secret` must be ≥ 32 characters when auth is configured; rejected at startup |
| Password storage | Salted SHA-256 (16-byte random salt); constant-time comparison; never stores plaintext |
| Timing attacks | Unknown usernames fall back to a dummy SHA-256 hash so `verify_password` always runs |
| Username enumeration | AUTH failures return identical 535 response regardless of cause |
| Accidental live relay | `delivery_enabled` must be set explicitly; defaults to `false` if omitted |
