"""
smtp_filter_proxy.main
~~~~~~~~~~~~~~~~~~~~~
An SMTP filtering proxy with dual audit logging and Maildir storage.

Processing pipeline per message:
  1. Log receipt immediately (received.jsonl)
  2. Save raw message to Maildir (always, even for rejected mail)
  3. Apply sender / recipient whitelist filters
  4. Relay to downstream SMTP if allowed and delivery_enabled = true
  5. Log final outcome (processed.jsonl)
"""

import asyncio
import email.utils
import fcntl
import getpass
import hashlib
import warnings
import hmac
import itertools
import mailbox
import os
import re
import json
import secrets
import sys
import time
import tomllib
from collections.abc import Iterable
from datetime import datetime, timezone
from pathlib import Path
from typing import Final

from aiosmtpd.controller import Controller
from aiosmtpd.smtp import AuthResult, LoginPassword
from aiosmtplib import send as smtp_send


# ---------------------------------------------------------------------------
# Whitelist
# ---------------------------------------------------------------------------

#: Maximum regex pattern length.  Long patterns increase ReDoS risk.
_MAX_REGEX_LEN: Final = 200

#: RFC 5321 §4.5.3 — maximum length of a forward/reverse path (64 + 1 + 255).
#: Capping input to this length bounds regex runtime for any linear-time pattern.
_MAX_ADDRESS_LEN: Final = 320


class Whitelist:
    """
    A set of allowed SMTP addresses with three match types:

      - **Exact**   ``"user@example.com"``  — full address, case-sensitive local part
      - **Domain**  ``"@example.com"``       — any address whose domain matches (case-insensitive)
      - **Regex**   ``"/pattern/"``          — TOML-string enclosed in ``/…/``,
                                               matched via ``fullmatch`` (anchored).
                                               Patterns are **case-sensitive** by default
                                               (RFC 5321 — use ``(?i)`` inline if needed).

    Examples in ``config.toml``::

        sender_whitelist = [
            "me@example.com",
            "@trusted-corp.com",
            '/^ops-[a-z]+@example\\.com$/',   # TOML literal string — no extra escaping
        ]

    Security notes
    ~~~~~~~~~~~~~~
    - Regex patterns come from a trusted config file, not from untrusted senders.
    - Patterns are compiled at startup; invalid patterns abort the server.
    - Pattern length is capped at ``_MAX_REGEX_LEN`` chars; input length is capped
      at ``_MAX_ADDRESS_LEN`` chars before matching to bound regex runtime.
    - Avoid nested quantifiers (e.g. ``(a+)+``) — they can cause catastrophic
      backtracking.  Use ``(?i)`` for case-insensitive matching where needed.
    """

    def __init__(self, entries: list[str]) -> None:
        exact: list[str] = []
        domains: list[str] = []
        patterns: list[re.Pattern[str]] = []

        for entry in entries:
            if not isinstance(entry, str):
                raise ValueError(f"Whitelist entries must be strings, got {entry!r}")

            if entry.startswith("/") and entry.endswith("/") and len(entry) > 2:
                raw = entry[1:-1]
                if len(raw) > _MAX_REGEX_LEN:
                    raise ValueError(
                        f"Regex pattern too long ({len(raw)} > {_MAX_REGEX_LEN}): {entry!r}"
                    )
                try:
                    # No re.IGNORECASE: RFC 5321 specifies the local part is case-sensitive.
                    # Use (?i) inside the pattern if domain-only insensitivity is needed.
                    patterns.append(re.compile(raw))
                except re.error as exc:
                    raise ValueError(
                        f"Invalid regex whitelist entry {entry!r}: {exc}"
                    ) from exc

            elif entry.startswith("@"):
                if len(entry) < 2:
                    raise ValueError(
                        f"Domain whitelist entry must include a domain name: {entry!r}"
                    )
                domains.append(entry.lower())

            else:
                exact.append(entry)

        self._exact: frozenset[str] = frozenset(exact)
        self._domains: frozenset[str] = frozenset(domains)
        self._patterns: list[re.Pattern[str]] = patterns

    def __contains__(self, address: object) -> bool:
        if not isinstance(address, str):
            return False
        # Exact match (O(1))
        if address in self._exact:
            return True
        # Domain match — compare the domain portion only (lowercased per RFC 5321).
        # Guard against RFC-invalid addresses with multiple '@' signs: split on the
        # first '@' and verify the remainder contains no further '@' before matching.
        if "@" in address:
            _, domain_part = address.split("@", 1)
            if "@" not in domain_part:  # RFC-valid: exactly one '@'
                domain_key = "@" + domain_part.lower()
                if domain_key in self._domains:
                    return True
        # Regex match — cap input length first to bound worst-case regex runtime.
        if len(address) > _MAX_ADDRESS_LEN:
            return False
        return any(p.fullmatch(address) for p in self._patterns)

    def __repr__(self) -> str:
        return (
            f"Whitelist(exact={len(self._exact)}, "
            f"domains={len(self._domains)}, "
            f"patterns={len(self._patterns)})"
        )


# ---------------------------------------------------------------------------
# Password hashing (for local SMTP authentication)
# ---------------------------------------------------------------------------
#
# Design choice: single-pass SHA-256 with a random salt.
#
# This proxy runs on loopback only (personal edge device).  PBKDF2 at 260 000
# iterations (~2 s per call) would block the asyncio event loop and add
# unacceptable latency on low-end hardware.  SHA-256 is sufficient here:
#   • A random 16-byte salt prevents rainbow-table / precomputation attacks.
#   • hmac.compare_digest gives constant-time comparison (no timing leaks).
#   • The threat model is a leaked config file, not a remote brute-force
#     campaign — the proxy only listens on 127.0.0.1.
#
# Hash format:  sha256$<salt_hex>$<hash_hex>
#               salt = 16 random bytes   (128-bit)
#               hash = SHA-256(salt || password_utf8)   (32 bytes)

_HASH_SALT_BYTES: Final = 16

# Dummy hash for unknown usernames — keeps the verify_password call on the
# hot path so the response time does not reveal whether a username exists.
# The all-zero digest will never equal a real SHA-256 output.
_DUMMY_HASH: Final = "sha256$" + "00" * _HASH_SALT_BYTES + "$" + "00" * 32


def hash_password(password: str) -> str:
    """
    Hash *password* with salted SHA-256 and return a storable string.

    Format: ``sha256$<salt_hex>$<hash_hex>``

    Generate hashes with the CLI::

        uv run smtp-filter-proxy --hash-password
    """
    salt = secrets.token_bytes(_HASH_SALT_BYTES)
    digest = hashlib.sha256(salt + password.encode()).digest()
    return f"sha256${salt.hex()}${digest.hex()}"


def verify_password(password: str, stored: str) -> bool:
    """
    Verify *password* against a stored ``sha256$…`` hash string.

    Uses ``hmac.compare_digest`` for constant-time byte comparison.
    Returns ``False`` for any malformed *stored* string.
    """
    try:
        parts = stored.split("$")
        if len(parts) != 3 or parts[0] != "sha256":
            return False
        salt = bytes.fromhex(parts[1])
        expected = bytes.fromhex(parts[2])
    except (ValueError, AttributeError):
        return False

    actual = hashlib.sha256(salt + password.encode()).digest()
    return hmac.compare_digest(actual, expected)


# ---------------------------------------------------------------------------
# Received-header ID generation (RFC 3848 / HEADER_FOR_AUTH spec)
# ---------------------------------------------------------------------------

#: Monotonically increasing counter — ensures uniqueness within the same microsecond.
_msg_counter_iter: Final = itertools.count()


def _make_received_id(
    authenticated: bool,
    username: str = "",
    server_secret: str = "",
) -> str:
    """
    Build the ``ID_String`` component of the proxy ``Received`` header.

    * Authenticated:   ``u.<µs_timestamp>.<counter>.<hmac12>``
    * Unauthenticated: ``a.<µs_timestamp>.<counter>``

    The HMAC is ``HMAC-SHA256(username, server_secret)`` truncated to the
    first 12 hex characters — opaque to external parties but reversible by
    anyone with ``server_secret`` (see :func:`resolve_auth_identity`).
    """
    timer = time.time_ns() // 1000  # microseconds since Unix epoch
    counter = next(_msg_counter_iter)
    if authenticated and username:
        mac = hmac.new(
            server_secret.encode("utf-8"),
            username.encode("utf-8"),
            hashlib.sha256,
        ).hexdigest()[:12]
        return f"u.{timer}.{counter}.{mac}"
    return f"a.{timer}.{counter}"


def _build_received_header(
    peer_ip: str,
    helo_hostname: str,
    mta_hostname: str,
    protocol: str,
    id_string: str,
    timestamp: datetime,
) -> bytes:
    """
    Build a ``Received`` header per the RFC 3848 / HEADER_FOR_AUTH spec.

    Format::

        Received: from [<peer_ip>] (<helo_hostname>) by <mta_hostname>
                  with <protocol> id <id_string>; <RFC2822_timestamp>

    All caller-supplied values are sanitized to prevent header injection:
    CRLF is stripped unconditionally; characters that would break the
    structural delimiters of each field (brackets, parens, spaces) are
    also stripped.  ``helo_hostname`` is attacker-controlled (EHLO) and
    gets the strictest treatment.
    """
    def _strip(s: str, banned: str) -> str:
        return "".join(c for c in s if c not in banned)

    # peer_ip lives inside [...] — strip brackets and CRLF.
    safe_peer_ip  = _strip(peer_ip,       "\r\n[]")
    # helo_hostname lives inside (...) and is fully attacker-controlled (EHLO).
    safe_helo     = _strip(helo_hostname, "\r\n()")
    # mta_hostname, protocol, id_string are unquoted tokens; strip whitespace
    # and CRLF so they cannot inject new header fields.
    safe_mta      = _strip(mta_hostname,  "\r\n ")
    safe_protocol = _strip(protocol,      "\r\n ")
    safe_id       = _strip(id_string,     "\r\n ;")

    ts_str = email.utils.format_datetime(timestamp, usegmt=True)
    hdr = (
        f"Received: from [{safe_peer_ip}] ({safe_helo})"
        f" by {safe_mta} with {safe_protocol} id {safe_id};"
        f" {ts_str}"
    )
    return (hdr + "\r\n").encode("ascii", errors="replace")


def resolve_auth_identity(
    id_string: str,
    user_list: Iterable[str],
    server_secret: str,
) -> str | None:
    """
    Map a ``Received`` header ``ID_String`` back to a username.

    Intended for audit or abuse investigations:

    1. Extract the ``[Hash]`` segment from a ``u.`` id string.
    2. Iterate over *user_list* and recompute ``HMAC-SHA256(username, server_secret)``.
    3. Return the first username whose truncated digest matches; ``None`` if none match.

    Returns ``None`` immediately for ``a.`` (unauthenticated) id strings.
    """
    parts = id_string.split(".")
    if len(parts) != 4 or parts[0] != "u":
        return None
    hash_segment = parts[3]
    for username in user_list:
        computed = hmac.new(
            server_secret.encode("utf-8"),
            username.encode("utf-8"),
            hashlib.sha256,
        ).hexdigest()[:12]
        if hmac.compare_digest(computed, hash_segment):
            return username
    return None


# ---------------------------------------------------------------------------
# SMTP Authenticator (local — independent of downstream relay credentials)
# ---------------------------------------------------------------------------

class ProxyAuthenticator:
    """
    aiosmtpd ``Authenticator`` that validates client credentials against
    salted SHA-256 hashes stored in ``config.toml``'s ``[auth.users]`` table.

    These credentials are for clients connecting **to** the proxy.
    They are completely independent of the downstream relay credentials
    in ``[downstream]``.

    Supports ``AUTH PLAIN`` and ``AUTH LOGIN``.

    Both mechanisms transmit credentials as base64 (encoding, not encryption)
    and are therefore only permitted on loopback interfaces.  ``AUTH PLAIN``
    sends ``\\0username\\0password`` in a single step; ``AUTH LOGIN`` uses a
    challenge–response exchange but carries identical security properties.

    smtplib compatibility note
    ~~~~~~~~~~~~~~~~~~~~~~~~~~
    Some versions of Python's ``smtplib`` retry authentication with ``AUTH
    LOGIN`` after receiving a ``535`` on ``AUTH PLAIN``, targeting the
    already-closed connection.  If clients exhibit timeouts after a failed
    login, configure them to use ``AUTH PLAIN`` only.

    Timing note
    ~~~~~~~~~~~
    ``verify_password`` is called even for unknown usernames (via ``_DUMMY_HASH``)
    so the response time does not reveal whether a username exists.
    """

    def __init__(self, users: dict[str, str]) -> None:
        """*users* maps ``username → sha256$…`` hash string."""
        self._users: dict[str, str] = dict(users)

    def __call__(
        self, server, session, envelope, mechanism: str, auth_data: LoginPassword
    ) -> AuthResult:
        if mechanism not in ("PLAIN", "LOGIN"):
            # handled=False: let aiosmtpd send the standard 535 response.
            # handled=True (the aiosmtpd default) would mean "authenticator
            # already sent the response", but we never push anything ourselves.
            return AuthResult(success=False, handled=False)

        if not isinstance(auth_data, LoginPassword):
            return AuthResult(success=False, handled=False)

        try:
            username = auth_data.login.decode("utf-8")
            password = auth_data.password.decode("utf-8")
        except (UnicodeDecodeError, AttributeError):
            return AuthResult(success=False, handled=False)

        # Retrieve stored hash; fall back to dummy so PBKDF2 always runs
        # (prevents timing-based username enumeration).
        stored = self._users.get(username, _DUMMY_HASH)
        ok = verify_password(password, stored)

        if not ok or username not in self._users:
            return AuthResult(success=False, handled=False)

        # Pass auth_data back so aiosmtpd stores it as session.auth_data.
        # handle_DATA reads session.auth_data.login (the username bytes) to
        # choose ESMTPA and embed the username hash in the Received header ID.
        return AuthResult(success=True, handled=True, auth_data=auth_data)


# ---------------------------------------------------------------------------
# Configuration
# ---------------------------------------------------------------------------

def load_config(config_path: str = "config.toml") -> dict:
    """Load and validate configuration.  Warns if the file is world-readable."""
    path = Path(config_path).resolve()

    if not path.is_file():
        sys.exit(f"ERROR: config file not found: {path}")

    stat = path.stat()
    if stat.st_mode & 0o077:
        print(
            f"WARNING: {path} is readable by group or others and contains credentials.\n"
            f"  Fix with:  chmod 600 {path}",
            file=sys.stderr,
        )

    with path.open("rb") as fh:
        cfg = tomllib.load(fh)

    _validate_config(cfg)
    return cfg


def _validate_config(cfg: dict) -> None:
    """Raise ValueError for obviously wrong configuration values."""
    srv = cfg.get("server", {})

    port = srv.get("listen_port", 0)
    if not (1 <= port <= 65535):
        raise ValueError(f"server.listen_port must be 1-65535, got {port!r}")

    listen_addr = srv.get("listen_address", "")
    if not isinstance(listen_addr, str) or not listen_addr:
        raise ValueError("server.listen_address must be a non-empty string")

    maildir = srv.get("maildir_path", "")
    if not isinstance(maildir, str) or not maildir:
        raise ValueError("server.maildir_path must be a non-empty string")
    # Reject path traversal sequences before Path.resolve() is called.
    if ".." in Path(maildir).parts:
        raise ValueError("server.maildir_path must not contain '..' (path traversal)")

    mta_hostname = srv.get("mta_hostname", "")
    if not isinstance(mta_hostname, str) or not mta_hostname:
        raise ValueError("server.mta_hostname must be a non-empty string")
    if "\r" in mta_hostname or "\n" in mta_hostname:
        raise ValueError("server.mta_hostname must not contain CRLF characters")

    for key in ("sender_whitelist", "recipient_whitelist"):
        lst = cfg.get("filters", {}).get(key, [])
        if not isinstance(lst, list):
            raise ValueError(f"filters.{key} must be a list")
        # Validate regex patterns and domain entries by constructing a Whitelist.
        try:
            Whitelist(lst)
        except ValueError as exc:
            raise ValueError(f"filters.{key}: {exc}") from exc

    if srv.get("delivery_enabled", False):
        ds = cfg.get("downstream", {})
        for field in ("host", "username", "password"):
            if not ds.get(field):
                raise ValueError(f"downstream.{field} is required when delivery_enabled = true")
        ds_port = ds.get("port", 0)
        if not (1 <= ds_port <= 65535):
            raise ValueError(f"downstream.port must be 1-65535, got {ds_port!r}")

    # Validate [auth] section (local SMTP auth — independent of [downstream]).
    #
    # There are three auth modes:
    #   - No [auth] section (or empty):  auth not advertised; all clients pass through.
    #   - auth.required = false, users present:  auth is optional; clients may AUTH
    #     or not.  All sessions receive a Received header (ESMTPA / ESMTP).
    #   - auth.required = true:  all clients must authenticate before MAIL FROM.
    auth_cfg = cfg.get("auth", {})
    auth_required = auth_cfg.get("required", False)
    users_raw = auth_cfg.get("users")

    if auth_required:
        # required=true demands a populated users table.
        if not isinstance(users_raw, dict) or not users_raw:
            raise ValueError(
                "auth.users must be a non-empty table when auth.required = true"
            )

    if users_raw is not None:
        # Validate the users table whenever it is present (required or optional).
        if not isinstance(users_raw, dict):
            raise ValueError("auth.users must be a table (key = value pairs)")
        for uname, phash in users_raw.items():
            if not isinstance(uname, str) or not uname:
                raise ValueError("auth.users: username must be a non-empty string")
            if not isinstance(phash, str):
                raise ValueError(f"auth.users.{uname!r}: value must be a string hash")
            # Validate the hash format — checks structure, algorithm, and hex encoding.
            parts = phash.split("$")
            _hash_valid = True
            if len(parts) != 3 or parts[0] != "sha256":
                _hash_valid = False
            else:
                try:
                    bytes.fromhex(parts[1])
                    bytes.fromhex(parts[2])
                except ValueError:
                    _hash_valid = False
            if not _hash_valid:
                raise ValueError(
                    f"auth.users.{uname!r}: unrecognised hash format "
                    "(expected sha256$<salt_hex>$<hash_hex>). "
                    "Generate with:  uv run smtp-filter-proxy --hash-password"
                )

        # server_secret is required when auth is active: it is the HMAC key
        # used to embed a non-invertible identity token in the Received header.
        server_secret = srv.get("server_secret", "")
        if not isinstance(server_secret, str) or not server_secret:
            raise ValueError(
                "server.server_secret must be a non-empty string when [auth.users] is configured"
            )
        if len(server_secret) < 32:
            raise ValueError(
                "server.server_secret must be at least 32 characters when [auth.users] is configured. "
                "Generate with: python -c \"import secrets; print(secrets.token_hex(32))\""
            )

        # Reject non-loopback addresses whenever users are configured.
        # AUTH credentials (even for optional auth) are transmitted in base64;
        # without TLS they are effectively plaintext on any non-loopback interface.
        listen_addr = cfg.get("server", {}).get("listen_address", "")
        if listen_addr not in ("127.0.0.1", "::1", "localhost"):
            raise ValueError(
                "auth.users is configured with a non-loopback listen_address "
                f"({listen_addr!r}), which would expose AUTH credentials over "
                "the network without TLS encryption. "
                "Either set listen_address = '127.0.0.1' or place a TLS "
                "terminator (e.g. stunnel, nginx) in front of the proxy."
            )


# ---------------------------------------------------------------------------
# Logging helpers
# ---------------------------------------------------------------------------

def _write_log(filepath: str, entry: dict) -> None:
    """
    Append a JSON log entry atomically.

    Uses O_APPEND + LOCK_EX so concurrent writers (multi-process restarts,
    external tools) cannot interleave partial lines.  The file is created with
    mode 0o600 if it does not yet exist.
    """
    line = json.dumps(entry, default=str) + "\n"
    encoded = line.encode("utf-8")
    fd = os.open(filepath, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
    try:
        fcntl.flock(fd, fcntl.LOCK_EX)
        os.write(fd, encoded)
    finally:
        fcntl.flock(fd, fcntl.LOCK_UN)
        os.close(fd)


#: Maximum number of recipients per message enforced by the handler.
#: aiosmtpd has its own cap, but this prevents O(n) allocation from a
#: client that somehow exceeds it.
_MAX_RECIPIENTS: Final = 100

# ---------------------------------------------------------------------------
# SMTP handler
# ---------------------------------------------------------------------------

class FilteringHandler:
    def __init__(self, config: dict) -> None:
        self.config = config
        srv = config["server"]

        self.s_whitelist = Whitelist(config["filters"]["sender_whitelist"])
        self.r_whitelist = Whitelist(config["filters"]["recipient_whitelist"])

        # Resolve maildir to an absolute path once at startup.
        self.maildir_path: str = str(Path(srv["maildir_path"]).resolve())

        self.log_rx: str = srv.get("log_received", "received.jsonl")
        self.log_px: str = srv.get("log_processed", "processed.jsonl")
        self.delivery_enabled: bool = bool(srv.get("delivery_enabled", False))
        self.ds: dict = config.get("downstream", {})

        self.mta_hostname: str = srv["mta_hostname"]
        self.server_secret: str = srv.get("server_secret", "")

    # ------------------------------------------------------------------
    # aiosmtpd entry point
    # ------------------------------------------------------------------

    async def handle_DATA(
        self, server, session, envelope
    ) -> str:  # returns SMTP status string
        start_time = datetime.now(timezone.utc)

        sender: str = envelope.mail_from or ""
        recipients: list[str] = list(envelope.rcpt_tos)
        raw_content: bytes = envelope.content or b""
        peer_ip: str = session.peer[0] if session.peer else "unknown"

        # Build RFC 3848 Received header (ESMTPA for authenticated, ESMTP otherwise).
        # session.auth_data is the AuthResult.auth_data we returned from
        # ProxyAuthenticator — a LoginPassword whose .login field is the username bytes.
        # (session.login_data is the deprecated alias; avoid it.)
        helo_hostname: str = session.host_name or "unknown"
        if session.auth_data is not None:
            try:
                raw_user = getattr(session.auth_data, "login", session.auth_data)
                if isinstance(raw_user, bytes):
                    raw_user = raw_user.decode("utf-8", errors="replace")
                safe_user = "".join(
                    c for c in str(raw_user)
                    if c.isprintable() and c not in "\r\n"
                )
            except Exception:
                safe_user = "unknown"
            protocol = "ESMTPA"
            id_string = _make_received_id(True, safe_user, self.server_secret)
        else:
            safe_user = ""
            protocol = "ESMTP"
            id_string = _make_received_id(False)

        received_header_bytes = _build_received_header(
            peer_ip, helo_hostname, self.mta_hostname, protocol, id_string, start_time
        )
        raw_content = received_header_bytes + raw_content

        # Strip CRLF from envelope fields before any string operations.
        # aiosmtpd normalises these, but we cannot rely on that invariant for all
        # future versions — do it here as defence-in-depth against SMTP response
        # injection via a crafted sender or recipient address.
        sender = sender.replace("\r", "").replace("\n", "")
        recipients = [r.replace("\r", "").replace("\n", "") for r in recipients]

        # Hard limit: aiosmtpd already rejects RCPT TO beyond its own limit, but
        # cap here too to prevent O(n) memory allocation from a malicious client.
        if len(recipients) > _MAX_RECIPIENTS:
            return f"452 Too many recipients (max {_MAX_RECIPIENTS})"

        # ------------------------------------------------------------------
        # PHASE 1 — Log receipt immediately (pre-processing audit trail)
        # ------------------------------------------------------------------
        rx_entry = {
            "timestamp": start_time.isoformat(),
            "event": "RECEIVE",
            "peer": peer_ip,
            "envelope_from": sender,
            "envelope_to": recipients,
            "size_bytes": len(raw_content),
        }
        loop = asyncio.get_running_loop()
        await loop.run_in_executor(None, _write_log, self.log_rx, rx_entry)

        # ------------------------------------------------------------------
        # PHASES 2-4 wrapped in try/finally so Phase 5 always runs.
        #
        # asyncio.CancelledError is a BaseException (not Exception) since
        # Python 3.8.  It propagates through 'except Exception' unhandled,
        # which previously caused Phase 5 to be skipped whenever the server
        # was shut down (SIGTERM / KeyboardInterrupt) while a message was in
        # flight — leaving an orphaned received.jsonl entry with no matching
        # processed.jsonl entry.
        #
        # Phase 5 uses a direct (synchronous) _write_log call rather than
        # run_in_executor so that no new awaitable is scheduled inside the
        # finally block; a new 'await' inside finally would itself raise
        # CancelledError immediately when the task is being torn down.
        # ------------------------------------------------------------------
        mail_id = "FAILED"
        outcome: dict = {"status": "PENDING", "maildir_id": mail_id}
        try:
            # --------------------------------------------------------------
            # PHASE 2 — Save to Maildir (always, before any filtering)
            # --------------------------------------------------------------
            try:
                mail_id = await loop.run_in_executor(
                    None, self._store_in_maildir, raw_content
                )
                outcome["maildir_id"] = mail_id
            except Exception as exc:
                print(f"[storage error] {exc}", file=sys.stderr)
                outcome.update({"status": "STORAGE_FAILED", "error": type(exc).__name__})

            # --------------------------------------------------------------
            # PHASE 3 — Whitelist filtering (skipped when storage failed)
            # --------------------------------------------------------------
            if outcome["status"] == "STORAGE_FAILED":
                pass
            elif sender not in self.s_whitelist:
                outcome.update({"status": "REJECTED", "reason": "Sender not whitelisted"})
            else:
                unauthorized = [r for r in recipients if r not in self.r_whitelist]
                if unauthorized:
                    outcome.update(
                        {
                            "status": "REJECTED",
                            "reason": f"Unauthorized recipients: {unauthorized}",
                        }
                    )
                else:
                    # ----------------------------------------------------------
                    # PHASE 4 — Downstream relay
                    # ----------------------------------------------------------
                    if not self.delivery_enabled:
                        outcome["status"] = "SIMULATED_OK"
                    else:
                        try:
                            # Egress: strip the local Received header before relaying.
                            # Per spec: remove headers where `by` matches mta_hostname
                            # and `id` matches the u./a. structured format.
                            relay_content = raw_content
                            if relay_content.startswith(received_header_bytes):
                                relay_content = relay_content[len(received_header_bytes):]

                            await smtp_send(
                                relay_content,
                                sender=sender,
                                recipients=recipients,
                                hostname=self.ds["host"],
                                port=self.ds["port"],
                                username=self.ds["username"],
                                password=self.ds["password"],
                                use_tls=True,
                                timeout=30,
                            )
                            outcome["status"] = "DELIVERED"
                        except Exception as exc:
                            # Strip the exception message: some SMTP libraries embed
                            # partial credentials or auth tokens in error strings.
                            # Log only the exception type to stderr and the audit log.
                            print(f"[relay error] {type(exc).__name__}", file=sys.stderr)
                            outcome.update(
                                {"status": "RELAY_FAILED", "error": type(exc).__name__}
                            )

        finally:
            # --------------------------------------------------------------
            # PHASE 5 — Log final outcome (post-processing audit trail)
            #
            # Synchronous write: guaranteed to complete even when the task is
            # cancelled.  _write_log is fast (one JSON line, O_APPEND + flock)
            # so blocking the event loop here is acceptable.
            # --------------------------------------------------------------
            if outcome["status"] == "PENDING":
                # CancelledError propagated before any phase set a final status.
                outcome["status"] = "CANCELLED"
            end_time = datetime.now(timezone.utc)
            px_entry = {
                "timestamp": end_time.isoformat(),
                "event": "PROCESS_RESULT",
                "maildir_id": mail_id,
                "from": sender,
                "status": outcome["status"],
                "reason": outcome.get("reason"),
                "error": outcome.get("error"),
                "duration_ms": round(
                    (end_time - start_time).total_seconds() * 1000, 2
                ),
            }
            try:
                _write_log(self.log_px, px_entry)
            except Exception as exc:
                print(f"[processed log error] {exc}", file=sys.stderr)

        # ------------------------------------------------------------------
        # Return SMTP response  (only reached on normal completion — when
        # CancelledError propagates it bypasses this block entirely)
        # ------------------------------------------------------------------
        status = outcome["status"]
        if status in ("DELIVERED", "SIMULATED_OK"):
            return "250 OK"
        elif status == "REJECTED":
            # Sanitize the reason: strip CRLF to prevent SMTP response injection
            # (defense-in-depth — aiosmtpd should strip these from envelope fields
            # already, but we must not trust that invariant unconditionally).
            raw_reason: str = outcome.get("reason", "Policy violation")
            safe_reason = raw_reason.replace("\r", "").replace("\n", " ")
            # Truncate to keep the response within RFC 5321's 512-byte line limit.
            safe_reason = safe_reason[:200]
            return f"550 {safe_reason}"
        elif status == "STORAGE_FAILED":
            return "451 Local storage failure, please retry later"
        else:
            return "554 Downstream relay failed"

    # ------------------------------------------------------------------
    # Internal helpers
    # ------------------------------------------------------------------

    def _store_in_maildir(self, raw_content: bytes) -> str:
        """Write message bytes to the Maildir.  Returns the Maildir key."""
        mdir = mailbox.Maildir(self.maildir_path, create=True)
        return mdir.add(raw_content)


# ---------------------------------------------------------------------------
# Server bootstrap
# ---------------------------------------------------------------------------

async def _run(config_path: str) -> None:
    config = load_config(config_path)
    srv = config["server"]
    auth_cfg = config.get("auth", {})

    handler = FilteringHandler(config)

    # Build optional local SMTP authentication (independent of downstream relay).
    # Auth is enabled whenever [auth.users] is populated — regardless of whether
    # auth.required is true or false.  With required=false, AUTH is advertised and
    # accepted but unauthenticated clients are also allowed through.
    # aiosmtpd 1.4.x sets session.login_data internally after every successful
    # AUTH exchange (smtp.py line ~994) to maintain backwards compatibility with
    # older handler code.  This triggers aiosmtpd's *own* deprecation warning even
    # though our code has already been updated to use session.auth_data.  Suppress
    # it here; the warning will be moot once aiosmtpd 2.0 removes login_data.
    warnings.filterwarnings(
        "ignore",
        message="Session.login_data is deprecated",
        category=DeprecationWarning,
    )

    controller_kwargs: dict = {}
    auth_users: dict[str, str] = auth_cfg.get("users", {})
    if auth_users:
        controller_kwargs["authenticator"] = ProxyAuthenticator(auth_users)
        controller_kwargs["auth_required"] = bool(auth_cfg.get("required", False))
        # Allow AUTH without TLS on the loopback interface.
        # Never set listen_address to a non-loopback address without a TLS
        # terminator in front, as credentials are transmitted in base64.
        controller_kwargs["auth_require_tls"] = False

    controller = Controller(
        handler,
        hostname=srv["listen_address"],
        port=srv["listen_port"],
        **controller_kwargs,
    )
    controller.start()
    addr = srv["listen_address"]
    port = srv["listen_port"]
    if auth_users and auth_cfg.get("required"):
        auth_note = " (auth required)"
    elif auth_users:
        auth_note = " (auth optional)"
    else:
        auth_note = ""
    print(f"SMTP Filter Proxy listening on {addr}:{port}{auth_note}", flush=True)
    try:
        while True:
            await asyncio.sleep(3600)
    except (KeyboardInterrupt, asyncio.CancelledError):
        pass
    finally:
        controller.stop()
        print("Server stopped.", flush=True)


def cli_main() -> None:
    args = sys.argv[1:]

    if "--hash-password" in args or "-H" in args:
        # Interactive password hash generator for config.toml [auth.users].
        try:
            pw = getpass.getpass("Password: ")
            if not pw:
                sys.exit("ERROR: Password must not be empty.")
            confirm = getpass.getpass("Confirm password: ")
        except (KeyboardInterrupt, EOFError):
            print("", file=sys.stderr)
            sys.exit(1)
        if pw != confirm:
            sys.exit("ERROR: Passwords do not match.")
        print(hash_password(pw))
        return

    if "--resolve-sender" in args or "-R" in args:
        # Reverse-lookup a Received header ID_String to its sender username.
        # Usage: smtp-filter-proxy --resolve-sender <id_string> [config.toml]
        flag = "--resolve-sender" if "--resolve-sender" in args else "-R"
        flag_idx = args.index(flag)
        if flag_idx + 1 >= len(args) or args[flag_idx + 1].startswith("-"):
            sys.exit(
                "ERROR: --resolve-sender requires an id argument.\n"
                "Usage: smtp-filter-proxy --resolve-sender <id_string> [config.toml]"
            )
        id_string = args[flag_idx + 1]
        # Config path: first positional arg that is not the id_string itself.
        positional = [
            a for i, a in enumerate(args)
            if not a.startswith("-") and i != flag_idx + 1
        ]
        config_path = positional[0] if positional else "config.toml"

        try:
            cfg = load_config(config_path)
        except SystemExit:
            raise
        users: dict[str, str] = cfg.get("auth", {}).get("users", {})
        server_secret: str = cfg.get("server", {}).get("server_secret", "")

        if not users:
            sys.exit(
                "ERROR: No [auth.users] table in config — identity resolution "
                "requires auth to be configured."
            )
        if not server_secret:
            sys.exit("ERROR: server.server_secret is not configured.")

        username = resolve_auth_identity(id_string, users, server_secret)
        if username is None:
            print(
                "No match found: unauthenticated session (a. id), user not in "
                "[auth.users], or server_secret has changed.",
                file=sys.stderr,
            )
            sys.exit(1)
        print(username)
        return

    config_path = args[0] if args else "config.toml"
    try:
        asyncio.run(_run(config_path))
    except ValueError as exc:
        sys.exit(f"Configuration error: {exc}")
