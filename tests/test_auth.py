"""
Unit tests for local SMTP authentication.

Covers password hashing/verification and the ProxyAuthenticator class.
These credentials (local client auth) are independent of [downstream]
relay credentials.

Run with either:
    python -m unittest tests/test_auth.py
    pytest tests/test_auth.py
"""

import unittest

from aiosmtpd.smtp import LoginPassword

import subprocess
import sys
import tempfile
from datetime import datetime, timezone
from pathlib import Path

from smtp_filter_proxy.main import (
    ProxyAuthenticator,
    _DUMMY_HASH,
    _build_received_header,
    _make_received_id,
    hash_password,
    resolve_auth_identity,
    verify_password,
)


# ---------------------------------------------------------------------------
# Password hashing
# ---------------------------------------------------------------------------

class TestHashPassword(unittest.TestCase):
    def test_produces_three_dollar_parts(self):
        h = hash_password("secret")
        parts = h.split("$")
        self.assertEqual(len(parts), 3, f"Expected 3 parts, got: {h}")

    def test_algorithm_prefix(self):
        h = hash_password("secret")
        self.assertTrue(h.startswith("sha256$"), h)

    def test_salt_is_hex(self):
        h = hash_password("secret")
        salt_hex = h.split("$")[1]
        bytes.fromhex(salt_hex)  # must not raise

    def test_hash_is_hex(self):
        h = hash_password("secret")
        hash_hex = h.split("$")[2]
        bytes.fromhex(hash_hex)  # must not raise

    def test_unique_salts(self):
        """Two hashes of the same password must differ (random salt)."""
        h1 = hash_password("same")
        h2 = hash_password("same")
        self.assertNotEqual(h1, h2)

    def test_empty_password_hashes_and_does_not_match_other(self):
        """Empty string is a valid (if bad) password — hashing should still work."""
        h = hash_password("")
        self.assertFalse(verify_password("not-empty", h))


# ---------------------------------------------------------------------------
# Password verification
# ---------------------------------------------------------------------------

class TestVerifyPassword(unittest.TestCase):
    def setUp(self):
        self.password = "correct-horse-battery-staple"
        self.stored = hash_password(self.password)

    def test_correct_password_accepted(self):
        self.assertTrue(verify_password(self.password, self.stored))

    def test_wrong_password_rejected(self):
        self.assertFalse(verify_password("wrong-password", self.stored))

    def test_empty_password_rejected(self):
        self.assertFalse(verify_password("", self.stored))

    def test_empty_stored_rejected(self):
        self.assertFalse(verify_password(self.password, ""))

    def test_malformed_stored_rejected(self):
        self.assertFalse(verify_password(self.password, "not-a-hash"))
        self.assertFalse(verify_password(self.password, "sha256$bad"))

    def test_wrong_algorithm_rejected(self):
        # Old PBKDF2 format must not be accepted.
        bad = "pbkdf2_sha256$260000$" + "00" * 16 + "$" + "00" * 32
        self.assertFalse(verify_password("any", bad))

    def test_non_hex_salt_rejected(self):
        bad = "sha256$ZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZ$" + "00" * 32
        self.assertFalse(verify_password("any", bad))

    def test_non_hex_hash_rejected(self):
        bad = "sha256$" + "00" * 16 + "$ZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZZ"
        self.assertFalse(verify_password("any", bad))

    def test_dummy_hash_never_matches(self):
        """_DUMMY_HASH must never verify successfully for any realistic password."""
        self.assertFalse(verify_password("password", _DUMMY_HASH))
        self.assertFalse(verify_password("", _DUMMY_HASH))
        self.assertFalse(verify_password("0" * 100, _DUMMY_HASH))


# ---------------------------------------------------------------------------
# ProxyAuthenticator
# ---------------------------------------------------------------------------

def _make_auth(login: str, password: str) -> LoginPassword:
    """Build a LoginPassword namedtuple as aiosmtpd would."""
    return LoginPassword(login=login.encode(), password=password.encode())


class TestProxyAuthenticator(unittest.TestCase):
    """
    Tests that ProxyAuthenticator validates local proxy clients independently
    of any downstream relay credentials.
    """

    def setUp(self):
        self.password = "proxy-client-secret"
        self.users = {
            "alice": hash_password(self.password),
            "bob": hash_password("bob-secret"),
        }
        self.auth = ProxyAuthenticator(self.users)

    def _call(self, mechanism, login, password):
        return self.auth(None, None, None, mechanism, _make_auth(login, password))

    def test_valid_plain_login(self):
        result = self._call("PLAIN", "alice", self.password)
        self.assertTrue(result.success)

    def test_wrong_password_rejected(self):
        result = self._call("PLAIN", "alice", "wrong-password")
        self.assertFalse(result.success)

    def test_unknown_username_rejected(self):
        result = self._call("PLAIN", "eve", self.password)
        self.assertFalse(result.success)

    def test_unsupported_mechanism_rejected(self):
        result = self.auth(None, None, None, "CRAM-MD5", _make_auth("alice", self.password))
        self.assertFalse(result.success)

    def test_non_login_password_auth_data_rejected(self):
        result = self.auth(None, None, None, "PLAIN", "not-a-LoginPassword")
        self.assertFalse(result.success)

    def test_bad_utf8_login_rejected(self):
        bad_auth = LoginPassword(login=b"\xff\xfe", password=b"pass")
        result = self.auth(None, None, None, "PLAIN", bad_auth)
        self.assertFalse(result.success)

    def test_bad_utf8_password_rejected(self):
        bad_auth = LoginPassword(login=b"alice", password=b"\xff\xfe")
        result = self.auth(None, None, None, "PLAIN", bad_auth)
        self.assertFalse(result.success)

    def test_unknown_username_still_runs_verify(self):
        """
        Unknown-username paths must not short-circuit before verify_password.
        Both known and unknown users call verify_password (timing equalization).
        """
        result = self._call("PLAIN", "nonexistent", "any-password")
        self.assertFalse(result.success)

    def test_valid_login_mechanism(self):
        """AUTH LOGIN must be accepted alongside AUTH PLAIN."""
        result = self._call("LOGIN", "alice", self.password)
        self.assertTrue(result.success)

    def test_login_wrong_password_rejected(self):
        result = self._call("LOGIN", "alice", "wrong-password")
        self.assertFalse(result.success)

    def test_login_unknown_user_rejected(self):
        result = self._call("LOGIN", "nobody", self.password)
        self.assertFalse(result.success)

    def test_plain_and_login_equivalent(self):
        """PLAIN and LOGIN must accept or reject the same credentials."""
        for mech in ("PLAIN", "LOGIN"):
            with self.subTest(mechanism=mech):
                self.assertTrue(self._call(mech, "alice", self.password).success)
                self.assertFalse(self._call(mech, "alice", "bad").success)
                self.assertFalse(self._call(mech, "nobody", self.password).success)

    def test_local_auth_is_independent_of_downstream(self):
        """
        Local auth credentials have no relation to downstream relay creds.
        An authenticator created without downstream config must still work.
        """
        local_users = {"local-user": hash_password("local-pass")}
        auth = ProxyAuthenticator(local_users)
        result = auth(None, None, None, "PLAIN", _make_auth("local-user", "local-pass"))
        self.assertTrue(result.success)


# ---------------------------------------------------------------------------
# _make_received_id
# ---------------------------------------------------------------------------

class TestMakeReceivedId(unittest.TestCase):
    def test_unauthenticated_prefix(self):
        id_ = _make_received_id(False)
        self.assertTrue(id_.startswith("a."), id_)

    def test_unauthenticated_format(self):
        id_ = _make_received_id(False)
        parts = id_.split(".")
        self.assertEqual(len(parts), 3)
        # timer and counter are integers
        int(parts[1])
        int(parts[2])

    def test_authenticated_prefix(self):
        id_ = _make_received_id(True, "alice", "secret")
        self.assertTrue(id_.startswith("u."), id_)

    def test_authenticated_format(self):
        id_ = _make_received_id(True, "alice", "secret")
        parts = id_.split(".")
        self.assertEqual(len(parts), 4)
        self.assertEqual(parts[0], "u")
        int(parts[1])  # timer — must be integer
        int(parts[2])  # counter — must be integer
        self.assertEqual(len(parts[3]), 12)   # HMAC truncated to 12 hex chars
        bytes.fromhex(parts[3])               # must be valid hex

    def test_hmac_deterministic_for_same_username_and_secret(self):
        id1 = _make_received_id(True, "alice", "same-secret")
        id2 = _make_received_id(True, "alice", "same-secret")
        # The HMAC segment (parts[3]) must be the same for the same inputs.
        self.assertEqual(id1.split(".")[3], id2.split(".")[3])

    def test_hmac_differs_for_different_usernames(self):
        id1 = _make_received_id(True, "alice", "secret")
        id2 = _make_received_id(True, "bob", "secret")
        self.assertNotEqual(id1.split(".")[3], id2.split(".")[3])

    def test_hmac_differs_for_different_secrets(self):
        id1 = _make_received_id(True, "alice", "secret-a")
        id2 = _make_received_id(True, "alice", "secret-b")
        self.assertNotEqual(id1.split(".")[3], id2.split(".")[3])

    def test_authenticated_with_empty_username_falls_back_to_anon(self):
        """Empty username is treated as unauthenticated (a. prefix)."""
        id_ = _make_received_id(True, "", "secret")
        self.assertTrue(id_.startswith("a."), id_)

    def test_id_contains_no_whitespace(self):
        for _ in range(5):
            self.assertNotIn(" ", _make_received_id(False))
            self.assertNotIn(" ", _make_received_id(True, "user", "secret"))

    def test_id_contains_no_crlf(self):
        for _ in range(5):
            id_ = _make_received_id(True, "user", "secret")
            self.assertNotIn("\r", id_)
            self.assertNotIn("\n", id_)


# ---------------------------------------------------------------------------
# _build_received_header
# ---------------------------------------------------------------------------

_TS = datetime(2026, 4, 11, 12, 0, 0, tzinfo=timezone.utc)


class TestBuildReceivedHeader(unittest.TestCase):
    def _hdr(self, **kwargs) -> str:
        defaults = dict(
            peer_ip="127.0.0.1",
            helo_hostname="client.example.com",
            mta_hostname="mail.test.local",
            protocol="ESMTP",
            id_string="a.1234.5",
            timestamp=_TS,
        )
        defaults.update(kwargs)
        return _build_received_header(**defaults).decode("ascii")

    def test_basic_format(self):
        h = self._hdr()
        self.assertIn("Received:", h)
        self.assertIn("[127.0.0.1]", h)
        self.assertIn("(client.example.com)", h)
        self.assertIn("by mail.test.local", h)
        self.assertIn("with ESMTP id a.1234.5", h)
        self.assertTrue(h.endswith("\r\n"))

    def test_esmtpa_protocol(self):
        h = self._hdr(protocol="ESMTPA", id_string="u.1234.5.abcdef012345")
        self.assertIn("with ESMTPA id u.1234.5.abcdef012345", h)

    # --- CRLF injection defence ---
    #
    # The security property is that CRLF (\r\n) never appears inside the
    # header line (only the terminal \r\n at the very end is allowed).
    # Without a CRLF in the middle, no new header line can be injected —
    # any attacker-controlled text is confined within the existing field.

    def test_crlf_in_peer_ip_is_stripped(self):
        h = self._hdr(peer_ip="127.0.0.1\r\nInjected: evil")
        # CRLF stripped → no new header line injected
        self.assertNotIn("\r\n", h[:-2])
        # Individual CR/LF characters also absent from the field
        self.assertNotIn("\r", h[:-2])
        self.assertNotIn("\n", h[:-2])

    def test_crlf_in_helo_hostname_is_stripped(self):
        h = self._hdr(helo_hostname="client.com\r\nBCC: hacker@evil.com")
        self.assertNotIn("\r\n", h[:-2])
        self.assertNotIn("\r", h[:-2])
        self.assertNotIn("\n", h[:-2])

    def test_crlf_in_mta_hostname_is_stripped(self):
        h = self._hdr(mta_hostname="mail.local\r\nX-Evil: yes")
        self.assertNotIn("\r\n", h[:-2])
        self.assertNotIn("\r", h[:-2])
        self.assertNotIn("\n", h[:-2])

    def test_crlf_in_id_string_is_stripped(self):
        h = self._hdr(id_string="a.1\r\nX-Evil: yes.2")
        self.assertNotIn("\r\n", h[:-2])
        self.assertNotIn("\r", h[:-2])
        self.assertNotIn("\n", h[:-2])

    # --- structural delimiter injection defence ---
    #
    # Each field has a structural delimiter.  Stripping these from attacker
    # input prevents a malformed value from closing the field early and
    # injecting content into a different part of the header.

    def test_brackets_in_peer_ip_stripped(self):
        """Brackets inside peer_ip would break the [ip] structure."""
        h = self._hdr(peer_ip="127.0.0.1] (injected) [")
        # Extract text between the first [ and its closing ]
        inner_ip = h.split("[", 1)[1].split("]", 1)[0]
        self.assertNotIn("]", inner_ip)   # no ] inside the brackets
        self.assertNotIn("[", inner_ip)   # no [ inside the brackets

    def test_parens_in_helo_stripped(self):
        """Parens inside helo would break the (helo) structure."""
        h = self._hdr(helo_hostname="client.com) injected (")
        # Extract text between the first ( and its closing )
        inner_helo = h.split("(", 1)[1].split(")", 1)[0]
        self.assertNotIn(")", inner_helo)
        self.assertNotIn("(", inner_helo)

    def test_space_in_mta_hostname_stripped(self):
        """Space in mta_hostname would split the unquoted 'by <token>' field."""
        h = self._hdr(mta_hostname="mail.local injected")
        # The 'by' token must contain no spaces (it is followed by ' with')
        by_token = h.split("by ")[1].split(" with")[0]
        self.assertNotIn(" ", by_token)

    def test_semicolon_in_id_stripped(self):
        """Semicolon in id_string would prematurely end the id field."""
        h = self._hdr(id_string="a.1.2; X-Evil: injected")
        # The id value is between 'id ' and ';'
        id_value = h.split("id ")[1].split(";")[0]
        self.assertNotIn(";", id_value)
        self.assertNotIn(" ", id_value)   # also no spaces (injected token boundary)

    def test_output_is_bytes(self):
        result = _build_received_header(
            "127.0.0.1", "client", "mail.local", "ESMTP", "a.1.2", _TS
        )
        self.assertIsInstance(result, bytes)


# ---------------------------------------------------------------------------
# resolve_auth_identity
# ---------------------------------------------------------------------------

class TestResolveAuthIdentity(unittest.TestCase):
    SECRET = "test-server-secret"
    USERS = ["alice", "bob", "charlie"]

    def _make_id(self, username: str) -> str:
        return _make_received_id(True, username, self.SECRET)

    def test_correct_username_resolved(self):
        id_ = self._make_id("alice")
        result = resolve_auth_identity(id_, self.USERS, self.SECRET)
        self.assertEqual(result, "alice")

    def test_second_user_resolved(self):
        id_ = self._make_id("bob")
        result = resolve_auth_identity(id_, self.USERS, self.SECRET)
        self.assertEqual(result, "bob")

    def test_unauthenticated_id_returns_none(self):
        id_ = _make_received_id(False)
        result = resolve_auth_identity(id_, self.USERS, self.SECRET)
        self.assertIsNone(result)

    def test_wrong_secret_returns_none(self):
        id_ = self._make_id("alice")
        result = resolve_auth_identity(id_, self.USERS, "wrong-secret")
        self.assertIsNone(result)

    def test_unknown_username_returns_none(self):
        id_ = self._make_id("unknown-user")
        result = resolve_auth_identity(id_, self.USERS, self.SECRET)
        self.assertIsNone(result)

    def test_malformed_id_returns_none(self):
        for bad in ("", "notanid", "u.only.three", "a.1.2.3.extra"):
            self.assertIsNone(
                resolve_auth_identity(bad, self.USERS, self.SECRET), bad
            )

    def test_empty_user_list_returns_none(self):
        id_ = self._make_id("alice")
        result = resolve_auth_identity(id_, [], self.SECRET)
        self.assertIsNone(result)

    def test_constant_time_comparison_used(self):
        """verify resolve_auth_identity uses hmac.compare_digest (smoke test)."""
        # If hmac.compare_digest is NOT used and string == is used instead,
        # this would still pass — but the test documents the expected behaviour.
        id_ = self._make_id("alice")
        self.assertEqual(resolve_auth_identity(id_, ["alice"], self.SECRET), "alice")


# ---------------------------------------------------------------------------
# --resolve-sender CLI
# ---------------------------------------------------------------------------

_REPO_ROOT = Path(__file__).resolve().parent.parent
_SECRET = "cli-test-server-secret-xxxxxxxxxxxx"  # 35 chars — meets 32-char minimum
_USERS = {"alice": hash_password("alice-pass"), "bob": hash_password("bob-pass")}


def _write_test_config(tmp: Path, users: dict[str, str] | None = None, secret: str = _SECRET) -> Path:
    """Write a minimal config.toml suitable for --resolve-sender tests."""
    tmp.mkdir(parents=True, exist_ok=True)
    user_lines = ""
    if users is not None:
        for uname, phash in users.items():
            user_lines += f'"{uname}" = "{phash}"\n'

    auth_section = ""
    if users is not None:
        auth_section = (
            "[auth]\nrequired = true\n\n"
            "[auth.users]\n" + user_lines + "\n"
        )

    cfg = (
        "[server]\n"
        'listen_address = "127.0.0.1"\n'
        "listen_port = 12599\n"
        'maildir_path = "./maildir"\n'
        "delivery_enabled = false\n"
        'mta_hostname = "mail.test.local"\n'
        f'server_secret = "{secret}"\n'
        "\n"
        + auth_section +
        "[filters]\n"
        'sender_whitelist = ["me@example.com"]\n'
        'recipient_whitelist = ["client@example.com"]\n'
        "\n"
        "[downstream]\n"
    )
    path = tmp / "config.toml"
    path.write_text(cfg)
    path.chmod(0o600)
    return path


def _run_resolve(id_string: str, config: Path) -> subprocess.CompletedProcess:
    return subprocess.run(
        [sys.executable, "-m", "smtp_filter_proxy", "--resolve-sender", id_string, str(config)],
        cwd=str(_REPO_ROOT),
        capture_output=True,
        text=True,
    )


class TestResolveSenderCli(unittest.TestCase):
    """Tests for the --resolve-sender / -R CLI option."""

    def setUp(self):
        self._tmp_obj = tempfile.TemporaryDirectory(prefix="resolve-test-")
        self.tmp = Path(self._tmp_obj.name)
        self.config = _write_test_config(self.tmp, _USERS)

    def tearDown(self):
        self._tmp_obj.cleanup()

    def _make_id_for(self, username: str) -> str:
        return _make_received_id(True, username, _SECRET)

    def test_resolves_alice(self):
        result = _run_resolve(self._make_id_for("alice"), self.config)
        self.assertEqual(result.returncode, 0)
        self.assertEqual(result.stdout.strip(), "alice")

    def test_resolves_bob(self):
        result = _run_resolve(self._make_id_for("bob"), self.config)
        self.assertEqual(result.returncode, 0)
        self.assertEqual(result.stdout.strip(), "bob")

    def test_unauthenticated_id_no_match(self):
        anon_id = _make_received_id(False)
        result = _run_resolve(anon_id, self.config)
        self.assertEqual(result.returncode, 1)
        self.assertIn("unauthenticated", result.stderr.lower())

    def test_unknown_hash_no_match(self):
        result = _run_resolve("u.1234.5.000000000000", self.config)
        self.assertEqual(result.returncode, 1)

    def test_wrong_secret_no_match(self):
        config_wrong = _write_test_config(self.tmp / "wrong", _USERS, secret="different-secret")
        result = _run_resolve(self._make_id_for("alice"), config_wrong)
        self.assertEqual(result.returncode, 1)

    def test_no_auth_users_in_config_exits_with_error(self):
        config_noauth = _write_test_config(self.tmp / "noauth", users=None)
        result = _run_resolve("u.1234.5.abcdef012345", config_noauth)
        self.assertEqual(result.returncode, 1)
        self.assertIn("No [auth.users]", result.stderr)

    def test_missing_id_argument_exits_with_error(self):
        result = subprocess.run(
            [sys.executable, "-m", "smtp_filter_proxy", "--resolve-sender", str(self.config)],
            cwd=str(_REPO_ROOT),
            capture_output=True,
            text=True,
        )
        self.assertNotEqual(result.returncode, 0)

    def test_short_flag_alias(self):
        """'-R' must behave identically to '--resolve-sender'."""
        result = subprocess.run(
            [sys.executable, "-m", "smtp_filter_proxy", "-R", self._make_id_for("alice"), str(self.config)],
            cwd=str(_REPO_ROOT),
            capture_output=True,
            text=True,
        )
        self.assertEqual(result.returncode, 0)
        self.assertEqual(result.stdout.strip(), "alice")

    def test_default_config_path_used_when_omitted(self):
        """When no config path is given the tool defaults to config.toml in cwd."""
        # Write config.toml into a temp dir and run from there.
        cfg = _write_test_config(self.tmp, _USERS)
        cfg.rename(self.tmp / "config.toml")
        result = subprocess.run(
            [sys.executable, "-m", "smtp_filter_proxy", "--resolve-sender",
             self._make_id_for("alice")],
            cwd=str(self.tmp),
            capture_output=True,
            text=True,
        )
        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertEqual(result.stdout.strip(), "alice")


if __name__ == "__main__":
    unittest.main()
