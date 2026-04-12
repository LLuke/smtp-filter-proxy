"""
Integration tests for smtp-filter-proxy.

These tests start a real proxy subprocess, send SMTP messages, and assert on the
SMTP response codes.  No external SMTP relay is required: ``delivery_enabled = false``
is set in the test config.

Local SMTP authentication ([auth]) is enabled.  The test suite authenticates with
the test credentials before sending each message.  These credentials are
independent of the downstream relay credentials in [downstream].

Run with either:
    python -m unittest tests/test_integration.py
    pytest tests/test_integration.py

The suite auto-starts and stops the proxy server; no manual setup is needed.
"""

import json
import smtplib
import subprocess
import sys
import tempfile
import time
import unittest
from email.message import EmailMessage
from pathlib import Path

from smtp_filter_proxy.main import hash_password

REPO_ROOT = Path(__file__).resolve().parent.parent
_PROXY_PORT = 12525      # dedicated port; avoids conflict with a running proxy
_TEST_USERNAME = "test-user"
_TEST_PASSWORD = "integration-test-secret-12345"


def _build_test_config(tmpdir: Path, password_hash: str) -> Path:
    """Write a test config.toml (with local auth enabled) and return its path."""
    maildir = tmpdir / "maildir"
    received = tmpdir / "received.jsonl"
    processed = tmpdir / "processed.jsonl"

    # TOML literal strings (single-quoted) need no backslash escaping, which
    # makes the regex entry safe to embed in a Python f-string.
    config_text = (
        "[server]\n"
        'listen_address = "127.0.0.1"\n'
        f"listen_port = {_PROXY_PORT}\n"
        f'maildir_path = "{maildir}"\n'
        f'log_received = "{received}"\n'
        f'log_processed = "{processed}"\n'
        "delivery_enabled = false\n"
        'mta_hostname = "mail.test.local"\n'
        'server_secret = "integration-test-server-secret-xx"\n'
        "\n"
        # ---- local SMTP auth (independent of downstream relay) ----
        "[auth]\n"
        "required = true\n"
        "\n"
        "[auth.users]\n"
        f'"{_TEST_USERNAME}" = "{password_hash}"\n'
        "\n"
        # ---- sender / recipient whitelist ----
        "[filters]\n"
        "sender_whitelist = [\n"
        '    "me@example.com",\n'
        '    "@trusted-corp.com",\n'
        "]\n"
        "recipient_whitelist = [\n"
        '    "client1@gmail.com",\n'
        '    "@work.com",\n'
        "    '/^vip[0-9]+@vip\\.org$/',\n"
        "]\n"
        "\n"
        # ---- downstream relay (separate credentials, not used in tests) ----
        "[downstream]\n"
        'host = "localhost"\n'
        "port = 465\n"
        'username = "relay-user"\n'
        'password = "relay-password"\n'
    )
    config_path = tmpdir / "config.toml"
    config_path.write_text(config_text)
    # Restrict permissions: file contains credentials.
    config_path.chmod(0o600)
    return config_path


class TestSmtpProxyIntegration(unittest.TestCase):
    """End-to-end tests against a live proxy subprocess."""

    server_proc: subprocess.Popen | None = None
    tmpdir: tempfile.TemporaryDirectory | None = None
    config_path: Path | None = None

    @classmethod
    def setUpClass(cls):
        cls.tmpdir = tempfile.TemporaryDirectory(prefix="smtp-proxy-test-")
        tmp = Path(cls.tmpdir.name)
        # Hash the test password at setup time and embed it in the config.
        cls.config_path = _build_test_config(tmp, hash_password(_TEST_PASSWORD))

        cls.server_proc = subprocess.Popen(
            [sys.executable, "-m", "smtp_filter_proxy", str(cls.config_path)],
            cwd=str(REPO_ROOT),
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )

        # Wait up to 8 s for the server to accept connections.
        deadline = time.monotonic() + 8.0
        while time.monotonic() < deadline:
            try:
                with smtplib.SMTP("127.0.0.1", _PROXY_PORT, timeout=1):
                    return  # server is up
            except OSError:
                time.sleep(0.15)

        cls.server_proc.terminate()
        raise RuntimeError(
            f"Proxy did not start on port {_PROXY_PORT} within 8 seconds"
        )

    @classmethod
    def tearDownClass(cls):
        if cls.server_proc:
            cls.server_proc.terminate()
            try:
                cls.server_proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                cls.server_proc.kill()
        if cls.tmpdir:
            cls.tmpdir.cleanup()

    # ------------------------------------------------------------------
    # Helper
    # ------------------------------------------------------------------

    def _send(
        self,
        *,
        sender: str,
        to_header: str,
        envelope_list: list[str],
        authenticate: bool = True,
    ) -> int:
        """
        Send a message and return the SMTP response code (250 or 5xx).

        When *authenticate* is True (default), the client authenticates using
        the test credentials before issuing MAIL FROM.  Set to False to test
        that unauthenticated connections are rejected.
        """
        msg = EmailMessage()
        msg["Subject"] = "Integration test"
        msg["From"] = sender
        msg["To"] = to_header
        msg.set_content(f"sender={sender} envelope={envelope_list}")

        with smtplib.SMTP("127.0.0.1", _PROXY_PORT, timeout=10) as conn:
            if authenticate:
                conn.login(_TEST_USERNAME, _TEST_PASSWORD)
            try:
                conn.send_message(msg, from_addr=sender, to_addrs=envelope_list)
                return 250
            except smtplib.SMTPResponseException as exc:
                return exc.smtp_code

    # ------------------------------------------------------------------
    # Auth tests (must run before whitelist tests — numbered 00a/00b)
    # ------------------------------------------------------------------

    def test_00a_unauthenticated_mail_rejected(self):
        """
        MAIL FROM without prior AUTH must be rejected with 530 when
        auth.required = true.  Local auth is independent of whitelist logic.
        """
        code = self._send(
            sender="me@example.com",
            to_header="client1@gmail.com",
            envelope_list=["client1@gmail.com"],
            authenticate=False,   # skip AUTH intentionally
        )
        self.assertEqual(code, 530, "Expected 530 (auth required)")

    def test_00b_wrong_password_rejected(self):
        """Wrong password must trigger SMTPAuthenticationError (535)."""
        with smtplib.SMTP("127.0.0.1", _PROXY_PORT, timeout=10) as conn:
            with self.assertRaises(smtplib.SMTPAuthenticationError):
                conn.login(_TEST_USERNAME, "definitely-wrong-password")

    def test_00c_wrong_username_rejected(self):
        """Unknown username must trigger SMTPAuthenticationError (535)."""
        with smtplib.SMTP("127.0.0.1", _PROXY_PORT, timeout=10) as conn:
            with self.assertRaises(smtplib.SMTPAuthenticationError):
                conn.login("nonexistent-user", _TEST_PASSWORD)

    # ------------------------------------------------------------------
    # Original six whitelist cases (from TEST.md)
    # ------------------------------------------------------------------

    def test_01_baseline_success(self):
        """Whitelisted sender → whitelisted recipient: accept."""
        code = self._send(
            sender="me@example.com",
            to_header="client1@gmail.com",
            envelope_list=["client1@gmail.com"],
        )
        self.assertEqual(code, 250)

    def test_02_unauthorized_sender(self):
        """Unlisted sender → valid recipient: reject."""
        code = self._send(
            sender="stranger@internet.com",
            to_header="client1@gmail.com",
            envelope_list=["client1@gmail.com"],
        )
        self.assertEqual(code, 550)

    def test_03_unauthorized_recipient(self):
        """Whitelisted sender → unlisted recipient: reject."""
        code = self._send(
            sender="me@example.com",
            to_header="blocked@competitor.com",
            envelope_list=["blocked@competitor.com"],
        )
        self.assertEqual(code, 550)

    def test_04_valid_hidden_bcc(self):
        """BCC'd recipient whitelisted via domain wildcard: accept."""
        code = self._send(
            sender="me@example.com",
            to_header="client1@gmail.com",
            envelope_list=["client1@gmail.com", "manager@work.com"],
        )
        self.assertEqual(code, 250)

    def test_05_unauthorized_hidden_bcc(self):
        """BCC to an unlisted address in an otherwise valid envelope: reject."""
        code = self._send(
            sender="me@example.com",
            to_header="client1@gmail.com",
            envelope_list=["client1@gmail.com", "hacker@outside.com"],
        )
        self.assertEqual(code, 550)

    def test_06_multi_recipient_cc(self):
        """All recipients whitelisted (domain wildcard): accept."""
        code = self._send(
            sender="me@example.com",
            to_header="client1@gmail.com, manager@work.com",
            envelope_list=["client1@gmail.com", "manager@work.com"],
        )
        self.assertEqual(code, 250)

    # ------------------------------------------------------------------
    # Domain and regex whitelist cases
    # ------------------------------------------------------------------

    def test_07_domain_sender_whitelist(self):
        """Sender matched by domain wildcard (@trusted-corp.com): accept."""
        code = self._send(
            sender="anyone@trusted-corp.com",
            to_header="client1@gmail.com",
            envelope_list=["client1@gmail.com"],
        )
        self.assertEqual(code, 250)

    def test_08_domain_recipient_whitelist(self):
        """Recipient matched by domain wildcard (@work.com): accept."""
        code = self._send(
            sender="me@example.com",
            to_header="newclient@work.com",
            envelope_list=["newclient@work.com"],
        )
        self.assertEqual(code, 250)

    def test_09_regex_recipient_whitelist(self):
        """Recipient matched by regex (/^vip[0-9]+@vip\\.org$/): accept."""
        code = self._send(
            sender="me@example.com",
            to_header="vip42@vip.org",
            envelope_list=["vip42@vip.org"],
        )
        self.assertEqual(code, 250)

    def test_10_regex_recipient_no_digits_rejected(self):
        """Address 'vip@vip.org' does not satisfy the regex (no digits): reject."""
        code = self._send(
            sender="me@example.com",
            to_header="vip@vip.org",
            envelope_list=["vip@vip.org"],
        )
        self.assertEqual(code, 550)

    def test_11_domain_sender_wrong_domain_rejected(self):
        """Sender from a similar-but-different domain: reject."""
        code = self._send(
            sender="anyone@not-trusted-corp.com",
            to_header="client1@gmail.com",
            envelope_list=["client1@gmail.com"],
        )
        self.assertEqual(code, 550)

    # ------------------------------------------------------------------
    # Audit-log and Maildir integrity
    # ------------------------------------------------------------------

    def test_z_audit_logs_and_maildir(self):
        """
        After all test messages, verify the audit logs and Maildir are consistent.

        Auth failures (tests 00a–00c) are rejected at the SMTP protocol level
        before handle_DATA is reached, so they do NOT create Maildir files or
        log entries.  Only tests 01–11 (11 messages) reach the handler.

        Named 'test_z_…' to run last (unittest sorts alphabetically).
        """
        tmp = Path(self.tmpdir.name)
        received_path = tmp / "received.jsonl"
        processed_path = tmp / "processed.jsonl"
        maildir_new = tmp / "maildir" / "new"

        expected_count = 11  # tests 01–11

        # Maildir
        maildir_files = list(maildir_new.iterdir())
        self.assertEqual(
            len(maildir_files),
            expected_count,
            f"Expected {expected_count} Maildir files, found {len(maildir_files)}",
        )

        # received.jsonl
        rx_lines = received_path.read_text().strip().splitlines()
        self.assertEqual(len(rx_lines), expected_count)
        for line in rx_lines:
            entry = json.loads(line)
            self.assertEqual(entry["event"], "RECEIVE")
            self.assertIn("timestamp", entry)
            self.assertIn("envelope_from", entry)

        # processed.jsonl
        px_lines = processed_path.read_text().strip().splitlines()
        self.assertEqual(len(px_lines), expected_count)
        statuses = [json.loads(l)["status"] for l in px_lines]
        self.assertIn("SIMULATED_OK", statuses)
        self.assertIn("REJECTED", statuses)

        # No message should have failed to store
        ids = {json.loads(l)["maildir_id"] for l in px_lines}
        self.assertNotIn("FAILED", ids)

    # ------------------------------------------------------------------
    # Received header injection (RFC 3848 / HEADER_FOR_AUTH spec)
    # ------------------------------------------------------------------

    def test_z1_received_header_esmtpa_when_authenticated(self):
        """
        Messages from authenticated clients must carry a Received header with
        'ESMTPA' and an id starting with 'u.' in the stored Maildir file.
        """
        tmp = Path(self.tmpdir.name)
        maildir_new = tmp / "maildir" / "new"

        files = list(maildir_new.iterdir())
        self.assertTrue(files, "No Maildir files found")

        header_found = False
        for f in files:
            content = f.read_bytes()
            if b"with ESMTPA id u." in content:
                header_found = True
                self.assertIn(b"by mail.test.local", content)
                break
        self.assertTrue(header_found, "Received: … ESMTPA id u.* header not found")


class TestOptionalAuthIntegration(unittest.TestCase):
    """
    End-to-end tests with auth.required = false.
    Both authenticated and unauthenticated clients can send mail.
    """

    _OPTIONAL_PORT = 12526

    server_proc: subprocess.Popen | None = None
    tmpdir: tempfile.TemporaryDirectory | None = None

    @classmethod
    def setUpClass(cls):
        cls.tmpdir = tempfile.TemporaryDirectory(prefix="smtp-proxy-opt-test-")
        tmp = Path(cls.tmpdir.name)
        maildir = tmp / "maildir"

        # Optional auth: required = false but users are configured.
        config_text = (
            "[server]\n"
            'listen_address = "127.0.0.1"\n'
            f"listen_port = {cls._OPTIONAL_PORT}\n"
            f'maildir_path = "{maildir}"\n'
            "delivery_enabled = false\n"
            'mta_hostname = "mail.opt-test.local"\n'
            'server_secret = "opt-integration-test-server-secret"\n'
            "\n"
            "[auth]\n"
            "required = false\n"  # optional: clients may or may not authenticate
            "\n"
            "[auth.users]\n"
            f'"{_TEST_USERNAME}" = "{hash_password(_TEST_PASSWORD)}"\n'
            "\n"
            "[filters]\n"
            "sender_whitelist = [\n"
            '    "me@example.com",\n'
            "]\n"
            "recipient_whitelist = [\n"
            '    "client1@gmail.com",\n'
            "]\n"
            "\n"
            "[downstream]\n"
        )
        config_path = tmp / "config.toml"
        config_path.write_text(config_text)
        config_path.chmod(0o600)

        cls.server_proc = subprocess.Popen(
            [sys.executable, "-m", "smtp_filter_proxy", str(config_path)],
            cwd=str(REPO_ROOT),
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )

        deadline = time.monotonic() + 8.0
        while time.monotonic() < deadline:
            try:
                with smtplib.SMTP("127.0.0.1", cls._OPTIONAL_PORT, timeout=1):
                    return
            except OSError:
                time.sleep(0.15)

        cls.server_proc.terminate()
        raise RuntimeError(
            f"Optional-auth proxy did not start on port {cls._OPTIONAL_PORT}"
        )

    @classmethod
    def tearDownClass(cls):
        if cls.server_proc:
            cls.server_proc.terminate()
            try:
                cls.server_proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                cls.server_proc.kill()
        if cls.tmpdir:
            cls.tmpdir.cleanup()

    def _send(self, *, sender, to_addr, authenticate=True):
        """Send one message; return (smtp_code, maildir_content_bytes)."""
        from email.message import EmailMessage
        msg = EmailMessage()
        msg["Subject"] = "Optional-auth test"
        msg["From"] = sender
        msg["To"] = to_addr
        msg.set_content("test")

        with smtplib.SMTP("127.0.0.1", self._OPTIONAL_PORT, timeout=10) as conn:
            if authenticate:
                conn.login(_TEST_USERNAME, _TEST_PASSWORD)
            try:
                conn.send_message(msg, from_addr=sender, to_addrs=[to_addr])
                return 250
            except smtplib.SMTPResponseException as exc:
                return exc.smtp_code

    def test_unauthenticated_client_allowed(self):
        """With required = false, unauthenticated clients can send whitelisted mail."""
        code = self._send(
            sender="me@example.com",
            to_addr="client1@gmail.com",
            authenticate=False,
        )
        self.assertEqual(code, 250)

    def test_authenticated_client_allowed(self):
        """Authenticated clients also succeed with optional auth."""
        code = self._send(
            sender="me@example.com",
            to_addr="client1@gmail.com",
            authenticate=True,
        )
        self.assertEqual(code, 250)

    def test_wrong_password_still_rejected(self):
        """Optional auth still rejects wrong credentials (535)."""
        with smtplib.SMTP("127.0.0.1", self._OPTIONAL_PORT, timeout=10) as conn:
            with self.assertRaises(smtplib.SMTPAuthenticationError):
                conn.login(_TEST_USERNAME, "definitely-wrong")

    def test_z_received_header_injection(self):
        """
        Authenticated messages carry a Received header with 'ESMTPA' and id 'u.*'.
        Unauthenticated messages carry a Received header with 'ESMTP' and id 'a.*'.
        """
        tmp = Path(self.tmpdir.name)
        maildir_new = tmp / "maildir" / "new"
        files = sorted(maildir_new.iterdir(), key=lambda f: f.stat().st_mtime)

        esmtpa_found = False
        esmtp_unauth_found = False
        for f in files:
            content = f.read_bytes()
            if b"with ESMTPA id u." in content:
                esmtpa_found = True
            if b"with ESMTP id a." in content:
                esmtp_unauth_found = True

        self.assertTrue(esmtpa_found, "No ESMTPA Received header found for authenticated client")
        self.assertTrue(esmtp_unauth_found, "No ESMTP id a.* Received header found for unauthenticated client")


class TestStorageFailureLogging(unittest.TestCase):
    """
    Verify that a Maildir storage failure is logged to processed.jsonl.

    Previously the handler returned 451 early, leaving an orphaned received.jsonl
    entry with no corresponding processed.jsonl entry.
    """

    _PORT = 12527

    server_proc: subprocess.Popen | None = None
    tmpdir: tempfile.TemporaryDirectory | None = None

    @classmethod
    def setUpClass(cls):
        cls.tmpdir = tempfile.TemporaryDirectory(prefix="smtp-proxy-storage-fail-")
        tmp = Path(cls.tmpdir.name)

        # Point maildir_path at a *file* so mailbox.Maildir() cannot create it.
        bad_maildir = tmp / "not_a_directory"
        bad_maildir.write_text("I am a file, not a directory")

        received = tmp / "received.jsonl"
        processed = tmp / "processed.jsonl"

        config_text = (
            "[server]\n"
            'listen_address = "127.0.0.1"\n'
            f"listen_port = {cls._PORT}\n"
            f'maildir_path = "{bad_maildir}"\n'
            f'log_received = "{received}"\n'
            f'log_processed = "{processed}"\n'
            "delivery_enabled = false\n"
            'mta_hostname = "mail.test.local"\n'
            'server_secret = "storage-fail-test-secret-xxxxxxxx"\n'
            "\n"
            "[filters]\n"
            'sender_whitelist = ["me@example.com"]\n'
            'recipient_whitelist = ["client@example.com"]\n'
            "\n"
            "[downstream]\n"
        )
        config_path = tmp / "config.toml"
        config_path.write_text(config_text)
        config_path.chmod(0o600)
        cls.config_path = config_path
        cls.received_path = received
        cls.processed_path = processed

        cls.server_proc = subprocess.Popen(
            [sys.executable, "-m", "smtp_filter_proxy", str(config_path)],
            cwd=str(REPO_ROOT),
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
        )
        deadline = time.monotonic() + 8.0
        while time.monotonic() < deadline:
            try:
                with smtplib.SMTP("127.0.0.1", cls._PORT, timeout=1):
                    return
            except OSError:
                time.sleep(0.15)
        cls.server_proc.terminate()
        raise RuntimeError(f"Storage-fail proxy did not start on port {cls._PORT}")

    @classmethod
    def tearDownClass(cls):
        if cls.server_proc:
            cls.server_proc.terminate()
            try:
                cls.server_proc.wait(timeout=5)
            except subprocess.TimeoutExpired:
                cls.server_proc.kill()
        if cls.tmpdir:
            cls.tmpdir.cleanup()

    def test_storage_failure_logs_to_processed(self):
        """
        When Maildir storage fails the handler must still write a STORAGE_FAILED
        entry to processed.jsonl — not leave an orphaned received.jsonl entry.
        """
        from email.message import EmailMessage
        msg = EmailMessage()
        msg["Subject"] = "Storage failure test"
        msg["From"] = "me@example.com"
        msg["To"] = "client@example.com"
        msg.set_content("trigger storage failure")

        with smtplib.SMTP("127.0.0.1", self._PORT, timeout=10) as conn:
            try:
                conn.send_message(msg, from_addr="me@example.com", to_addrs=["client@example.com"])
                smtp_code = 250
            except smtplib.SMTPResponseException as exc:
                smtp_code = exc.smtp_code

        # Server must respond with 451 (transient failure)
        self.assertEqual(smtp_code, 451)

        # Give the server a moment to finish writing the log entries.
        deadline = time.monotonic() + 2.0
        while time.monotonic() < deadline:
            if self.processed_path.exists():
                break
            time.sleep(0.05)

        # Both log files must exist and be consistent.
        self.assertTrue(self.received_path.exists(), "received.jsonl missing")
        self.assertTrue(self.processed_path.exists(),
                        "processed.jsonl missing — storage failure was not logged")

        rx_lines = self.received_path.read_text().strip().splitlines()
        px_lines = self.processed_path.read_text().strip().splitlines()
        self.assertEqual(len(rx_lines), len(px_lines),
                         "received.jsonl and processed.jsonl have different entry counts")

        px_entry = json.loads(px_lines[-1])
        self.assertEqual(px_entry["status"], "STORAGE_FAILED")
        self.assertEqual(px_entry["maildir_id"], "FAILED")


if __name__ == "__main__":
    unittest.main()
