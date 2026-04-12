"""
Unit tests for configuration loading and validation.

Run with either:
    python -m unittest tests/test_config.py
    pytest tests/test_config.py
"""

import unittest

from smtp_filter_proxy.main import _validate_config


def _base_cfg(**overrides) -> dict:
    """Return a minimal valid config dict, optionally overriding top-level keys."""
    cfg = {
        "server": {
            "listen_address": "127.0.0.1",
            "listen_port": 2025,
            "maildir_path": "./maildir",
            "delivery_enabled": False,
            "mta_hostname": "mail.test.local",
        },
        "filters": {
            "sender_whitelist": ["me@example.com"],
            "recipient_whitelist": ["client@example.com"],
        },
        "downstream": {},
    }
    cfg.update(overrides)
    return cfg


class TestValidConfig(unittest.TestCase):
    def test_minimal_config_passes(self):
        _validate_config(_base_cfg())  # must not raise

    def test_domain_entries_are_valid(self):
        cfg = _base_cfg()
        cfg["filters"]["recipient_whitelist"] = ["@example.com"]
        _validate_config(cfg)

    def test_regex_entries_are_valid(self):
        cfg = _base_cfg()
        cfg["filters"]["sender_whitelist"] = [r"/^me@example\.com$/"]
        _validate_config(cfg)

    def test_mixed_whitelist_entries_are_valid(self):
        cfg = _base_cfg()
        cfg["filters"]["recipient_whitelist"] = [
            "exact@example.com",
            "@work.com",
            r"/^vip[0-9]+@vip\.org$/",
        ]
        _validate_config(cfg)


class TestMtaHostnameValidation(unittest.TestCase):
    def test_mta_hostname_absent_raises(self):
        cfg = _base_cfg()
        del cfg["server"]["mta_hostname"]
        with self.assertRaises(ValueError):
            _validate_config(cfg)

    def test_mta_hostname_empty_raises(self):
        cfg = _base_cfg()
        cfg["server"]["mta_hostname"] = ""
        with self.assertRaises(ValueError):
            _validate_config(cfg)

    def test_mta_hostname_present_passes(self):
        cfg = _base_cfg()
        cfg["server"]["mta_hostname"] = "mail.example.com"
        _validate_config(cfg)  # must not raise

    def test_mta_hostname_with_crlf_raises(self):
        """CRLF in mta_hostname would allow header injection; must be rejected."""
        cfg = _base_cfg()
        cfg["server"]["mta_hostname"] = "mail.example.com\r\nInjected: header"
        with self.assertRaises(ValueError):
            _validate_config(cfg)


class TestPortValidation(unittest.TestCase):
    def test_port_zero_raises(self):
        cfg = _base_cfg()
        cfg["server"]["listen_port"] = 0
        with self.assertRaises(ValueError, msg="Port 0 should be rejected"):
            _validate_config(cfg)

    def test_port_too_high_raises(self):
        cfg = _base_cfg()
        cfg["server"]["listen_port"] = 65536
        with self.assertRaises(ValueError):
            _validate_config(cfg)

    def test_valid_port_passes(self):
        for port in (1, 25, 2025, 65535):
            cfg = _base_cfg()
            cfg["server"]["listen_port"] = port
            _validate_config(cfg)  # must not raise


class TestPathTraversalRejection(unittest.TestCase):
    def test_dotdot_in_maildir_raises(self):
        cfg = _base_cfg()
        cfg["server"]["maildir_path"] = "../../../etc"
        with self.assertRaises(ValueError):
            _validate_config(cfg)

    def test_absolute_path_without_dotdot_passes(self):
        cfg = _base_cfg()
        cfg["server"]["maildir_path"] = "/var/mail/proxy"
        _validate_config(cfg)

    def test_relative_path_without_dotdot_passes(self):
        cfg = _base_cfg()
        cfg["server"]["maildir_path"] = "./my_maildir"
        _validate_config(cfg)

    def test_empty_maildir_raises(self):
        cfg = _base_cfg()
        cfg["server"]["maildir_path"] = ""
        with self.assertRaises(ValueError):
            _validate_config(cfg)


class TestWhitelistValidation(unittest.TestCase):
    def test_non_list_sender_whitelist_raises(self):
        cfg = _base_cfg()
        cfg["filters"]["sender_whitelist"] = "me@example.com"
        with self.assertRaises(ValueError):
            _validate_config(cfg)

    def test_invalid_regex_in_whitelist_raises(self):
        cfg = _base_cfg()
        cfg["filters"]["sender_whitelist"] = ["/[broken-regex/"]
        with self.assertRaises(ValueError):
            _validate_config(cfg)

    def test_too_long_regex_raises(self):
        cfg = _base_cfg()
        cfg["filters"]["recipient_whitelist"] = ["/" + "a" * 201 + "/"]
        with self.assertRaises(ValueError):
            _validate_config(cfg)


class TestDeliveryValidation(unittest.TestCase):
    def test_delivery_enabled_requires_host(self):
        cfg = _base_cfg()
        cfg["server"]["delivery_enabled"] = True
        cfg["downstream"] = {"username": "u", "password": "p", "port": 465}
        with self.assertRaises(ValueError):
            _validate_config(cfg)

    def test_delivery_enabled_requires_credentials(self):
        cfg = _base_cfg()
        cfg["server"]["delivery_enabled"] = True
        cfg["downstream"] = {"host": "smtp.example.com", "port": 465}
        with self.assertRaises(ValueError):
            _validate_config(cfg)

    def test_delivery_disabled_no_downstream_required(self):
        cfg = _base_cfg()
        cfg["server"]["delivery_enabled"] = False
        cfg["downstream"] = {}
        _validate_config(cfg)  # must not raise

    def test_delivery_enabled_with_full_downstream_passes(self):
        cfg = _base_cfg()
        cfg["server"]["delivery_enabled"] = True
        cfg["downstream"] = {
            "host": "smtp.example.com",
            "port": 465,
            "username": "user",
            "password": "pass",
        }
        _validate_config(cfg)


class TestAuthValidation(unittest.TestCase):
    """
    Config validation for the [auth] section.
    Local auth credentials are validated independently of [downstream].
    """

    def _cfg_with_auth(self, users=None, required=True):
        cfg = _base_cfg()
        cfg["auth"] = {"required": required}
        if users is not None:
            cfg["auth"]["users"] = users
            cfg["server"]["server_secret"] = "test-server-secret-for-hmac-12345"  # 32 chars
        return cfg

    def _valid_hash(self):
        from smtp_filter_proxy.main import hash_password
        return hash_password("any-password")

    def test_auth_disabled_no_users_required(self):
        """auth.required = false (or absent) requires no [auth.users] table."""
        cfg = _base_cfg()
        _validate_config(cfg)  # must not raise

    def test_auth_required_with_valid_user_passes(self):
        cfg = self._cfg_with_auth(users={"alice": self._valid_hash()})
        _validate_config(cfg)  # must not raise

    def test_auth_required_with_empty_users_raises(self):
        cfg = self._cfg_with_auth(users={})
        with self.assertRaises(ValueError):
            _validate_config(cfg)

    def test_auth_required_without_users_key_raises(self):
        cfg = self._cfg_with_auth()  # no 'users' key
        with self.assertRaises(ValueError):
            _validate_config(cfg)

    def test_auth_hash_wrong_format_raises(self):
        cfg = self._cfg_with_auth(users={"alice": "plaintext-password"})
        with self.assertRaises(ValueError):
            _validate_config(cfg)

    def test_auth_hash_missing_prefix_raises(self):
        # Three parts but wrong algorithm name
        cfg = self._cfg_with_auth(users={"alice": "pbkdf2$aabb$ccdd"})
        with self.assertRaises(ValueError):
            _validate_config(cfg)

    def test_auth_users_not_dict_raises(self):
        cfg = _base_cfg()
        cfg["auth"] = {"required": True, "users": ["alice"]}
        with self.assertRaises(ValueError):
            _validate_config(cfg)

    def test_auth_independent_of_downstream(self):
        """Auth credentials do not depend on [downstream] being configured."""
        cfg = _base_cfg()
        cfg["auth"] = {"required": True, "users": {"alice": self._valid_hash()}}
        cfg["server"]["server_secret"] = "test-secret-xxxxxxxxxxxxxxxxxxxxxx"  # 32 chars
        cfg["downstream"] = {}   # no downstream credentials at all
        cfg["server"]["delivery_enabled"] = False
        _validate_config(cfg)   # must not raise

    def test_auth_required_non_loopback_raises(self):
        """auth.required = true with a non-loopback address must be rejected."""
        cfg = _base_cfg()
        cfg["auth"] = {"required": True, "users": {"alice": self._valid_hash()}}
        cfg["server"]["listen_address"] = "0.0.0.0"
        with self.assertRaises(ValueError):
            _validate_config(cfg)

    def test_auth_required_loopback_ipv6_passes(self):
        """auth.required = true with the IPv6 loopback address is allowed."""
        cfg = _base_cfg()
        cfg["auth"] = {"required": True, "users": {"alice": self._valid_hash()}}
        cfg["server"]["server_secret"] = "test-secret-xxxxxxxxxxxxxxxxxxxxxx"  # 32 chars
        cfg["server"]["listen_address"] = "::1"
        _validate_config(cfg)  # must not raise

    def test_auth_optional_with_users_passes(self):
        """auth.required = false with users configured is valid (optional auth)."""
        cfg = _base_cfg()
        cfg["auth"] = {"required": False, "users": {"alice": self._valid_hash()}}
        cfg["server"]["server_secret"] = "test-secret-xxxxxxxxxxxxxxxxxxxxxx"  # 32 chars
        _validate_config(cfg)  # must not raise

    def test_auth_optional_no_users_passes(self):
        """auth.required = false with no users means auth is fully disabled."""
        cfg = _base_cfg()
        cfg["auth"] = {"required": False}
        _validate_config(cfg)  # must not raise

    def test_auth_optional_users_non_loopback_raises(self):
        """Optional auth with users and non-loopback address must be rejected."""
        cfg = _base_cfg()
        cfg["auth"] = {"required": False, "users": {"alice": self._valid_hash()}}
        cfg["server"]["listen_address"] = "0.0.0.0"
        with self.assertRaises(ValueError):
            _validate_config(cfg)

    def test_auth_optional_invalid_hash_raises(self):
        """Optional auth validates user hash format just like required auth."""
        cfg = _base_cfg()
        cfg["auth"] = {"required": False, "users": {"alice": "not-a-hash"}}
        with self.assertRaises(ValueError):
            _validate_config(cfg)

    def test_auth_optional_users_not_dict_raises(self):
        """auth.users must be a dict even when required = false."""
        cfg = _base_cfg()
        cfg["auth"] = {"required": False, "users": ["alice"]}
        with self.assertRaises(ValueError):
            _validate_config(cfg)

    def test_server_secret_required_with_auth_users(self):
        """server_secret must be present when [auth.users] is configured."""
        cfg = self._cfg_with_auth(users={"alice": self._valid_hash()})
        del cfg["server"]["server_secret"]
        with self.assertRaises(ValueError):
            _validate_config(cfg)

    def test_server_secret_empty_raises(self):
        """An empty server_secret must be rejected when auth users are configured."""
        cfg = self._cfg_with_auth(users={"alice": self._valid_hash()})
        cfg["server"]["server_secret"] = ""
        with self.assertRaises(ValueError):
            _validate_config(cfg)

    def test_server_secret_too_short_raises(self):
        """A server_secret shorter than 32 characters must be rejected."""
        cfg = self._cfg_with_auth(users={"alice": self._valid_hash()})
        cfg["server"]["server_secret"] = "short-secret"  # 12 chars
        with self.assertRaises(ValueError):
            _validate_config(cfg)

    def test_server_secret_exactly_32_chars_passes(self):
        """A server_secret of exactly 32 characters must be accepted."""
        cfg = self._cfg_with_auth(users={"alice": self._valid_hash()})
        cfg["server"]["server_secret"] = "a" * 32
        _validate_config(cfg)  # must not raise

    def test_server_secret_not_required_without_auth_users(self):
        """server_secret is optional when no auth users are configured."""
        cfg = _base_cfg()  # no [auth] section, no server_secret
        _validate_config(cfg)  # must not raise


if __name__ == "__main__":
    unittest.main()
