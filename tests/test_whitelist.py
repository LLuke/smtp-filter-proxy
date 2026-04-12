"""
Unit tests for the Whitelist class.

Run with either:
    python -m unittest tests/test_whitelist.py
    pytest tests/test_whitelist.py
"""

import unittest

from smtp_filter_proxy.main import Whitelist


class TestExactMatch(unittest.TestCase):
    def setUp(self):
        self.wl = Whitelist(["alice@example.com", "bob@test.org"])

    def test_listed_address_allowed(self):
        self.assertIn("alice@example.com", self.wl)
        self.assertIn("bob@test.org", self.wl)

    def test_unlisted_address_rejected(self):
        self.assertNotIn("carol@example.com", self.wl)

    def test_subdomain_not_matched(self):
        """Exact match must not extend to subdomains."""
        self.assertNotIn("alice@sub.example.com", self.wl)

    def test_local_part_case_sensitive(self):
        """RFC 5321: the local part of an address is case-sensitive."""
        self.assertNotIn("Alice@example.com", self.wl)

    def test_empty_address_rejected(self):
        self.assertNotIn("", self.wl)

    def test_non_string_rejected(self):
        self.assertNotIn(None, self.wl)
        self.assertNotIn(42, self.wl)


class TestDomainMatch(unittest.TestCase):
    def setUp(self):
        self.wl = Whitelist(["@example.com", "admin@other.org"])

    def test_any_user_at_whitelisted_domain(self):
        self.assertIn("alice@example.com", self.wl)
        self.assertIn("bob@example.com", self.wl)
        self.assertIn("x@example.com", self.wl)

    def test_different_domain_rejected(self):
        self.assertNotIn("alice@example.net", self.wl)
        self.assertNotIn("alice@notexample.com", self.wl)

    def test_exact_entry_coexists_with_domain(self):
        self.assertIn("admin@other.org", self.wl)

    def test_domain_comparison_is_case_insensitive(self):
        """RFC 5321: domain labels are case-insensitive."""
        self.assertIn("alice@EXAMPLE.COM", self.wl)
        self.assertIn("alice@Example.Com", self.wl)

    def test_empty_domain_entry_raises(self):
        with self.assertRaises(ValueError):
            Whitelist(["@"])

    def test_address_without_at_sign_not_matched_by_domain(self):
        self.assertNotIn("example.com", self.wl)

    def test_multi_at_sign_not_matched_by_domain(self):
        """
        RFC-invalid address 'user@evil.com@example.com' must NOT match @example.com.
        The domain portion after the FIRST @ contains another @, so the guard
        kicks in and the domain match is skipped.
        """
        self.assertNotIn("user@evil.com@example.com", self.wl)


class TestRegexMatch(unittest.TestCase):
    def setUp(self):
        # Matches client1@gmail.com, client99@gmail.com, etc.
        self.wl = Whitelist([r"/^client[0-9]+@gmail\.com$/"])

    def test_matching_address_allowed(self):
        self.assertIn("client1@gmail.com", self.wl)
        self.assertIn("client42@gmail.com", self.wl)

    def test_regex_is_case_sensitive_by_default(self):
        """RFC 5321: local part is case-sensitive; no IGNORECASE applied."""
        self.assertNotIn("CLIENT1@GMAIL.COM", self.wl)

    def test_regex_inline_ignorecase_flag(self):
        """Use (?i) for case-insensitive matching where needed."""
        wl_ci = Whitelist([r"/(?i)^client[0-9]+@gmail\.com$/"])
        self.assertIn("CLIENT1@GMAIL.COM", wl_ci)

    def test_partial_match_not_allowed(self):
        """fullmatch must prevent prefix/suffix bypasses."""
        self.assertNotIn("Xclient1@gmail.com", self.wl)
        self.assertNotIn("client1@gmail.com.evil.org", self.wl)

    def test_no_digits_rejected(self):
        self.assertNotIn("client@gmail.com", self.wl)

    def test_different_domain_rejected(self):
        self.assertNotIn("client1@yahoo.com", self.wl)

    def test_invalid_regex_raises(self):
        with self.assertRaises(ValueError):
            Whitelist(["/[unclosed-bracket/"])

    def test_pattern_too_long_raises(self):
        long_pattern = "/" + "a" * 201 + "/"
        with self.assertRaises(ValueError):
            Whitelist([long_pattern])

    def test_oversized_address_not_matched(self):
        """Addresses longer than RFC 5321's 320-char maximum are never matched."""
        wl = Whitelist([r"/^.+@example\.com$/"])
        long_address = "a" * 310 + "@example.com"  # 322 chars — exceeds 320-char cap
        self.assertNotIn(long_address, wl)

    def test_slash_only_entry_not_treated_as_regex(self):
        """A single '/' is not a valid regex delimiter (len <= 2)."""
        wl = Whitelist(["//"])  # two slashes → raw pattern "" → treated as exact ""
        # "/" entry with len == 2 is treated as exact match for the string ""
        self.assertNotIn("alice@example.com", wl)


class TestMixedWhitelist(unittest.TestCase):
    """Test a whitelist combining all three entry types."""

    def setUp(self):
        self.wl = Whitelist([
            "me@example.com",           # exact
            "@work.com",                # domain wildcard
            r"/^vip[0-9]+@vip\.org$/",  # regex
        ])

    def test_exact_hit(self):
        self.assertIn("me@example.com", self.wl)

    def test_exact_miss(self):
        self.assertNotIn("you@example.com", self.wl)

    def test_domain_hit(self):
        self.assertIn("manager@work.com", self.wl)
        self.assertIn("newclient@work.com", self.wl)

    def test_domain_miss(self):
        self.assertNotIn("manager@other-work.com", self.wl)

    def test_regex_hit(self):
        # Use exact case since regex patterns are case-sensitive by default.
        self.assertIn("vip1@vip.org", self.wl)
        self.assertIn("vip999@vip.org", self.wl)

    def test_regex_miss(self):
        self.assertNotIn("vip@vip.org", self.wl)       # no digits
        self.assertNotIn("vip1@vip.net", self.wl)      # wrong TLD

    def test_no_match(self):
        self.assertNotIn("stranger@gmail.com", self.wl)

    def test_repr_is_informative(self):
        r = repr(self.wl)
        self.assertIn("exact=1", r)
        self.assertIn("domains=1", r)
        self.assertIn("patterns=1", r)


if __name__ == "__main__":
    unittest.main()
