"""Tests for native authentication proxy query encapsulation."""
from __future__ import annotations

import importlib.util
from pathlib import Path
import re
import unittest
from urllib.parse import unquote, urlsplit

MODULE_PATH = (
    Path(__file__).parents[1]
    / "custom_components"
    / "microsoft_family_safety"
    / "auth"
    / "proxy_query.py"
)
SPEC = importlib.util.spec_from_file_location("mfs_proxy_query", MODULE_PATH)
assert SPEC is not None and SPEC.loader is not None
proxy_query = importlib.util.module_from_spec(SPEC)
SPEC.loader.exec_module(proxy_query)


class ProxyQueryTests(unittest.TestCase):
    """Verify lossless and security-filter-safe proxy query handling."""

    def test_silent_sso_query_round_trip_avoids_ha_filter(self) -> None:
        original = (
            "epctrc=/w/V6cI.//token&uaid=4dce83ab-0a7c-4b8d-88ab-9fd5f24e2a10"
            "&empty=&encoded=a%2Fb%3Dc"
        )

        encoded = proxy_query.encode_proxy_query_string(original)

        # This is the file-injection branch from HA's security filter. It is
        # applied after recursive URL decoding, so check that form too.
        security_filter = re.compile(
            r"[a-zA-Z0-9_]=/([a-z0-9_.]//?)+", re.IGNORECASE
        )
        recursively_unquoted = encoded
        while (decoded := unquote(recursively_unquoted)) != recursively_unquoted:
            recursively_unquoted = decoded
        self.assertIsNone(security_filter.search(recursively_unquoted))
        self.assertEqual(
            proxy_query.decode_proxy_query_string(encoded),
            original,
        )

    def test_url_round_trip_preserves_unicode_blank_values_and_fragment(self) -> None:
        original = (
            "https://ha.example/auth/microsoft_family_safety/proxy/token/"
            "__ms_host__/login.live.com/path"
            "?display=Français&empty=&return=https%3A%2F%2Fexample.test%2Fa%3Fb%3Dc"
            "#complete"
        )

        encoded = proxy_query.encode_proxy_url_query(original)

        self.assertEqual(urlsplit(encoded).fragment, "complete")
        self.assertEqual(proxy_query.decode_proxy_url_query(encoded), original)

    def test_ordinary_query_is_unchanged(self) -> None:
        query = "family=example&blank="
        self.assertEqual(proxy_query.decode_proxy_query_string(query), query)

    def test_ensure_encoded_url_is_idempotent(self) -> None:
        original = "https://ha.example/proxy/path?epctrc=/w/token"
        encoded = proxy_query.ensure_proxy_url_query_encoded(original)
        self.assertEqual(
            proxy_query.ensure_proxy_url_query_encoded(encoded),
            encoded,
        )
        self.assertEqual(proxy_query.decode_proxy_url_query(encoded), original)

    def test_rejects_ambiguous_reserved_parameter(self) -> None:
        packed = proxy_query.encode_proxy_query("a=b")
        with self.assertRaisesRegex(ValueError, "only query parameter"):
            proxy_query.decode_proxy_query_string(
                f"{proxy_query.PROXY_QUERY_PARAM}={packed}&extra=value"
            )
        with self.assertRaisesRegex(ValueError, "only query parameter"):
            proxy_query.decode_proxy_query_string(
                f"{proxy_query.PROXY_QUERY_PARAM}={packed}"
                f"&{proxy_query.PROXY_QUERY_PARAM}={packed}"
            )

    def test_rejects_invalid_base64url_and_utf8(self) -> None:
        for invalid in ("***", "_w"):
            with self.subTest(invalid=invalid):
                with self.assertRaisesRegex(ValueError, "Invalid packed proxy query"):
                    proxy_query.decode_proxy_query(invalid)

    def test_native_proxy_does_not_mutate_frozen_middlewares(self) -> None:
        native_proxy = MODULE_PATH.with_name("native_proxy.py").read_text(
            encoding="utf-8"
        )
        self.assertNotIn("app.middlewares", native_proxy)
        self.assertNotIn("_install_security_filter_bypass", native_proxy)


if __name__ == "__main__":
    unittest.main()
