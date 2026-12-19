"""Omada 6.4 removed GET sites (-1600); site resolution falls back to users/current."""
from __future__ import annotations

import sys
import tempfile
import unittest
from pathlib import Path

TESTS = Path(__file__).resolve().parent
for p in (str(TESTS.parent / "src"), str(TESTS)):
    if p not in sys.path:
        sys.path.insert(0, p)

from write_harness import make_write_env  # noqa: E402

from omada_mcp.errors import OmadaError  # noqa: E402


class SitesFallbackTests(unittest.TestCase):
    def test_list_sites_falls_back_to_current_user_privilege_without_pacing_penalty(self):
        with tempfile.TemporaryDirectory() as tmp:
            _server, client, ctrl, _ = make_write_env(tmp, controller_ver="6.4.0.53")
            expected = [(s["id"], s["name"]) for s in ctrl.sites]
            ctrl.sites_list_unsupported = True
            client.authenticate()
            # Unsupported GET sites (-1600 on both attempt and retry) must not permanently
            # throttle adaptive pacing, and authenticate() reuses its own users/current call.
            self.assertEqual(client._adaptive_min_interval, 0.0)
            users_calls = [r for r in ctrl.requests if "users/current" in r["path"]]
            self.assertEqual(len(users_calls), 1)
            rows = client.list_sites()
            self.assertEqual([(r["id"], r["name"]) for r in rows], expected)
            info = client.resolve_site()
            self.assertEqual(info.site_id, expected[0][0])

    def test_list_sites_uses_openapi_directly_on_6_4_with_zero_1600_stall(self):
        with tempfile.TemporaryDirectory() as tmp:
            _server, client, ctrl, sleeps = make_write_env(
                tmp,
                openapi_api_key="AK-mock-secret-key",
                controller_ver="6.4.0.53",
            )
            ctrl.sites_list_unsupported = True
            expected = [(s["id"], s["name"]) for s in ctrl.sites]
            client.authenticate()
            self.assertEqual(sleeps, [])
            self.assertEqual(client._adaptive_min_interval, 0.0)
            web_sites = [r for r in ctrl.requests if r["path"].endswith("/api/v2/sites")]
            oa_sites = [r for r in ctrl.requests if r["path"].endswith("/openapi/v1/" + ctrl.requests[1]["path"].split("/")[1] + "/sites")]
            self.assertEqual(web_sites, [])
            self.assertEqual(len(oa_sites), 1)
            rows = client.list_sites()
            self.assertEqual([(r["id"], r["name"]) for r in rows], expected)
            self.assertEqual(rows[0]["region"], "United States")

    def test_empty_fallback_reraises_minus_1600(self):
        with tempfile.TemporaryDirectory() as tmp:
            _server, client, ctrl, _ = make_write_env(tmp)
            ctrl.sites_list_unsupported = True
            ctrl.sites = []  # nothing to fall back to
            with self.assertRaises(OmadaError) as cm:
                client.list_sites()
            self.assertEqual(cm.exception.code, -1600)

    def test_non_1600_error_does_not_fall_back_to_current_user(self):
        with tempfile.TemporaryDirectory() as tmp:
            _server, client, ctrl, _ = make_write_env(tmp)
            client.authenticate(resolve_site=False)
            ctrl.sites_list_unsupported = False

            orig_api_result = client.api_result

            def fail_sites(ep, *args, **kwargs):
                if ep.startswith("sites?"):
                    raise OmadaError("forbidden", code=-1007, endpoint=ep)
                return orig_api_result(ep, *args, **kwargs)

            client.api_result = fail_sites  # type: ignore[method-assign]
            with self.assertRaises(OmadaError) as cm:
                client.list_sites()
            self.assertEqual(cm.exception.code, -1007)


if __name__ == "__main__":
    unittest.main()
