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
    def test_list_sites_falls_back_to_current_user_privilege(self):
        with tempfile.TemporaryDirectory() as tmp:
            _server, client, ctrl, _ = make_write_env(tmp)
            expected = [(s["id"], s["name"]) for s in ctrl.sites]
            ctrl.sites_list_unsupported = True
            rows = client.list_sites()
            self.assertEqual([(r["id"], r["name"]) for r in rows], expected)
            info = client.resolve_site()
            self.assertEqual(info.site_id, expected[0][0])

    def test_unrelated_errors_still_raise(self):
        with tempfile.TemporaryDirectory() as tmp:
            _server, client, ctrl, _ = make_write_env(tmp)
            ctrl.sites_list_unsupported = True
            ctrl.sites = []  # nothing to fall back to
            with self.assertRaises(OmadaError):
                client.list_sites()


if __name__ == "__main__":
    unittest.main()
