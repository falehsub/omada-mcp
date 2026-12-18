"""Open API (client-credentials) write route for update_switch_port."""

from __future__ import annotations

import sys
import tempfile
import unittest
from pathlib import Path

TESTS = Path(__file__).resolve().parent
SRC = TESTS.parent / "src"
for p in (str(SRC), str(TESTS)):
    if p not in sys.path:
        sys.path.insert(0, p)

from write_harness import call_confirmed, make_write_env, unwrap_ok  # noqa: E402

from omada_mcp.config import ConfigError, load_config  # noqa: E402
from omada_mcp.errors import OmadaError, explain_error_code  # noqa: E402

ARGS = {"deviceMac": "sw-access", "port": 4, "name": "Lab-Cam"}
OA = ("oa-client", "oa-secret")


def _port(ctrl, mac="AA-BB-CC-00-00-02", port=4):
    return next(p for p in ctrl.switch_ports[mac] if int(p["port"]) == port)


class OpenApiSwitchPortTests(unittest.TestCase):
    def test_rename_uses_openapi_when_webapi_port_patch_is_broken(self):
        with tempfile.TemporaryDirectory() as tmp:
            server, client, ctrl, _ = make_write_env(tmp, openapi=OA)
            ctrl.webapi_port_patch_error = -1001
            applied = unwrap_ok(call_confirmed(server, "update_switch_port", ARGS))
            self.assertEqual(applied["after"]["name"], "Lab-Cam")
            self.assertEqual(_port(ctrl)["name"], "Lab-Cam")
            patches = [r for r in ctrl.requests if r["method"] == "PATCH"]
            self.assertEqual(len(patches), 1)
            self.assertIn("/openapi/v1/", patches[0]["path"])
            self.assertTrue(patches[0]["headers"]["Authorization"].startswith("AccessToken="))
            self.assertNotIn("token=", patches[0]["url"])
            self.assertEqual(ctrl.openapi_token_requests, 1)

    def test_token_is_cached_and_refreshed_on_expiry(self):
        with tempfile.TemporaryDirectory() as tmp:
            server, client, ctrl, _ = make_write_env(tmp, openapi=OA)
            unwrap_ok(call_confirmed(server, "update_switch_port", ARGS))
            unwrap_ok(call_confirmed(server, "update_switch_port", {**ARGS, "name": "Lab-Cam-2"}))
            self.assertEqual(ctrl.openapi_token_requests, 1)
            ctrl.openapi_token = "rotated-server-side"  # token invalidated by the controller
            unwrap_ok(call_confirmed(server, "update_switch_port", {**ARGS, "name": "Lab-Cam-3"}))
            self.assertEqual(ctrl.openapi_token_requests, 2)
            self.assertEqual(_port(ctrl)["name"], "Lab-Cam-3")

    def test_bad_credentials_fail_closed_without_changing_the_port(self):
        with tempfile.TemporaryDirectory() as tmp:
            server, client, ctrl, _ = make_write_env(tmp, openapi=("oa-client", "wrong"))
            before = _port(ctrl)["name"]
            resp = call_confirmed(server, "update_switch_port", ARGS)
            self.assertTrue(resp["result"]["isError"])
            self.assertIn("Client Id Or Client Secret", resp["result"]["content"][0]["text"])
            self.assertEqual(_port(ctrl)["name"], before)

    def test_without_openapi_credentials_the_web_route_is_used(self):
        with tempfile.TemporaryDirectory() as tmp:
            server, client, ctrl, _ = make_write_env(tmp)
            unwrap_ok(call_confirmed(server, "update_switch_port", ARGS))
            patches = [r for r in ctrl.requests if r["method"] == "PATCH"]
            self.assertIn("/api/v2/", patches[0]["path"])
            self.assertEqual(ctrl.openapi_token_requests, 0)

    def test_webapi_1001_on_port_patch_points_at_openapi(self):
        with tempfile.TemporaryDirectory() as tmp:
            server, client, ctrl, _ = make_write_env(tmp)
            ctrl.webapi_port_patch_error = -1001
            resp = call_confirmed(server, "update_switch_port", ARGS)
            self.assertTrue(resp["result"]["isError"])
            self.assertIn("OMADA_OPENAPI_CLIENT_ID", resp["result"]["content"][0]["text"])

    def test_read_only_still_blocks_openapi_writes(self):
        with tempfile.TemporaryDirectory() as tmp:
            server, client, ctrl, _ = make_write_env(tmp, openapi=OA, read_only=True)
            resp = call_confirmed(server, "update_switch_port", ARGS)
            self.assertTrue(resp.get("result", {}).get("isError") or "error" in resp)
            self.assertEqual(ctrl.openapi_token_requests, 0)
            self.assertEqual(ctrl.write_request_count, 0)

    def test_openapi_api_without_credentials_is_a_clear_error(self):
        with tempfile.TemporaryDirectory() as tmp:
            _server, client, _ctrl, _ = make_write_env(tmp)
            with self.assertRaises(OmadaError) as cm:
                client.openapi_api("sites/x/switches/y/ports/1", "PATCH", {})
            self.assertIn("OMADA_OPENAPI_CLIENT_ID", str(cm.exception))

    def test_config_requires_both_openapi_variables_and_masks_secret(self):
        import os
        envf = os.path.join(tempfile.mkdtemp(), "empty.env")
        open(envf, "w").close()
        base = {"OMADA_BASE_URL": "https://c:8043", "OMADA_USERNAME": "u", "OMADA_PASSWORD": "p",
                "OMADA_VERIFY_SSL": "false", "OMADA_ENV_FILE": envf}
        with self.assertRaises(ConfigError):
            load_config(environ={**base, "OMADA_OPENAPI_CLIENT_ID": "id"})
        cfg = load_config(environ={**base, "OMADA_OPENAPI_CLIENT_ID": "id",
                                   "OMADA_OPENAPI_CLIENT_SECRET": "s3cretvalue"})
        self.assertNotIn("s3cretvalue", repr(cfg))
        self.assertNotIn("s3cretvalue", str(cfg.masked()))
        self.assertEqual(cfg.masked()["openapi_client_secret"], "set (11 chars)")
        self.assertIn("Client Mode", explain_error_code(-44106)["fix"])


if __name__ == "__main__":
    unittest.main()
