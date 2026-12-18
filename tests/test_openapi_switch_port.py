"""Open API (client-credentials) write route for update_switch_port."""

from __future__ import annotations

import io
import json
import sys
import tempfile
import unittest
from pathlib import Path

TESTS = Path(__file__).resolve().parent
ROOT = TESTS.parent
SRC = ROOT / "src"
for p in (str(SRC), str(TESTS)):
    if p not in sys.path:
        sys.path.insert(0, p)

from write_harness import call_confirmed, make_write_env, unwrap_ok  # noqa: E402

from omada_mcp.config import ConfigError, load_config  # noqa: E402
from omada_mcp.doctor import run_doctor  # noqa: E402
from omada_mcp.domains.switch_write import _build_switch_port_patch  # noqa: E402
from omada_mcp.errors import OmadaError, explain_error_code, redact_secrets  # noqa: E402

ARGS = {"deviceMac": "sw-access", "port": 4, "name": "Lab-Cam"}
OA = ("oa-client", "oa-secret")
OA_KEY = "AK-mock-secret-key"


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
        with tempfile.TemporaryDirectory() as tmp:
            envf = Path(tmp) / "empty.env"
            envf.write_text("", encoding="utf-8")
            base = {
                "OMADA_BASE_URL": "https://c:8043",
                "OMADA_USERNAME": "u",
                "OMADA_PASSWORD": "p",
                "OMADA_VERIFY_SSL": "false",
                "OMADA_ENV_FILE": str(envf),
            }
            with self.assertRaises(ConfigError):
                load_config(environ={**base, "OMADA_OPENAPI_CLIENT_ID": "id"})
            with self.assertRaises(ConfigError):
                load_config(environ={**base, "OMADA_OPENAPI_CLIENT_SECRET": "s3cretvalue"})
            cfg = load_config(environ={
                **base,
                "OMADA_OPENAPI_CLIENT_ID": "id",
                "OMADA_OPENAPI_CLIENT_SECRET": "s3cretvalue",
            })
            self.assertNotIn("s3cretvalue", repr(cfg))
            self.assertNotIn("s3cretvalue", str(cfg.masked()))
            self.assertEqual(cfg.masked()["openapi_client_secret"], "set (11 chars)")
            self.assertIn("Client Mode", explain_error_code(-44106)["fix"])

    def test_doctor_openapi_phase_pass_warn_schema_and_share_safe(self):
        schema = json.loads((ROOT / "schemas" / "doctor.schema.json").read_text(encoding="utf-8"))
        allowed_phases = set(schema["properties"]["phases"]["items"]["properties"]["name"]["enum"])
        self.assertIn("openapi", allowed_phases)

        with tempfile.TemporaryDirectory() as tmp:
            _server, client, _ctrl, _ = make_write_env(tmp, openapi=OA)
            buf = io.StringIO()
            rc = run_doctor(
                config_factory=lambda: client.config,
                client_factory=lambda _c: client,
                stream=buf,
                json_output=True,
            )
            doc = json.loads(buf.getvalue())
            self.assertEqual(rc, 0)
            oa_phases = [p for p in doc["phases"] if p["name"] == "openapi"]
            self.assertEqual(len(oa_phases), 1)
            self.assertEqual(oa_phases[0]["status"], "PASS")
            self.assertTrue({p["name"] for p in doc["phases"]} <= allowed_phases)

            safe_buf = io.StringIO()
            rc_safe = run_doctor(
                config_factory=lambda: client.config,
                client_factory=lambda _c: client,
                stream=safe_buf,
                share_safe=True,
            )
            safe_doc = json.loads(safe_buf.getvalue())
            self.assertEqual(rc_safe, 0)
            safe_oa = [p for p in safe_doc["phases"] if p["name"] == "openapi"]
            self.assertEqual(len(safe_oa), 1)
            self.assertEqual(safe_oa[0]["status"], "PASS")

        with tempfile.TemporaryDirectory() as tmp:
            _server, client, _ctrl, _ = make_write_env(tmp, openapi=("oa-client", "wrong"))
            warn_buf = io.StringIO()
            rc_warn = run_doctor(
                config_factory=lambda: client.config,
                client_factory=lambda _c: client,
                stream=warn_buf,
                json_output=True,
            )
            warn_doc = json.loads(warn_buf.getvalue())
            self.assertEqual(rc_warn, 0)
            warn_oa = [p for p in warn_doc["phases"] if p["name"] == "openapi"]
            self.assertEqual(warn_oa[0]["status"], "WARN")
            self.assertTrue(warn_oa[0]["hint"])

            safe_warn_buf = io.StringIO()
            rc_safe_warn = run_doctor(
                config_factory=lambda: client.config,
                client_factory=lambda _c: client,
                stream=safe_warn_buf,
                share_safe=True,
            )
            safe_warn_doc = json.loads(safe_warn_buf.getvalue())
            self.assertEqual(rc_safe_warn, 0)
            safe_warn_oa = [p for p in safe_warn_doc["phases"] if p["name"] == "openapi"]
            self.assertEqual(safe_warn_oa[0]["status"], "WARN")
            self.assertNotIn("Client Id Or Client Secret", safe_warn_oa[0]["detail"])

    def test_openapi_api_enforces_dry_run_confirmed_scope_and_clears_caches(self):
        endpoint = "sites/mocksite0000000000000001/switches/AA-BB-CC-00-00-02/ports/4"
        with tempfile.TemporaryDirectory() as tmp:
            _server, client, ctrl, _ = make_write_env(tmp, openapi=OA)
            before = _port(ctrl)["name"]
            with client.write_scope(preview=True), self.assertRaises(OmadaError) as cm:
                client.openapi_api(endpoint, "PATCH", {"name": "Blocked-Preview"})
            self.assertIn("dry run", str(cm.exception))
            self.assertEqual(_port(ctrl)["name"], before)
            self.assertEqual(ctrl.openapi_token_requests, 0)

            with (
                client.write_scope(expected_scope=("https://other:8043", None, "wrong-site")),
                self.assertRaises(OmadaError) as cm_scope,
            ):
                client.openapi_api(endpoint, "PATCH", {"name": "Blocked-Scope"})
            self.assertIn("confirmed preview", str(cm_scope.exception))
            self.assertEqual(_port(ctrl)["name"], before)

            with client.scoped_cache():
                client.authenticate()
                assert client._cache is not None
                client._cache[(client.controller_id or "", "dummy")] = {"errorCode": 0}
                client._negative_cache[(client.controller_id or "", "bad")] = (0.0, {"errorCode": -1600})
                res = client.openapi_api(endpoint, "PATCH", {"name": "Cache-Cleared"})
                self.assertEqual(res.get("errorCode"), 0)
                self.assertEqual(client._cache, {})
                self.assertEqual(client._negative_cache, {})
                self.assertEqual(_port(ctrl)["name"], "Cache-Cleared")

    def test_redact_secrets_masks_openapi_credential_and_token_fields(self):
        redacted = redact_secrets({
            "client_id": "oa-client",
            "client_secret": "oa-secret",
            "clientSecret": "oa-secret-2",
            "accessToken": "oa-tok-001",
            "refreshToken": "RT-001",
            "apiKey": "AK-1234",
            "api_key": "AK-5678",
            "openapi_api_key": "AK-9999",
            "openapi_client_secret": "oa-secret-3",
        })
        self.assertEqual(redacted["client_id"], "oa-client")
        for key in (
            "client_secret",
            "clientSecret",
            "accessToken",
            "refreshToken",
            "apiKey",
            "api_key",
            "openapi_api_key",
            "openapi_client_secret",
        ):
            self.assertEqual(redacted[key], "***REDACTED***", key)

    def test_static_api_key_mode_uses_bearer_without_token_exchange(self):
        with tempfile.TemporaryDirectory() as tmp:
            server, client, ctrl, _ = make_write_env(tmp, openapi_api_key=OA_KEY)
            ctrl.webapi_port_patch_error = -1001
            self.assertEqual(client.openapi_auth_mode(), "api_key")
            applied = unwrap_ok(call_confirmed(server, "update_switch_port", ARGS))
            self.assertEqual(applied["after"]["name"], "Lab-Cam")
            self.assertEqual(ctrl.openapi_token_requests, 0)
            patches = [r for r in ctrl.requests if r["method"] == "PATCH"]
            self.assertEqual(len(patches), 1)
            self.assertEqual(patches[0]["headers"]["Authorization"], f"Bearer {OA_KEY}")

        with tempfile.TemporaryDirectory() as tmp:
            server, client, ctrl, _ = make_write_env(tmp, openapi_api_key="AK-wrong")
            resp = call_confirmed(server, "update_switch_port", ARGS)
            self.assertTrue(resp["result"]["isError"])
            self.assertIn("-44211", resp["result"]["content"][0]["text"])
            self.assertEqual(ctrl.openapi_token_requests, 0)

    def test_config_masks_openapi_api_key_and_doctor_verifies_api_key(self):
        with tempfile.TemporaryDirectory() as tmp:
            envf = Path(tmp) / "empty.env"
            envf.write_text("", encoding="utf-8")
            cfg = load_config(environ={
                "OMADA_BASE_URL": "https://c:8043",
                "OMADA_USERNAME": "u",
                "OMADA_PASSWORD": "p",
                "OMADA_VERIFY_SSL": "false",
                "OMADA_ENV_FILE": str(envf),
                "OMADA_OPENAPI_API_KEY": OA_KEY,
            })
            self.assertNotIn(OA_KEY, repr(cfg))
            self.assertNotIn(OA_KEY, str(cfg.masked()))
            self.assertEqual(cfg.masked()["openapi_api_key"], f"set ({len(OA_KEY)} chars)")

            _server, client, ctrl, _ = make_write_env(tmp, openapi_api_key=OA_KEY)
            buf = io.StringIO()
            rc = run_doctor(
                config_factory=lambda: client.config,
                client_factory=lambda _c: client,
                stream=buf,
                json_output=True,
            )
            self.assertEqual(rc, 0)
            doc = json.loads(buf.getvalue())
            oa = [p for p in doc["phases"] if p["name"] == "openapi"]
            self.assertEqual(len(oa), 1)
            self.assertEqual(oa[0]["status"], "PASS")
            self.assertIn("static API key", oa[0]["detail"])
            self.assertEqual(ctrl.openapi_token_requests, 0)

            _s2, bad_client, _c2, _ = make_write_env(tmp, openapi_api_key="AK-bad")
            warn_buf = io.StringIO()
            rc_bad = run_doctor(
                config_factory=lambda: bad_client.config,
                client_factory=lambda _c: bad_client,
                stream=warn_buf,
                json_output=True,
            )
            self.assertEqual(rc_bad, 0)
            bad_oa = [p for p in json.loads(warn_buf.getvalue())["phases"] if p["name"] == "openapi"]
            self.assertEqual(bad_oa[0]["status"], "WARN")
            self.assertIn("-44211", bad_oa[0]["detail"])

    def test_invalid_access_token_44113_triggers_refresh_and_7132_retries_get_only(self):
        with tempfile.TemporaryDirectory() as tmp:
            server, client, ctrl, sleeps = make_write_env(tmp, openapi=OA)
            unwrap_ok(call_confirmed(server, "update_switch_port", ARGS))
            self.assertEqual(ctrl.openapi_token_requests, 1)
            ctrl.openapi_token = "invalidated-by-controller"
            ctrl.openapi_invalid_token_error = -44113
            unwrap_ok(call_confirmed(server, "update_switch_port", {**ARGS, "name": "Refreshed-44113"}))
            self.assertEqual(ctrl.openapi_token_requests, 2)
            self.assertEqual(_port(ctrl)["name"], "Refreshed-44113")

            # -7132 rate-limit retries GET once after backoff, never blind-retries PATCH.
            sleeps.clear()
            ctrl.openapi_rate_limit_once.add(("GET", "sites"))
            res = client.openapi_api_result("sites?page=1&pageSize=10", method="GET")
            self.assertEqual(len(res["data"]), 1)
            self.assertEqual(sleeps, [0.8])

            sleeps.clear()
            ctrl.openapi_rate_limit_once.add(
                ("PATCH", "sites/mocksite0000000000000001/switches/AA-BB-CC-00-00-02/ports/4")
            )
            resp = call_confirmed(server, "update_switch_port", {**ARGS, "name": "Rate-Limited"})
            self.assertTrue(resp["result"]["isError"])
            self.assertIn("-7132", resp["result"]["content"][0]["text"])
            self.assertEqual(sleeps, [])

    def test_official_6_4_error_catalog_codes_explained(self):
        for code in (-7132, -44111, -44113, -44114, -44118, -44211, -44212):
            info = explain_error_code(code)
            self.assertTrue(info["known"], f"missing catalog entry for {code}")
            self.assertTrue(info["fix"])

    def test_switch_port_6_4_schema_fields_bandctrl_and_vlan_override(self):
        base = {
            "name": "Port 4",
            "profileId": "prof-all",
            "profileOverrideEnable": True,
            "profileVlanOverrideEnable": False,
            "bandWidthCtrlType": 1,
            "bandCtrl": {"ingressEnable": True, "ingressLimit": 10000},
            "stormCtrl": {"broadcastEnable": True, "broadcastLimit": 500},
            "poe": 1,
            "operation": "switching",
        }
        patch = _build_switch_port_patch(
            base,
            native_network_id="",
            tagged_network_ids=["net-vlan20"],
        )
        self.assertTrue(patch["profileVlanOverrideEnable"])
        self.assertEqual(patch["nativeNetworkId"], "none")
        self.assertEqual(patch["bandCtrl"], base["bandCtrl"])
        self.assertNotIn("stormCtrl", patch)

        patch_storm = _build_switch_port_patch({**base, "bandWidthCtrlType": 2})
        self.assertEqual(patch_storm["stormCtrl"], base["stormCtrl"])
        self.assertNotIn("bandCtrl", patch_storm)

        # Documented 6.4.0 override fields (e.g. poe, spanningTreeEnable) should not emit false warnings.
        with tempfile.TemporaryDirectory() as tmp:
            server, _client, ctrl, _ = make_write_env(tmp, openapi_api_key=OA_KEY)
            applied = unwrap_ok(call_confirmed(server, "update_switch_port", {
                "deviceMac": "sw-access",
                "port": 4,
                "profileOverrideEnable": True,
                "poeEnabled": False,
                "spanningTreeEnable": True,
            }))
            self.assertFalse(any("outside the documented" in w for w in applied.get("warnings", [])))
            self.assertEqual(_port(ctrl)["poe"], 0)

    def test_update_ap_radio_uses_openapi_route_when_configured(self):
        with tempfile.TemporaryDirectory() as tmp:
            server, _client, ctrl, _ = make_write_env(tmp, openapi_api_key=OA_KEY)
            ap_args = {"deviceMac": "ap-living", "band": "5g", "channel": 44, "channelWidth": "80MHz"}
            applied = unwrap_ok(call_confirmed(server, "update_ap_radio", ap_args))
            self.assertEqual(applied["after"]["channelWidth"], "80MHz")
            patches = [r for r in ctrl.requests if r["method"] == "PATCH" and "/aps/" in r["path"]]
            self.assertEqual(len(patches), 1)
            self.assertIn("/openapi/v1/", patches[0]["path"])
            self.assertTrue(patches[0]["path"].endswith("/radio-config"))
            self.assertEqual(patches[0]["headers"]["Authorization"], f"Bearer {OA_KEY}")
            puts = [r for r in ctrl.requests if r["method"] == "PUT" and "/eaps/" in r["path"]]
            self.assertEqual(puts, [])


if __name__ == "__main__":
    unittest.main()
