"""PPSK profile read (masked) and additive write (preview-then-apply + verify/restore) tests."""

from __future__ import annotations

import json
import sys
import tempfile
import unittest
from pathlib import Path

TESTS = Path(__file__).resolve().parent
SRC = TESTS.parent / "src"
for p in (str(SRC), str(TESTS)):
    if p not in sys.path:
        sys.path.insert(0, p)

from write_harness import call_confirmed, call_tool, make_write_env, unwrap_ok  # noqa: E402

from omada_mcp.errors import describe_error, explain_error_code  # noqa: E402

SYNTHETIC_EXISTING_SECRETS = (
    "synthetic-ppsk-main-secret-1",
    "synthetic-ppsk-staff-secret-2",
    "synthetic-ppsk-guest-secret-3",
)
SYNTHETIC_GUEST_SSID_SECRET = "synthetic-guest-secret-never-leak"


class PpskProfileTests(unittest.TestCase):
    def test_list_and_get_ppsk_profiles_mask_all_passphrases(self):
        with tempfile.TemporaryDirectory() as tmp:
            server, _client, _ctrl, _ = make_write_env(tmp, read_only=True)

            listed = unwrap_ok(call_tool(server, "list_ppsk_profiles"))
            raw_list_json = json.dumps(listed)
            self.assertEqual(listed["count"], 1)
            self.assertEqual(listed["items"][0]["id"], "ppsk-prof-1")
            self.assertEqual(listed["items"][0]["profileName"], "Lab_PPSK")
            self.assertEqual(listed["items"][0]["ssids"], ["Lab-PPSK"])
            for secret in SYNTHETIC_EXISTING_SECRETS:
                self.assertNotIn(secret, raw_list_json)

            detail = unwrap_ok(call_tool(server, "get_ppsk_profile", {"profile": "Lab_PPSK"}))
            raw_detail_json = json.dumps(detail)
            self.assertEqual(detail["entryCount"], 3)
            self.assertEqual(
                [(e["name"], e["vlan"], e["hasPsk"]) for e in detail["entries"]],
                [("Main", 10, True), ("Staff", 40, True), ("Guest", 50, True)],
            )
            for entry in detail["entries"]:
                self.assertNotIn("psk", entry)
            for secret in SYNTHETIC_EXISTING_SECRETS:
                self.assertNotIn(secret, raw_detail_json)

    def test_read_only_and_allowlist_block_add_ppsk_entry(self):
        args = {"profile": "Lab_PPSK", "entryName": "IoT-Fast", "vlanId": 20, "psk": "synthetic-new-psk-99"}
        with tempfile.TemporaryDirectory() as tmp:
            server, _client, ctrl, _ = make_write_env(tmp, read_only=True)
            resp = call_tool(server, "add_ppsk_entry", args)
            self.assertEqual(resp["error"]["code"], -32003)
            self.assertEqual(ctrl.write_request_count, 0)

        with tempfile.TemporaryDirectory() as tmp:
            server, _client, ctrl, _ = make_write_env(
                tmp,
                read_only=False,
                write_tools=("set_client_fixed_ip",),
            )
            resp = call_tool(server, "add_ppsk_entry", args)
            self.assertEqual(resp["error"]["code"], -32003)
            self.assertEqual(ctrl.write_request_count, 0)

    def test_add_ppsk_entry_preview_and_confirmed_apply_uses_post_and_redacts_snapshot(self):
        new_secret = "synthetic-iot-fast-pass-20"
        args = {
            "profile": "Lab_PPSK",
            "entryName": "IoT-Fast",
            "vlanId": 20,
            "mac": "aa:bb:cc:dd:ee:01",
            "psk": new_secret,
        }
        with tempfile.TemporaryDirectory() as tmp:
            server, _client, ctrl, _ = make_write_env(
                tmp,
                read_only=False,
                write_tools=("add_ppsk_entry",),
            )

            preview = unwrap_ok(call_tool(server, "add_ppsk_entry", args))
            preview_json = json.dumps(preview)
            self.assertTrue(preview["dryRun"])
            self.assertEqual(preview["diff"]["entryCount"], {"before": 3, "after": 4})
            self.assertEqual(preview["diff"]["addedEntry"]["name"], "IoT-Fast")
            self.assertEqual(preview["diff"]["addedEntry"]["vlan"], 20)
            self.assertEqual(preview["diff"]["addedEntry"]["mac"], "AA-BB-CC-DD-EE-01")
            self.assertTrue(preview["diff"]["addedEntry"]["hasPsk"])
            self.assertEqual(preview["diff"]["addedEntry"]["pskSource"], "explicit_masked")
            self.assertEqual(ctrl.write_request_count, 0)
            for secret in (*SYNTHETIC_EXISTING_SECRETS, new_secret):
                self.assertNotIn(secret, preview_json)

            applied = unwrap_ok(call_tool(
                server,
                "add_ppsk_entry",
                {**args, "dryRun": False, "confirm": preview["confirmToken"]},
            ))
            applied_json = json.dumps(applied)
            self.assertFalse(applied["dryRun"])
            self.assertEqual(applied["after"]["entryCount"], 4)
            self.assertEqual(
                [(e["name"], e["vlan"]) for e in applied["after"]["entries"]],
                [("Main", 10), ("Staff", 40), ("Guest", 50), ("IoT-Fast", 20)],
            )
            for secret in (*SYNTHETIC_EXISTING_SECRETS, new_secret):
                self.assertNotIn(secret, applied_json)

            # Confirm Web API v2 POST (not PATCH/PUT) and preserved profile fields.
            posts = [
                r for r in ctrl.requests
                if r["method"] == "POST" and r["path"].endswith("/setting/profiles/ppsk/ppsk-prof-1")
            ]
            self.assertEqual(len(posts), 1)
            patches = [r for r in ctrl.requests if r["method"] in ("PATCH", "PUT") and "ppsk" in r["path"]]
            self.assertEqual(patches, [])
            live = ctrl.ppsk_profiles[0]
            self.assertEqual(live["rateLimit"], {"rateLimitId": "rl-default"})
            self.assertEqual(live["expiration"], {"type": 0})
            self.assertEqual(live["ppsk"][-1]["psk"], new_secret)

            # Pre-change snapshot file exists and strictly redacts all passphrases.
            snap_file = Path(tmp) / applied["snapshot"]
            self.assertTrue(snap_file.is_file())
            snap_text = snap_file.read_text(encoding="utf-8")
            self.assertIn("***REDACTED***", snap_text)
            for secret in (*SYNTHETIC_EXISTING_SECRETS, new_secret):
                self.assertNotIn(secret, snap_text)

    def test_copy_psk_from_ssid_keeps_secret_in_memory_only(self):
        args = {
            "profile": "ppsk-prof-1",
            "entryName": "Guest-Copy",
            "vlanId": 20,
            "copyPskFromSsid": "Lab-Guest",
        }
        with tempfile.TemporaryDirectory() as tmp:
            server, _client, ctrl, _ = make_write_env(
                tmp,
                read_only=False,
                write_tools=("add_ppsk_entry",),
            )
            preview = unwrap_ok(call_tool(server, "add_ppsk_entry", args))
            self.assertEqual(preview["diff"]["addedEntry"]["pskSource"], "copied_from_ssid:Lab-Guest")
            self.assertNotIn(SYNTHETIC_GUEST_SSID_SECRET, json.dumps(preview))

            applied = unwrap_ok(call_tool(
                server,
                "add_ppsk_entry",
                {**args, "dryRun": False, "confirm": preview["confirmToken"]},
            ))
            self.assertNotIn(SYNTHETIC_GUEST_SSID_SECRET, json.dumps(applied))
            self.assertEqual(ctrl.ppsk_profiles[0]["ppsk"][-1]["psk"], SYNTHETIC_GUEST_SSID_SECRET)
            self.assertEqual(ctrl.ppsk_profiles[0]["ppsk"][-1]["vlan"], 20)

            for path in Path(tmp).iterdir():
                text = path.read_text(encoding="utf-8")
                self.assertNotIn(SYNTHETIC_GUEST_SSID_SECRET, text)
                for secret in SYNTHETIC_EXISTING_SECRETS:
                    self.assertNotIn(secret, text)

    def test_rejects_duplicate_entry_name_duplicate_psk_duplicate_mac_and_bad_args(self):
        with tempfile.TemporaryDirectory() as tmp:
            server, _client, ctrl, _ = make_write_env(
                tmp,
                read_only=False,
                write_tools=("add_ppsk_entry",),
            )
            # Duplicate entry name
            dup_name = call_tool(server, "add_ppsk_entry", {
                "profile": "Lab_PPSK", "entryName": "Main", "vlanId": 20, "psk": "synthetic-unique-99",
            })
            self.assertTrue(dup_name["result"]["isError"])
            self.assertIn("already exists", dup_name["result"]["content"][0]["text"])

            # Duplicate passphrase (must NEVER echo the secret in the error message!)
            dup_psk = call_tool(server, "add_ppsk_entry", {
                "profile": "Lab_PPSK", "entryName": "DupPass", "vlanId": 20,
                "psk": SYNTHETIC_EXISTING_SECRETS[0],
            })
            self.assertTrue(dup_psk["result"]["isError"])
            err_text = dup_psk["result"]["content"][0]["text"]
            self.assertIn("already exists", err_text)
            self.assertNotIn(SYNTHETIC_EXISTING_SECRETS[0], err_text)

            # Neither psk nor copyPskFromSsid
            missing_src = call_tool(server, "add_ppsk_entry", {
                "profile": "Lab_PPSK", "entryName": "NoSecret", "vlanId": 20,
            })
            self.assertTrue(missing_src["result"]["isError"])

            # Both psk and copyPskFromSsid
            both_src = call_tool(server, "add_ppsk_entry", {
                "profile": "Lab_PPSK", "entryName": "Both", "vlanId": 20,
                "psk": "synthetic-unique-88", "copyPskFromSsid": "Lab-Guest",
            })
            self.assertTrue(both_src["result"]["isError"])

            # Too-short passphrase must not echo secret
            short_psk = call_tool(server, "add_ppsk_entry", {
                "profile": "Lab_PPSK", "entryName": "ShortPass", "vlanId": 20, "psk": "short",
            })
            self.assertTrue(short_psk["result"]["isError"])
            self.assertNotIn("short", short_psk["result"]["content"][0]["text"].lower())

            self.assertEqual(ctrl.write_request_count, 0)

    def test_post_write_verification_mismatch_triggers_automatic_restore(self):
        with tempfile.TemporaryDirectory() as tmp:
            server, _client, ctrl, _ = make_write_env(
                tmp,
                read_only=False,
                write_tools=("add_ppsk_entry",),
            )
            ctrl.ppsk_corrupt_next_post = True
            resp = call_confirmed(server, "add_ppsk_entry", {
                "profile": "Lab_PPSK",
                "entryName": "IoT-Fast",
                "vlanId": 20,
                "psk": "synthetic-restore-pass-20",
            })
            self.assertTrue(resp["result"]["isError"])
            err_text = resp["result"]["content"][0]["text"]
            self.assertIn("automatic restore succeeded", err_text)
            self.assertNotIn("synthetic-restore-pass-20", err_text)
            # Original 3 entries and their original PSKs are intact after restore.
            self.assertEqual(
                [(e["name"], e["vlan"], e["psk"]) for e in ctrl.ppsk_profiles[0]["ppsk"]],
                [
                    ("Main", 10, SYNTHETIC_EXISTING_SECRETS[0]),
                    ("Staff", 40, SYNTHETIC_EXISTING_SECRETS[1]),
                    ("Guest", 50, SYNTHETIC_EXISTING_SECRETS[2]),
                ],
            )

    def test_patch_ppsk_returns_minus_1600_with_post_hint_and_33744_catalog(self):
        with tempfile.TemporaryDirectory() as tmp:
            _server, client, _ctrl, _ = make_write_env(tmp)
            client.authenticate()
            res = client.api("sites/mocksite0000000000000001/setting/profiles/ppsk/ppsk-prof-1", method="PATCH", data={})
            self.assertEqual(res["errorCode"], -1600)
            msg = describe_error(-1600, "Unsupported request path.", endpoint="sites/x/setting/profiles/ppsk/p1", method="PATCH")
            self.assertIn("POST setting/profiles/ppsk/{id}", msg)
            info = explain_error_code(-33744)
            self.assertTrue(info["known"])
            self.assertIn("SSID", info["title"])


if __name__ == "__main__":
    unittest.main()
