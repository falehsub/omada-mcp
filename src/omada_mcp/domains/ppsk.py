"""Read and write domain module for PPSK (Private Pre-Shared Key) profiles.

Omada 6.4.0.53 Web API v2 contract (verified from live controller UI bundles
``/js/com-BVLHgZ3m.js``, ``/js/ppsk-DWiK9_nP.js``, ``/js/ppsk-add-modal-C8fKh5uN.js``):

- List profiles:   ``GET    sites/{siteId}/setting/profiles/ppsk``
- Profile detail:  ``GET    sites/{siteId}/setting/profiles/ppsk/{ppskProfileId}``
- Modify profile:  ``POST   sites/{siteId}/setting/profiles/ppsk/{ppskProfileId}``
  (``PATCH`` and ``PUT`` return ``-1600 Unsupported request path.``)
- Delete profile:  ``DELETE sites/{siteId}/setting/profiles/ppsk/{ppskProfileId}``

Security invariant: passphrases (``psk`` / ``securityKey``) are never returned in
tool outputs, previews, logs, exception messages, or persisted snapshots.
"""

from __future__ import annotations

import copy
from collections.abc import Mapping, Sequence
from typing import Any

from ..client import OmadaClient, OmadaError, SiteInfo
from ._tool_model import _site, as_int_or_none
from ._write_common import (
    _committed_result,
    _dry_run_result,
    _normalize_mac,
    _require_confirm,
    _resolve_by_id_or_name,
    _validate_vlan_id,
)
from ._write_fetchers import (
    _fetch_ssids,
    _fetch_wlan_groups,
    _omada_mac,
)

_MAX_PPSK_ENTRIES = 1024

_PPSK_ENTRY_SCHEMA: dict[str, Any] = {
    "type": "object",
    "properties": {
        "name": {"type": "string"},
        "vlan": {"type": ["integer", "null"]},
        "mac": {"type": ["string", "null"]},
        "hasPsk": {"type": "boolean"},
    },
    "required": ["name", "hasPsk"],
}

_PPSK_PROFILE_SUMMARY_SCHEMA: dict[str, Any] = {
    "type": "object",
    "properties": {
        "id": {"type": "string"},
        "profileName": {"type": "string"},
        "type": {"type": ["integer", "null"]},
        "ssids": {"type": "array", "items": {"type": "string"}},
        "entryCount": {"type": ["integer", "null"]},
        "expirationType": {"type": ["integer", "null"]},
        "hasRateLimit": {"type": "boolean"},
    },
    "required": ["id", "profileName", "ssids", "hasRateLimit"],
}

_PPSK_PROFILE_DETAIL_SCHEMA: dict[str, Any] = {
    "type": "object",
    "properties": {
        **_PPSK_PROFILE_SUMMARY_SCHEMA["properties"],
        "entries": {"type": "array", "items": _PPSK_ENTRY_SCHEMA},
    },
    "required": ["id", "profileName", "ssids", "entryCount", "hasRateLimit", "entries"],
}


def _extract_rows(result: Any) -> list[dict[str, Any]]:
    if isinstance(result, list):
        return [dict(row) for row in result if isinstance(row, Mapping)]
    if isinstance(result, Mapping):
        data = result.get("data")
        if isinstance(data, list):
            return [dict(row) for row in data if isinstance(row, Mapping)]
    return []


def _fetch_ppsk_profiles(client: OmadaClient, site: SiteInfo) -> list[dict[str, Any]]:
    """Fetch PPSK profile summaries via Web API v2 ``GET setting/profiles/ppsk``."""
    base = f"sites/{site.site_id}/setting/profiles/ppsk"
    try:
        raw = client.api_result(base)
        rows = _extract_rows(raw)
        if rows or raw is not None:
            return rows
    except OmadaError as exc:
        if exc.code not in (-1001, -1600):
            raise
    return _extract_rows(client.api_result(f"{base}?type=0"))


def _fetch_ppsk_profile_detail(
    client: OmadaClient, site: SiteInfo, profile_id: str,
) -> dict[str, Any]:
    raw = client.api_result(f"sites/{site.site_id}/setting/profiles/ppsk/{profile_id}")
    if not isinstance(raw, Mapping):
        raise OmadaError(f"failed to read PPSK profile detail for {profile_id!r}")
    return dict(raw)


def _resolve_ppsk_profile(
    profiles: Sequence[Mapping[str, Any]], selector: str,
) -> dict[str, Any]:
    needle = str(selector or "").strip()
    if not needle:
        raise OmadaError("profile ID or name must be non-empty")
    for row in profiles:
        if str(row.get("id") or "") == needle:
            return dict(row)
    matches = [
        dict(row)
        for row in profiles
        if str(row.get("profileName") or "").strip().lower() == needle.lower()
    ]
    if len(matches) == 1:
        return matches[0]
    if len(matches) > 1:
        ids = ", ".join(str(m.get("id") or "") for m in matches)
        raise OmadaError(
            f"multiple PPSK profiles match {needle!r} ({ids}); specify the profile ID",
        )
    available = ", ".join(
        f"{p.get('profileName') or '?'} ({p.get('id') or '?'})" for p in profiles
    ) or "none"
    raise OmadaError(
        f"no PPSK profile matches {needle!r}",
        hint=f"available PPSK profiles: {available}",
    )


def _project_ppsk_entry(entry: Mapping[str, Any]) -> dict[str, Any]:
    """Whitelisted PPSK entry projection: never exposes ``psk``."""
    raw_mac = str(entry.get("mac") or "").strip()
    return {
        "name": str(entry.get("name") or ""),
        "vlan": as_int_or_none(entry.get("vlan")),
        "mac": raw_mac.upper() if raw_mac else None,
        "hasPsk": bool(entry.get("psk")),
    }


def _project_ppsk_profile(
    summary: Mapping[str, Any],
    detail: Mapping[str, Any] | None = None,
    *,
    include_entries: bool = False,
) -> dict[str, Any]:
    """Whitelisted PPSK profile projection: never exposes any passphrase."""
    src_detail = detail or {}
    raw_ssids = src_detail.get("ssid") if src_detail.get("ssid") is not None else summary.get("ssid")
    ssids = [str(s) for s in raw_ssids if s] if isinstance(raw_ssids, list) else []
    exp = src_detail.get("expiration") if isinstance(src_detail.get("expiration"), Mapping) else summary.get("expiration")
    rl = src_detail.get("rateLimit") if isinstance(src_detail.get("rateLimit"), Mapping) else summary.get("rateLimit")
    has_rate_limit = bool(
        isinstance(rl, Mapping)
        and (rl.get("rateLimitId") or rl.get("downLimitEnable") or rl.get("upLimitEnable"))
    )
    raw_entries = src_detail.get("ppsk") if isinstance(src_detail.get("ppsk"), list) else (
        summary.get("ppsk") if isinstance(summary.get("ppsk"), list) else None
    )
    entry_count = len(raw_entries) if raw_entries is not None else None
    profile_type = (
        src_detail.get("type") if src_detail.get("type") is not None else summary.get("type")
    )
    out: dict[str, Any] = {
        "id": str(summary.get("id") or src_detail.get("id") or ""),
        "profileName": str(src_detail.get("profileName") or summary.get("profileName") or ""),
        "type": as_int_or_none(profile_type),
        "ssids": ssids,
        "entryCount": entry_count,
        "expirationType": as_int_or_none(exp.get("type")) if isinstance(exp, Mapping) else None,
        "hasRateLimit": has_rate_limit,
    }
    if include_entries:
        entries = [
            _project_ppsk_entry(e)
            for e in (raw_entries or [])
            if isinstance(e, Mapping)
        ]
        out["entryCount"] = len(entries)
        out["entries"] = entries
    return out


def _list_ppsk_profiles(client: OmadaClient) -> list[dict[str, Any]]:
    """List PPSK profiles on the active site with passphrases strictly omitted."""
    site = _site(client)
    rows = _fetch_ppsk_profiles(client, site)
    return [_project_ppsk_profile(row, include_entries=False) for row in rows]


def _get_ppsk_profile(client: OmadaClient, profile: str) -> dict[str, Any]:
    """Return one PPSK profile and its masked entries (never returns passphrases)."""
    site = _site(client)
    profiles = _fetch_ppsk_profiles(client, site)
    summary = _resolve_ppsk_profile(profiles, profile)
    profile_id = str(summary.get("id") or "")
    detail = _fetch_ppsk_profile_detail(client, site, profile_id)
    return _project_ppsk_profile(summary, detail, include_entries=True)


def _validate_entry_name(raw: str) -> str:
    if not isinstance(raw, str):
        raise OmadaError("entryName must be a string")
    stripped = raw.strip()
    if not stripped or stripped != raw:
        raise OmadaError("entryName must be non-empty without leading or trailing spaces")
    if len(stripped) > 64:
        raise OmadaError("entryName must be 1 to 64 characters")
    return stripped


def _validate_psk_secret(secret: str) -> str:
    """Validate WPA/PPSK passphrase rules without ever echoing the secret."""
    if not (8 <= len(secret) <= 63) or any(not (0x20 <= ord(ch) <= 0x7E) for ch in secret):
        raise OmadaError(
            "PPSK passphrase must be 8 to 63 printable ASCII characters",
            hint="provide a valid WPA-PSK passphrase (8..63 printable ASCII characters)",
        )
    return secret


def _copy_psk_from_ssid(
    client: OmadaClient,
    site: SiteInfo,
    ssid_selector: str,
    wlan_group: str | None = None,
) -> tuple[str, str]:
    """Read an SSID's WPA-PSK securityKey in memory only. Never logs or returns it to callers."""
    needle = str(ssid_selector or "").strip()
    if not needle:
        raise OmadaError("copyPskFromSsid must be a non-empty SSID name or ID")
    groups = _fetch_wlan_groups(client, site)
    if not groups:
        raise OmadaError("site has no WLAN groups to read copyPskFromSsid from")
    if wlan_group is not None and str(wlan_group).strip():
        target_groups = [_resolve_by_id_or_name(groups, str(wlan_group), label="WLAN group")]
    else:
        target_groups = [dict(g) for g in groups]

    matches: list[tuple[str, dict[str, Any]]] = []
    for grp in target_groups:
        gid = str(grp.get("id") or "")
        gname = str(grp.get("name") or gid)
        if not gid:
            continue
        for row in _fetch_ssids(client, site, gid):
            if str(row.get("id") or "") == needle or str(row.get("name") or "").strip().lower() == needle.lower():
                matches.append((gname, row))

    if not matches:
        raise OmadaError(
            f"no SSID matches copyPskFromSsid={needle!r}",
            hint="call list_wlans to inspect available SSID names and WLAN groups",
        )
    if len(matches) > 1:
        gnames = ", ".join(g for g, _ in matches)
        raise OmadaError(
            f"SSID {needle!r} exists in multiple WLAN groups ({gnames}); specify wlanGroup",
        )
    _gname, ssid_row = matches[0]
    ssid_name = str(ssid_row.get("name") or needle)
    psk_setting = ssid_row.get("pskSetting")
    raw_key = (
        psk_setting.get("securityKey")
        if isinstance(psk_setting, Mapping) and psk_setting.get("securityKey")
        else ssid_row.get("securityKey")
    )
    if not isinstance(raw_key, str) or not raw_key:
        raise OmadaError(
            f"SSID {ssid_name!r} does not have a readable WPA-PSK securityKey",
            hint="choose a WPA-Personal SSID with a pre-shared key or supply psk explicitly",
        )
    return _validate_psk_secret(raw_key), ssid_name


def _build_ppsk_modify_body(
    summary: Mapping[str, Any],
    detail: Mapping[str, Any],
    entries: Sequence[Mapping[str, Any]],
) -> dict[str, Any]:
    """Construct the Web API v2 ``POST setting/profiles/ppsk/{id}`` body preserving profile fields."""
    body: dict[str, Any] = {
        "profileName": str(detail.get("profileName") or summary.get("profileName") or ""),
        "ppsk": [copy.deepcopy(dict(e)) for e in entries],
    }
    profile_type = detail.get("type") if detail.get("type") is not None else summary.get("type")
    if profile_type is not None:
        body["type"] = profile_type
    rate_limit = detail.get("rateLimit") if detail.get("rateLimit") is not None else summary.get("rateLimit")
    if isinstance(rate_limit, Mapping):
        body["rateLimit"] = copy.deepcopy(dict(rate_limit))
    expiration = detail.get("expiration") if detail.get("expiration") is not None else summary.get("expiration")
    if isinstance(expiration, Mapping):
        body["expiration"] = copy.deepcopy(dict(expiration))
    resource = detail.get("resource") if detail.get("resource") is not None else summary.get("resource")
    if resource is not None:
        body["resource"] = resource
    return body


def _entry_identity(entry: Mapping[str, Any]) -> tuple[str, int | None, str | None]:
    raw_mac = str(entry.get("mac") or "").strip().upper() or None
    return (str(entry.get("name") or ""), as_int_or_none(entry.get("vlan")), raw_mac)


def add_ppsk_entry(
    client: OmadaClient,
    profile: str,
    entryName: str,
    vlanId: int | None = None,
    mac: str | None = None,
    psk: str | None = None,
    copyPskFromSsid: str | None = None,
    wlanGroup: str | None = None,
    dryRun: bool = True,
    confirm: str | None = None,
) -> dict[str, Any]:
    """Additively append one entry to an existing PPSK profile with masked preview and verify/restore."""
    entry_name = _validate_entry_name(entryName)
    vlan = _validate_vlan_id(vlanId) if vlanId is not None else None
    norm_mac = _omada_mac(str(mac)) if mac is not None and str(mac).strip() else None

    has_psk = psk is not None and str(psk) != ""
    has_copy = copyPskFromSsid is not None and str(copyPskFromSsid).strip() != ""
    if has_psk == has_copy:
        raise OmadaError(
            "provide exactly one of 'psk' or 'copyPskFromSsid'",
            hint="pass copyPskFromSsid='<ssid>' to copy an SSID passphrase in memory, or pass psk explicitly",
        )

    site = _site(client)
    profiles = _fetch_ppsk_profiles(client, site)
    summary = _resolve_ppsk_profile(profiles, profile)
    profile_id = str(summary.get("id") or "")
    if not profile_id:
        raise OmadaError("resolved PPSK profile has no ID")

    target_id = f"{profile_id}:{entry_name}"
    _require_confirm("add_ppsk_entry", target_id, dryRun, confirm)

    detail = _fetch_ppsk_profile_detail(client, site, profile_id)
    existing_raw = [dict(e) for e in (detail.get("ppsk") or []) if isinstance(e, Mapping)]
    if len(existing_raw) >= _MAX_PPSK_ENTRIES:
        raise OmadaError(
            f"PPSK profile {summary.get('profileName') or profile_id!r} already has "
            f"{len(existing_raw)} entries (max {_MAX_PPSK_ENTRIES})",
        )

    if any(str(e.get("name") or "").strip().lower() == entry_name.lower() for e in existing_raw):
        raise OmadaError(
            f"PPSK entry {entry_name!r} already exists in profile "
            f"{detail.get('profileName') or summary.get('profileName') or profile_id!r}",
            hint="add_ppsk_entry is additive-only and refuses to overwrite existing entries",
        )
    if norm_mac is not None:
        norm_cmp = _normalize_mac(norm_mac)
        if any(_normalize_mac(str(e.get("mac") or "")) == norm_cmp for e in existing_raw if e.get("mac")):
            raise OmadaError(
                f"MAC address {norm_mac} is already bound to another entry in this PPSK profile",
            )

    if has_copy:
        secret_psk, copied_ssid = _copy_psk_from_ssid(client, site, str(copyPskFromSsid), wlanGroup)
        psk_source = f"copied_from_ssid:{copied_ssid}"
    else:
        secret_psk = _validate_psk_secret(str(psk))
        psk_source = "explicit_masked"

    if any(str(e.get("psk") or "") == secret_psk for e in existing_raw):
        raise OmadaError(
            "passphrase already exists in another entry of this PPSK profile",
            hint="Omada requires every PPSK entry in a profile to use a distinct passphrase",
        )

    new_entry: dict[str, Any] = {"name": entry_name, "psk": secret_psk}
    if vlan is not None:
        new_entry["vlan"] = vlan
    if norm_mac is not None:
        new_entry["mac"] = norm_mac

    before_post_body = _build_ppsk_modify_body(summary, detail, existing_raw)
    after_post_body = _build_ppsk_modify_body(summary, detail, [*existing_raw, new_entry])

    before_view = _project_ppsk_profile(summary, detail, include_entries=True)
    before_entries: list[dict[str, Any]] = list(before_view["entries"])
    new_masked = _project_ppsk_entry(new_entry)
    after_view = {
        **before_view,
        "entryCount": len(before_entries) + 1,
        "entries": [*before_entries, new_masked],
    }
    diff = {
        "entryCount": {"before": len(before_entries), "after": len(before_entries) + 1},
        "addedEntry": {**new_masked, "pskSource": psk_source},
        "preservedEntries": [
            {"name": e["name"], "vlan": e["vlan"], "mac": e["mac"]}
            for e in before_entries
        ],
    }
    warnings: list[str] = []
    if before_view["ssids"]:
        warnings.append(
            f"PPSK profile is attached to SSID(s): {', '.join(before_view['ssids'])}; "
            "existing entries are preserved verbatim."
        )

    if dryRun:
        return _dry_run_result(
            tool_name="add_ppsk_entry",
            target_id=target_id,
            before=before_view,
            after=after_view,
            diff=diff,
            warnings=warnings,
            rollback=None,
        )

    endpoint = f"sites/{site.site_id}/setting/profiles/ppsk/{profile_id}"
    expected_prior = [_entry_identity(e) for e in before_entries]
    expected_added = _entry_identity(new_masked)

    def _read_back() -> dict[str, Any]:
        live_detail = _fetch_ppsk_profile_detail(client, site, profile_id)
        return _project_ppsk_profile(summary, live_detail, include_entries=True)

    def _verify(_before: Any, after_now: Any) -> tuple[bool, str | None]:
        if not isinstance(after_now, Mapping):
            return False, "PPSK profile read-back failed"
        live_entries = after_now.get("entries")
        if not isinstance(live_entries, list):
            return False, "PPSK profile read-back did not include entries"
        if len(live_entries) != len(expected_prior) + 1:
            return (
                False,
                f"expected {len(expected_prior) + 1} PPSK entries after write, got {len(live_entries)}",
            )
        live_prior = [_entry_identity(e) for e in live_entries[:len(expected_prior)]]
        if live_prior != expected_prior:
            return False, "existing PPSK entries were altered or reordered during write"
        added_obs = live_entries[-1]
        if _entry_identity(added_obs) != expected_added or not added_obs.get("hasPsk"):
            return False, f"added PPSK entry {entry_name!r} did not match requested fields on read-back"
        return True, None

    try:
        write_res = client.write(
            endpoint,
            method="POST",
            data=after_post_body,
            tool_name="add_ppsk_entry",
            target=target_id,
            before=before_view,
            snapshot_payload=before_post_body,
            read_back=_read_back,
            verify_fn=_verify,
            fields_changed=["ppsk"],
        )
    except OmadaError as exc:
        if "write verification failed" in str(exc):
            restore_note = "automatic restore attempted"
            try:
                client.api_result(endpoint, method="POST", data=before_post_body, use_cache=False)
                restored_view = _read_back()
                restored_ids = [_entry_identity(e) for e in restored_view.get("entries") or []]
                if restored_ids == expected_prior:
                    restore_note = "automatic restore succeeded and verified pre-change entries"
                else:
                    restore_note = "automatic restore ran but post-restore entries did not match pre-change state"
            except OmadaError:
                restore_note = "automatic restore failed; inspect the pre-write snapshot"
            err = OmadaError(
                f"{exc.message}; {restore_note}",
                code=exc.code,
                hint=exc.hint,
                endpoint=endpoint,
            )
            err.write_status = getattr(exc, "write_status", None)
            raise err from None
        raise

    return _committed_result(
        tool_name="add_ppsk_entry",
        target_id=target_id,
        before=write_res["before"],
        after=write_res["after"],
        diff=diff,
        snapshot=write_res["snapshot"],
        warnings=warnings,
        rollback=None,
    )
