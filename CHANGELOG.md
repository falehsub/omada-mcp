# Changelog

All notable changes to this project are documented here. The format follows
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/) and the project uses
[Semantic Versioning](https://semver.org/spec/v2.0.0.html).

## [Unreleased]

## [2.8.0] - 2026-12-21

Masked PPSK (Private Pre-Shared Key) profile management (`list_ppsk_profiles`, `get_ppsk_profile`, `add_ppsk_entry`) verified against the Omada 6.4.0.53 Web API v2 contract (**414 passing tests**, **57 read-only + 81 opt-in write = 138 tools**, zero runtime dependencies).

### Added

- **Masked PPSK profile read tools (`list_ppsk_profiles`, `get_ppsk_profile`):** inspect PPSK profiles and their entries (`name`, `vlan`, `mac`, `hasPsk`) via `GET setting/profiles/ppsk` and `GET setting/profiles/ppsk/{id}` without ever exposing plaintext passphrases.
- **Additive PPSK entry write tool (`add_ppsk_entry`):** gated behind `OMADA_READ_ONLY=false` and `OMADA_WRITE_TOOLS` with dry-run preview (`dryRun=true` default), single-use confirm token, `0600` redacted pre-change snapshot, duplicate name/MAC/PSK rejection, in-memory `copyPskFromSsid` secret copy (never returned or logged), Web API v2 `POST setting/profiles/ppsk/{id}` preserving all existing entries and profile-level fields (`type`, `rateLimit`, `expiration`), and post-write verification with automatic restore on mismatch.
- **PPSK error catalog & `-1600` diagnostics:** added `-33744` (PPSK profile referenced by SSIDs) and a contextual `-1600` hint explaining that Omada 6.x Web API v2 requires `POST` (not `PATCH`/`PUT`) on `setting/profiles/ppsk/{id}`.

## [2.7.0] - 2026-12-18

Official Omada Software Controller **6.4.0** Open API alignment: Static API Key authentication (`OMADA_OPENAPI_API_KEY`), `-44113`/`-7132` & 6.4 error catalog hardening, stall-free 6.4 site discovery and adaptive pacing precision, switch port PATCH 6.4 schema fixes, and Open API routing for `update_ap_radio` (**407 passing tests**, zero runtime dependencies).

### Added

- **Static API Key Mode (`OMADA_OPENAPI_API_KEY`, Omada 6.4+):** supports TP-Link's recommended `Authorization: Bearer AK-...` credential with zero token-exchange calls, masked config output, `redact_secrets()` coverage (`apiKey`, `api_key`, `openapi_api_key`, `refreshToken`), and `--doctor` `openapi` phase verification via read-only `GET /openapi/v1/{omadacId}/sites`.
- **Open API `update_ap_radio` route:** when Open API credentials are configured, `update_ap_radio` writes through `PATCH /openapi/v1/{omadacId}/sites/{siteId}/aps/{mac}/radio-config` filtered to the official 6.4.0 `ApRadioSetting` schema, through the existing preview, confirm, snapshot, audit, and read-back path.
- **Official 6.4.0 Open API error catalog entries:** added `-7132` (rate limit exceeded, with GET-only single backoff retry), `-44111` (invalid grant type), `-44113` (invalid access token), `-44114` (refresh token expired), `-44118` (Authorization Code Mode only), `-44211` (API Key invalid), and `-44212` (API Key expired).

### Fixed

- **Open API invalid-token refresh (`-44113`):** `OmadaClient.openapi_api()` now refreshes and retries once on `-44112` (expired token) and `-44113` (invalid token) instead of `-44111` (invalid grant type).
- **Omada 6.4 site discovery & pacing:** on 6.4+ with Open API configured, `list_sites()` calls `GET /openapi/v1/{omadacId}/sites` directly with zero `-1600` stall; without Open API, `authenticate()` reuses its fetched `users/current` payload and `_adaptive_min_interval` only steps up to `0.25 s` when a `-1600` retry succeeds (proving burst rate-limiting rather than an unsupported endpoint).
- **`update_switch_port` 6.4.0 schema fidelity:** preserves `bandCtrl` (`bandWidthCtrlType=1`) and `stormCtrl` (`bandWidthCtrlType=2`), sets `profileVlanOverrideEnable=true` on custom VLAN overrides, maps empty `nativeNetworkId` to `"none"`, and eliminates false warnings for documented 6.4.0 Open API switch-port fields.

## [2.6.0] - 2026-12-18

Open API client-credentials support so `update_switch_port` works on controllers whose Web API rejects every port PATCH (**399 passing tests**, zero runtime dependencies).

### Added

- **Open API client (`OMADA_OPENAPI_CLIENT_ID` / `OMADA_OPENAPI_CLIENT_SECRET`):** optional Client Mode credentials; tokens are fetched with `grant_type=client_credentials`, cached until 60 s before expiry and refreshed once on `-44112`. Set both or neither; the secret is masked in config output and never logged.
- **`update_switch_port` Open API route:** when credentials are set the write goes to `PATCH /openapi/v1/{omadacId}/sites/{siteId}/switches/{mac}/ports/{n}` through the existing gate, snapshot, audit and read-back path. Verified live on ES220GMP firmware 6.3.2 (six port renames, read-back clean).
- **`--doctor` phase `openapi`:** confirms the credentials issue a token without writing.
- Error catalog entries for `-44106` (client credentials rejected) and `-44112` (token expired).

### Fixed

- **Misleading `-1001` on switch port PATCH:** the message claimed a missing `lanNetworkIpv6Config` field. On `switches/{mac}/ports/{n}` it now explains that the Web API route is rejected on some Omada 6.x builds and points at the Open API credentials.

## [2.5.6] - 2026-12-18

### Fixed

- **Omada Network Application 6.4.0.53 compatibility:** 6.4 removed the global `GET sites` list (`-1600 Unsupported request path`), which broke authentication and every tool. `list_sites` now falls back to `users/current` `privilege.sites` on `-1600`. Verified live against 6.4.0.53 (site `Home` resolved, 6 devices read). Site-scoped endpoints are unaffected.

## [2.5.5] - 2026-11-20

AP radio configured channel widths now override stale telemetry, pinned `freq` handling is hardened with read-back verification, and RF survey resume/description messaging is polished (**386 passing tests**, **55 read-only + 80 opt-in write = 135 tools**, zero runtime dependencies).

### Fixed

- **Configured AP radio width now takes precedence over stale telemetry (`get_ap_radios`):** `collect_ap_radios_data` now uses the configured `radioSetting*.channelWidth` label whenever an explicit width is set and only falls back to live `wp*.bandWidth` telemetry when the configured width is `AUTO` or empty, while also exposing `actualChannelWidth` so callers can inspect any provisioning lag directly.
- **Pinned AP channel frequency hardening (`update_ap_radio`):** Parse string or `"<MHz> MHz"` frequency values from `channelInfo` cleanly, surface `freq` in `before`/`after`/`diff` radio summaries, verify `freq` read-back when the controller echoes `freq`, and warn when `channelInfo` omits a centre frequency for a pinned channel.
- **RF survey polish (`survey_wifi`):** Omit the literal AP MAC from `after.resumeHint` (keeping the generic `wait=True, timeoutSeconds=600` guidance) and clarify in the tool description that `timedOut` reflects the polling window rather than trigger failure.

## [2.5.4] - 2026-11-19

Pinned AP channel changes now apply on controllers that derive the band position from frequency (**386 passing tests**, **55 read-only + 80 opt-in write = 135 tools**, zero runtime dependencies).

### Fixed

- **Pinned channel changes were silently normalised back (`update_ap_radio`):** On Omada 6.3.0.45 with EAP725-Wall APs, the controller resolves a radio's band position from `radioSetting*.freq`, not from `channel`. A pinned channel was written without its centre frequency, so the controller accepted the `PUT eaps/{MAC}/config/radios`, left the radio on its previous channel, and the tool correctly reported `outcome="uncertain"` with `verified=false`. `update_ap_radio` now sends the centre frequency taken from the AP's own `channelInfo` alongside the channel, so pinned 2.4 GHz and 5 GHz channel changes apply and read back verified. Verified live: AP 2.4 GHz ch 1 -> 11 and 5 GHz ch 104 -> 116 / 160 -> 80 MHz.

## [2.5.3] - 2026-11-19

Extended RF survey poll ceiling and decoupled trigger verification (**386 passing tests**, **55 read-only + 80 opt-in write = 135 tools**, zero runtime dependencies).

### Fixed

- **600 s RF scan polling limit (`get_rf_scan`, `survey_wifi`):** Raised `timeoutSeconds` maximum from `180` to `600` seconds so multi-minute 5 GHz hardware surveys (e.g. ~264 s measured on EAP725-Wall) can complete inside a single `wait=true` call.
- **Decoupled RF trigger verification from scan completion (`survey_wifi`):** `survey_wifi` now marks `verified=true` / `outcome="verified"` whenever post-POST read-back proves the AP started scanning (`scanning=true`), advanced `bandTimes`, or finished cleanly, while reporting `after.scanCompleted` (`true`/`false`), `after.triggerVerified`, and `after.resumeHint` (`get_rf_scan(mac=..., wait=True, timeoutSeconds=600)`) when polling times out or `wait=false` so callers can distinguish active scans from failed triggers.

## [2.5.2] - 2026-11-18

RF survey verification, terminal summary promotion, and channel-width decoding (**386 passing tests**, **55 read-only + 80 opt-in write = 135 tools**, zero runtime dependencies).

### Fixed

- **`survey_wifi` verification & terminal state surfacing:** When `wait=true` completes polling cleanly, `survey_wifi(..., dryRun=false)` now reports `verified=true` / `outcome="verified"` (leaving `verified=false` / `outcome="accepted"` when `wait=false` or polling times out) and promotes `status`, `statusLabel`, `scanning`, `timedOut`, `polls`, `elapsedSeconds`, `bandStatuses`, `bandStatusLabels`, `bandTimes`, `channelCount`, and `channelsByBand` directly into `after` alongside `rfScan`.
- **RF channel-width decoding & firmware documentation:** `parse_rf_scan_payload` decodes `chanWidth` enum codes (e.g. `3 -> "40MHz"`, `5 -> "80MHz"`, `7 -> "160MHz"`) to `chanWidthLabel`, and tool descriptions for `get_rf_scan` and `survey_wifi` note that channel rows report per-band occupancy/interference and may omit `bssid`/`ssid` depending on AP firmware (such as EAP725-Wall on 6.3.0.45).

## [2.5.1] - 2026-11-18

Live Omada `6.3.0.45` hardware compatibility fixes (**386 passing tests**, **55 read-only + 80 opt-in write = 135 tools**, zero runtime dependencies).

### Fixed

- **`survey_wifi` & `start_rf_scan` confirmation state-digest stability:** Excluded volatile controller read timestamps (`rfScan.time`) and raw idle/completed status codes from preview `before`/`after` state hashes (recording a normalized `scanning` boolean plus stable client-impact summary), so `survey_wifi(..., dryRun=false, confirm=...)` and `start_rf_scan(..., dryRun=false, confirm=...)` succeed when the controller advances `time` on every `GET tools/rfScan`.
- **Omada 6.3+ object-shaped `loadBalance` & `condBroadcastCtrl` fields:** `_SHAPES['ssid']` now accepts both scalar booleans (`false`/`true`) and `{"enable": bool}` objects, and `update_ssid` preserves dict shapes on PATCH and read-back verification instead of dropping `before` to `null` or overwriting with a bare boolean. Also recognizes `{"enable": false}` in `diff_config_snapshots` `materializedDefaults`.
- **Schema advertisement for legacy group aliases & PMF enum clarity:** Advertised optional legacy `id` and `groupId` aliases alongside canonical `group` in the JSON Schemas of `delete_ip_group`, `replace_ip_group`, `delete_port_group`, and `delete_mac_group`, and documented PMF codes `1`/`2`/`3` on `update_ssid`.

## [2.5.0] - 2026-11-18

Expanded Wi-Fi steering, RF survey impact & polling, SSID-level config drift tracking, and backwards-compatible schema guards (**383 passing tests**, **55 read-only + 80 opt-in write = 135 tools**, zero runtime dependencies).

### Added

- **`get_ssid` read tool:** Fetch detailed non-secret settings for an SSID in a WLAN group, decoding `bandSteering` (`disable`/`prefer_5g`/`balanced`/`site`), `pmfModeLabel`, rate limits, schedules, MAC filters, and `hasPresharedKey` without ever exposing PSK material.
- **`set_wifi_radio_features` write tool:** Configure site-wide Wi-Fi roaming (`802.11r`/`802.11k`, non-stick/AI/non-ping-pong roaming, force disassociation), band steering thresholds/multi-band mode, airtime fairness (`2g`/`5g`/`6g`), mesh failover policy, beacon control, multicast rate limits, advanced features, and LLDP via `setting/wireless/feature` with sibling preservation and read-back verification.
- **`survey_wifi` impact-aware RF survey write tool:** Previews per-band connected client disconnect counts (`affectedClientsByBand`, `impactKnown=false` when Viewer telemetry omits radio/AP bindings) before triggering `POST cmd/eaps/{MAC}/tools/rfScan`, with optional bounded polling (`wait`, `timeoutSeconds`, `pollIntervalSeconds`).
- **`ssids` config snapshot section & materialized-default drift detection:** `get_config_snapshot(objects=["ssids"])` captures full projected SSID configuration (rate limits, schedules, MAC filters, band steering, VLAN settings) plus `capturedAt` UTC timestamps; `diff_config_snapshots` tracks `ssids`, exposes `baselineCapturedAt`/`currentCapturedAt`, and highlights UI-materialized default keys (`materializedDefaults` / `materializedKeys`).

### Changed

- **Expanded `update_ssid` & `list_wlans`:** Added `bandSteering`, `loadBalance`, `wifiCalling`, `condBroadcast`, `macFilterEnable`, `rateLimitProfile` / bandwidth limits, `schedule`, and `mloEnable` support to `update_ssid`, surfaced these flags in `list_wlans`, and fixed verification to read back full SSID fields instead of only `wlanId`.
- **Fixed `get_rf_scan` band parsing & polling:** Decodes controller `channel2g`/`5g`/`5g1`/`5g2`/`6g`, `status*`, and `time*` fields alongside generic keys, maps RF scan status codes (`0`–`3`), and supports bounded `wait`/`timeoutSeconds`/`pollIntervalSeconds` polling bypassing session read caches (`use_cache=False`).
- **Backwards-compatible group parameter aliases:** `delete_ip_group`, `replace_ip_group`, `delete_port_group`, and `delete_mac_group` now accept legacy `id` / `groupId` aliases alongside canonical `group`, and `tests/test_schema_compat.py` guards against future accidental tool/parameter removals or renames.

## [2.4.1] - 2026-11-18

Write-safety hardening, diagnostic evidence accuracy, Viewer contract fixes, and live Docker compatibility verification across Omada `5.15.24.19` and `6.2.14.11` (**370 passing tests**, **54 read-only + 78 opt-in write = 132 tools**, zero runtime dependencies).

### Fixed

- **Scoped rollback & safety guards:** Versioned (`v2`) write snapshots record controller ID, base URL, site ID, and resource identity; `rollback_from_snapshot` rejects cross-controller/cross-site restores (even with `force=true`), keeps unscoped legacy snapshots preview-only, runs management-LAN and switch-port anti-stranding guards on restore, and unblocks older snapshots once newer writes are rolled back.
- **Session-bound single-use confirmations:** Write confirmations require a fresh, expiring, single-use token bound to tool, scope, normalized arguments, target, and observed pre-write state.
- **Deep write verification & audit resilience:** `set_ap_ssid_overrides` and write handlers verify intended fields on read-back and `reauth_prepare`; `OmadaClient.write` distinguishes `verified`, `accepted`, and `uncertain` outcomes and preserves outcome/snapshot context if `audit.jsonl` fails.
- **Switch LAG & pagination completeness:** Shared switch helpers resolve `insight/switch/detail` LAG fallbacks before building port membership, `OmadaClient.paginate` flags repeated pages as truncated, and switch mutations require complete safety evidence.
- **Privacy & share-safe outputs:** Hotspot voucher listings/snapshots redact redeemable codes, and `omada-mcp --doctor --json --share-safe` (referenced by the issue template) strips controller URLs, usernames, controller/site IDs, and local paths.
- **Config drift & projections:** `get_config_snapshot` records per-section collection status instead of substituting `[]` on error, `diff_config_snapshots` reports skipped/unavailable sections explicitly without false deletions, and `vpns`/`wireguard`/`wireguardPeers`/`ddns` use whitelisted typed projections.
- **Viewer client filtering & diagnostics:** Validates raw source values before projection, keeps unknown activity visible without overclaiming `totalRowsExact`, fixes `diagnose_wan` no-gateway messages, separates client-direct logs from shared AP/switch events in `diagnose_client`, qualifies client-count DHCP estimates in `network_audit`, preserves partial `audit_all_sites` results, and checkpoints `replace_ip_group` swaps for recovery.
- **CI, Docker lab & MCP Registry packaging:** Fixed `scripts/docker_lab_init.py` password length (15 chars) for Omada `5.15.24.19` wizard setup, updated `compat.yml` PR triggers/paths, fixed `workflow_dispatch` Docker tagging in `publish.yml`, and added `io.modelcontextprotocol.server.name` to `Dockerfile` (verified in CI).

## [2.4.0] - 2026-11-17

Resumable bounded client queries, opt-in field projection, and token-efficient envelopes (**312 passing tests**, **54 read-only + 78 opt-in write = 132 tools**, zero runtime dependencies).

### Added

- Resumable `pageSize`/`cursor` queries, optional allowlisted `fields`, and opt-in
  `resultFormat="envelope"` on the four client collection tools. Defaults remain
  compatible; see [client queries](docs/client-queries.md).
- Expiring, replay-safe, scope-bound cursor storage and per-query native-page,
  HTTP-attempt, traversal, and retained-state bounds.
- Synthetic large-fleet benchmarks, token/request gates, MCP SDK interoperability
  checks, and transport-enforced read-only loopback lab qualification.

### Changed

- Small unfiltered client lists and early `get_client` matches stop scanning once
  the answer is available. Legacy filtered queries retain bounded full scans for
  exact match counts when possible.

### Fixed

- Incomplete client searches and anomalous/missing source data no longer appear
  complete or provide unverified exact totals or definitive lookup absence.
- Disposable lab setup writes the supported CA bundle variable and selects the
  certificate SAN ahead of an unrelated common name.

## [2.3.0] - 2026-11-16

Major API & Network Coverage expansion across Phases A, B, and C (**250 passing tests**,
**54 read-only + 78 opt-in write = 132 tools**, zero runtime dependencies).

### Added

- **Phase A — Active Diagnostics, Groups, Schedules & Controller Hygiene (97 tools):**
  - Read-only visibility (`list_blocked_clients`, `list_rate_limit_profiles`, `list_schedules`,
    `list_controller_users`, `get_controller_status`) with graceful Viewer privilege fallbacks.
  - Opt-in active network checks & triggers (`run_ping`, `run_traceroute`, `start_wan_speedtest`,
    `start_cable_test`), port/MAC group CRUD (`upsert_port_group`, `delete_port_group`,
    `upsert_mac_group`, `delete_mac_group` with ACL reference checks), time-range schedule CRUD
    (`upsert_schedule`, `delete_schedule`), client Lock-to-AP & rate-limit bindings
    (`set_client_lock_to_ap`, `set_client_rate_limit`), and expanded snapshot/diff parity.
- **Phase B — Deep Switch L2, Wi-Fi/RF & PoE Schedules (115 tools):**
  - Read-only RF, mesh, switch L2 & PoE schedule tools (`get_wifi_radio_features`,
    `get_ap_ssid_overrides`, `get_mesh_status`, `get_wlan_optimization_status`,
    `list_switch_lags`, `get_switch_global_features`, `list_poe_schedules`).
  - Opt-in L2 & Wi-Fi controls (`upsert_rate_limit_profile`, `delete_rate_limit_profile`,
    `set_ap_ssid_overrides`, `run_wlan_optimization`, `upsert_switch_lag`, `delete_switch_lag`
    with controller-uplink LAG anti-stranding, `update_switch_global_features`,
    `set_switch_port_mirror`, `upsert_poe_schedule`, `bind_poe_schedule`, `delete_poe_schedule`),
    with redacted PSKs and rollback support.
- **Phase C — Gateway Routing, VPN Write CRUD, Hotspot, Backup & Multi-Site Fleet (132 tools):**
  - Read-only WAN IPv4/IPv6, traffic filtering, QoS, backup & fleet visibility
    (`get_wan_ip_details`, `get_ipv6_status`, `ipv6` on `list_lan_networks`,
    `list_traffic_rules`, `list_qos_rules`, `list_backups`, `list_hotspot_vouchers`,
    `audit_all_sites` guarded by `OMADA_ALLOW_CROSS_SITE=true`).
  - Opt-in VPN/WireGuard/DDNS, backup export, and Hotspot voucher CRUD
    (`set_vpn_tunnel_status`, `upsert_wireguard_tunnel`, `delete_wireguard_tunnel` with
    attached-peer guard, `upsert_wireguard_peer`, `delete_wireguard_peer`, `upsert_ddns`,
    `delete_ddns`, `export_controller_backup` bounded under `OMADA_SNAPSHOT_DIR/backups`,
    `create_hotspot_vouchers`, `revoke_hotspot_voucher`).
  - New `hotspot` category, `OMADA_TOOL_CATALOG=full|core` context control, `deep_redact`
    coverage for `privateKey` and `ddnsPwd`, and fail-closed rollback on secret-redacted deletes.

## [2.0.0] - 2026-11-14

Major feature, multi-site, drift comparison, and ecosystem release (**224 passing tests**,
**35 read-only + 47 opt-in write = 82 tools**).

### Added

- **Multi-site support (`list_sites` + per-call `site` + strict pinning)**: Added `list_sites`
  discovery respecting Viewer/Admin RBAC, stateless thread-local per-call `site` overrides across
  site-scoped tools (`client.use_site`), and `OMADA_ALLOW_CROSS_SITE` (`false` by default) to keep
  `OMADA_SITE_NAME`/`OMADA_SITE_ID` pinned unless cross-site calls are explicitly allowed.
- **Deterministic configuration drift diff (`diff_config_snapshots`)**: Read-only comparison
  between two `get_config_snapshot` payloads (or `baseline` vs live site when `current` is omitted),
  stripping volatile runtime telemetry keys, applying `deep_redact`, and reporting deterministic
  `added`, `removed`, `changed`, and `crossSite` metadata.
- **Client roaming & telemetry honesty diagnostics (`diagnose_client`)**: Added chronological
  `pastConnections` AP transition analysis and roam/disconnect log correlation (`roamingSummary`),
  structured `telemetryAvailability`, `FREQUENT_DISCONNECTS` / `FREQUENT_AP_ROAMING` /
  `LOCK_TO_AP_MISMATCH` findings, and explicit `TELEMETRY_PARTIAL` / `ROAM_HISTORY_UNAVAILABLE`
  findings when telemetry is missing or empty.
- **Ecosystem discovery, zero-drift docs & supply-chain release standard**: Added official MCP
  Registry `server.json` (`io.github.falehsub/omada-mcp`) with `README.md` verification tag,
  `scripts/generate_docs.py` + generated `docs/tools-reference.md` enforced by CI (`--check`),
  `SECURITY.md`, `CONTRIBUTING.md`, `.github/dependabot.yml`, macOS CI + `uvx` + `docker-smoke`
  checks, SLSA provenance attestations, `SHA256SUMS.txt` release checksums, and multi-arch
  (`linux/amd64`, `linux/arm64`) GHCR publishing.

## [1.4.0] - 2026-11-14

Minor architecture, compatibility, and reliability release (**210 passing tests**).

### Added

- **Modular domain architecture**: Split monolithic tool and HTTP transport modules into
  `transport.py`, `errors.py`, and cohesive `omada_mcp.domains.*` modules with backward-compatible
  re-exports in `tools.py`, `write_tools.py`, and `_helpers.py`, plus `ruff` and strict `mypy`
  enforcement in CI.
- **Omada 5.x / 6.x Docker compatibility matrix & fixture tooling**: Added
  `.github/workflows/compat.yml`, `scripts/docker_lab_init.py`, `scripts/capture_fixtures.py`,
  `scripts/anonymize_capture.py`, `docs/compatibility.md`, and `tests/test_phase2_compat_and_fixtures.py`
  covering Viewer/Admin projections across Omada 5.15 and 6.2 shapes.
- **Recursive JSON Schema validation** (`omada_mcp.schema_validation`): Validate nested
  `properties`, `required`, `additionalProperties` (with typo/`camelCase` hints), `items`, `type`,
  `enum`, numeric/string/array bounds, `anyOf`, and `oneOf` before issuing controller requests.
- **Explicit paginated truncation metadata** (`PaginatedList`): Preserve JSON array outputs in
  `content[0]` while surfacing `truncated`, `totalRows`, `pagesFetched`, `maxPages`, `limit`,
  and `truncationReason` in `structuredContent` (plus a note block when truncated) across
  `list_clients`, `list_wifi_clients`, `list_wired_clients`, `search_clients`, `list_logs`,
  and `OmadaClient.paginate`.
- **Superseded-snapshot rollback guard & 47-tool hardening suite** (`tests/test_phase3_hardening.py`):
  `rollback_from_snapshot` refuses stale snapshots superseded by newer writes on the same target
  unless `force=true`, checks target existence before PATCH rollback, and verifies dry-run/confirm
  gating, deep secret redaction (`deep_redact`) across all 47 write tools, and MCP protocol
  conformance across all supported `PROTOCOL_VERSIONS`.

### Fixed

- **Monitor & stdio lifecycle resilience**: Guarantee client/HTTP socket cleanup on exit in
  `Server.serve()`, `run_watch()`, `export_metrics_once()`, `serve_metrics_http()`, and CLI
  `SIGTERM`; surface outage errors when both `devices` and `LAN networks` endpoints fail so
  `run_watch` enters bounded exponential backoff (`degraded`) and `/healthz` reports HTTP `503`
  (`degraded` / `stale`) until a scrape recovers.

## [1.3.1] - 2026-11-14

Patch release addressing findings verified against a live Omada 6.2 hardware deployment
(**190 passing tests**).

### Fixed

- **`list_logs(hours=0)` full-history window**: Send `filters.timeStart=1&filters.timeEnd=<now_ms>`
  when `hours=0` instead of `0&0`, which Omada 6.2 treated as an empty range (`0` rows)
  while rejecting missing time parameters.
- **Session-level `-1600` negative cache**: After an uncached `GET` fails with `-1600`
  twice across the burst-backoff retry (e.g. firmware-unsupported endpoints such as
  `cmd/getSpeedTestResult` or `dashboard/wireguardtunnels`), cache the negative result
  for `300s` (bypassed during write verification read-backs and invalidated on mutations),
  eliminating repeated `0.8s` + double-request stalls on `diagnose_wan`, `diagnose_client`,
  and `list_vpn_tunnels`.

### Added

- **`get_ap_radios` per-band client counts**: Derive `clientCount` per radio (`2g`, `5g`,
  `5g2`, `6g`) by grouping active wireless clients via `radioId` when AP/radio telemetry is
  available (returning `None` honestly when `insight/clients` strips those fields under
  Viewer accounts).
- **Extended client telemetry fields**: Preserve `rssi`, `signalLevel`, `snr`, `txRate`,
  `rxRate`, `uptime`, `connectType`, `radioId`, and `channel` as optional/nullable fields
  in `project_client` (`list_clients`, `list_wifi_clients`, `list_wired_clients`,
  `get_client`, `search_clients`).
- Clarified `includeCableTest` and `get_rf_scan` descriptions to explicitly note cached /
  previously-triggered scan/test semantics.

## [1.3.0] - 2026-11-14

80-tool minor release (33 read-only diagnostics/discovery + 47 opt-in write
controls) combining live Omada 6.2 Docker audit improvements with security,
protocol recovery, allowlist export, and packaging hardening (**186 passing tests**).

### Security

- Remove query strings from ambiguous write-disconnect errors so session tokens cannot
  appear in tool responses or audit logs. Writes are still never replayed blindly.
- Use explicit nested field allowlists (`project_controller_row`) for configuration snapshots,
  services, IP-group entries, policy routes, and LAN DNS rules (including forward
  `dnsServers`). Unknown controller fields are omitted.
- Prevent the system-proxy transport from following redirects with authentication headers.
- Create rollback snapshots exclusively with private POSIX permissions and unique names
  across processes, preventing another session from overwriting recovery state.

### Added

- `delete_port_profile` write tool (`OMADA_WRITE_TOOLS` allowlisted), bringing total tool
  surface to **80 tools** (`33` read-only + `47` write).
- Adaptive `-1600` pacing and a gateway-absent fast-path (`hasGateway=false`) across
  gateway/routing diagnostics.
- `scripts/read_selftest.py`: an explicit-config, read-only live tool sweep with mutation
  blocking, timings, request counts, and payload-free pass/fail/skip JSON reports.
- A static correctness CI gate (`ruff check src --select E9,F`) and `.dockerignore`.
- A local review report and prioritized adoption/feature roadmap in
  `docs/review-2026-11-14.md`.

### Fixed

- Recover once from HTTP redirect session expiry, verified against Docker Omada 6.2.14.11.
- Preserve valid string/integer JSON-RPC request IDs on `jsonrpc != "2.0"` `-32600` errors,
  reject invalid IDs and parameter shapes before dispatch, ignore notifications without
  a request ID, and bound stdio frames while streaming.
- Harden v6.2 ACL read-back, UTF-8 BOM `.env` parsing, schema parameter bounds, and
  `scripts/write_selftest.py` preflight checks.
- Apply Wi-Fi/wired client limits after filtering; stop repeated client pagination pages.
- Report malformed URL/port configuration cleanly and reject non-finite or invalid timing
  values, including CLI polling intervals.
- Include mock-controller fixtures, schemas, scripts, and Docker packaging files in sdists
  so the source archive can run the complete test suite.

### Compatibility

- The diagnostic exports above intentionally omit undocumented/raw fields. Supported
  fields remain available; these exports are not full controller backups.

## [1.2.2] - 2026-11-13

Patch release from a live write-mode session: two reporting/schema defects found by using the
server, plus a self-test for the DHCP pool contract.

### Fixed

- **`release_client_fixed_ip` claimed a removal it had not performed.** When no static
  reservation row existed, the cleanup step returned success and the tool appended
  "static DHCP reservation row removed" to `warnings` anyway. The cleanup is now tri-state
  (`removed` / `absent` / `failed`): the warning is emitted only for a real removal, a failure
  names the DELETE result, and an absent row says nothing.
- **`create_lan_network` pool schema rejected the reader's shape.** It advertised only
  `{ipaddrStart, ipaddrEnd}` while `list_lan_networks` returns `[{start, end}]`, so feeding a
  reader's output into a create failed client-side schema validation. Both shapes are now
  declared (same `anyOf` contract as `set_vlan_dhcp_pools`); the handler already normalised
  them through the same safety check.

### Added

- `scripts/write_selftest.py`: a new `lan-pool-shape` scenario that dry-runs
  `create_lan_network` with the reader's pool shape, so the two schemas cannot drift apart
  again without failing loudly. Dry run only — it never creates a network.

### Notes

- No tool surface change, no new dependencies, no behaviour change for callers that already
  used the controller field names.

## [1.2.1] - 2026-11-13

Live-controller client & audit fixes verified on Omada `v6.2.10.17` and
Docker `v6.2.14.11` (**160 passing tests**).

### Fixed

- **`list_clients` / `list_wifi_clients` blank wireless fields (`_fetch_client_rows`)**:
  Prefer `sites/{id}/clients?filters.active=true` (carrying `ssid`, `ip`,
  `apName`, and `signalLevel`) with automatic fallback to `insight/clients` on
  `OmadaError` so Viewer accounts keep working while Admin accounts no longer see
  blank Wi-Fi columns on Omada `6.2.10.x`.
- **`search_clients` `vlan` and `ssid` filtering**:
  Added validated `vlan` (`0-4094`, rejecting booleans and non-integers) and
  case-insensitive `ssid` arguments matching the documented schema, composable
  with `query`, `active`, `wireless`, and `guest`.
- **`network_audit` health predicate (`_findings_healthy`)**:
  Unified `_network_audit` and `_network_audit_enriched` on a single
  `_findings_healthy(findings)` rule so warnings keep `healthy: false` across
  both paths.

## [1.2.0] - 2026-11-13

79-tool release (33 read-only diagnostics/discovery + 46 opt-in write, rollback,
and device controls), persistent keep-alive connection pooling, per-call scoped
caching, default `OMADA_READ_ONLY=true` + `OMADA_SCHEMA_MODE=slim`, `--watch` /
`--export-metrics` monitoring, non-root `Dockerfile`, and live `v6.2.10.17` /
`v6.2.14.11` verification fixes.

### Added

- **HTTP efficiency, keep-alive pooling, per-call memoization & MCP token reduction**:
  - Upgraded `UrllibTransport` (`src/omada_mcp/client.py`) to pool persistent stdlib
    `http.client.HTTPSConnection` / `HTTPConnection` sockets (`Connection: keep-alive`,
    `threading.RLock`, `CookieJar` header/cookie wiring) when direct/non-proxied, falling
    back cleanly to `urllib` `opener` when a matching system proxy applies, with 1x
    transparent reconnect on stale `GET` sockets and fail-safe no-replay semantics on
    non-idempotent writes (`POST`/`PUT`/`PATCH`/`DELETE`).
  - Added ephemeral per-invocation `OmadaClient.scoped_cache()` around composite read
    workflows (`network_audit`, `diagnose_client`, `diagnose_wan`, `get_config_snapshot`,
    `get_network_services`, `get_switch_ports`, `monitor.collect_telemetry_snapshot`) so
    site-wide endpoints (`setting/lan/profiles`, `insight/switch/detail`,
    `insight/switch/port/poe`, `devices`) are fetched at most once per call while clearing
    on scope exit and never serving cached state inside `write()`.
  - Added `OMADA_SCHEMA_MODE=slim|full` (default `slim`, cutting `tools/list` bytes by
    ~48% without weakening `inputSchema` constraints or MCP `2025-06-18` `outputSchema`
    invariants), `OMADA_TOOL_CATEGORIES` (`core,diagnostics,switch,wifi,routing,security,rollback`),
    `OMADA_COMPACT_OUTPUT=true|false` (default `true` for compact single-line `tools/call`
    JSON text), `--compact` on CLI `--list-tools`, and `includeDownPorts`/`compact` options
    on `get_switch_ports`.
- **Diagnostics surface (`src/omada_mcp/tools.py`, `src/omada_mcp/_helpers.py`, +13 read-only tools -> 33 total, ~11.3k `tools/list` tokens)**:
  - **Switch port, PoE & cable diagnostics (`get_switch_ports`, `list_port_profiles`)**:
    normalizes per-switch link/speed/duplex, PoE budget & per-port wattage, LAG
    membership, uplink vs `carriesController` port flags (preferring switch
    `upperPort.port` over upstream `upLinkPort`), RX/TX errors/drops, and cable tests.
  - **AP radio & RF environment (`get_ap_radios`, `get_rf_scan`, `list_wlan_groups`)**:
    per-band `2g`/`5g`/`5g2`/`6g` telemetry, channel index resolution via
    `channelInfo` + `actualChannel`, width flags (`20/40/80/160/320MHz`), retry/drop
    rates, utilization %, interference/noise floor, and RF scan summaries.
  - **WAN, VPN, topology, routing, local DNS & security (`get_wan_status`, `list_vpn_tunnels`, `get_topology`, `get_security_status`, `list_policy_routes`, `list_lan_dns_rules`)**:
    adds WAN link/internet health, failover/load-balance state, optional WAN IP masking,
    WireGuard/OpenVPN/IPsec/L2TP tunnel status (redacting private keys/PSKs/PEM blocks),
    compact uplink tree (`topology-v2` with v5 `/devices` fallback), IPS/WIDS alerts with
    missing-hardware warnings, and typed gateway/switch/EAP support in `list_acls` (`aclType?`).
  - **Composite troubleshooters (`diagnose_client`, `diagnose_wan`, enriched `network_audit`)**:
    correlates client signal/SNR with parent AP radio or switch port counters and recent logs,
    and enriches `network_audit` with PoE budget >= 85%, uplink speed mismatches, high AP
    retry rates, and WAN failover/loss findings without breaking existing schema keys.
- **Config, rollback & automation write surface (`src/omada_mcp/write_tools.py`, +15 opt-in write tools -> 46 total, 79 tools overall)**:
  - **Snapshot rollback (`rollback_from_snapshot`)**: resolves snapshots strictly inside
    `OMADA_SNAPSHOT_DIR` (rejecting path traversal), previews live drift on `dryRun=true`,
    and dispatches verified restoration + read-back on `dryRun=false`.
  - **Switch ports & profiles (`update_switch_port`, `cycle_poe_port`, `upsert_port_profile`)**:
    enforces fail-closed anti-stranding guards rejecting mutations on uplink, LAG member,
    or controller-hosting ports unless `allowUplinkMutation=true`, plus PoE-AP warnings.
  - **AP tuning & WLAN groups (`update_ap_radio`, `start_rf_scan`, `assign_ap_wlan_group`)**:
    preserves sibling band configs during `config/radios` PUT and validates channels/widths
    against `availableChannels` before calling the controller.
  - **Policy routes, LAN DNS, Switch/EAP ACLs & client Wi-Fi controls**: added
    `upsert_policy_route`, `delete_policy_route`, `upsert_lan_dns_rule`,
    `delete_lan_dns_rule`, `create_switch_acl`, `create_eap_acl`,
    `set_client_lock_to_ap`, and `set_client_rate_limit` — all obeying Section 1 of
    `docs/write-support.md` (`dryRun=true`, `confirm="<tool>:<target>"`, snapshot +
    read-back verify, no write retry on `-1600`).
- **Operational watch, Prometheus metrics & non-root container (`src/omada_mcp/monitor.py`, `src/omada_mcp/cli.py`, `Dockerfile`)**:
  - Added `--watch` (`--interval`, `--iterations`) JSON snapshot/diff streaming for
    WAN failover, AP retry spikes, weak-client RSSI trends, and DHCP pool utilization.
  - Added `--export-metrics` (one-shot stdout Prometheus exposition or HTTP `/metrics` +
    `/healthz` with `--metrics-port` / `--metrics-host` scrape caching). Both modes reuse
    a **single persistent `OmadaClient` session** respecting `>= 0.8 s` pacing.
  - Added non-root `Dockerfile` (`USER omada`, `OMADA_READ_ONLY=true`, `stdio` default).
- **Offline verification (`tests/mock_controller.py`, `tests/test_bridge.py`, `tests/test_write_support.py`)**:
  Expanded stateful v5/v6 mock controller and offline suite to **154 passing tests**.
- **51-tool foundation included in v1.2.0**:
  20 read-only tools (`search_clients`, `list_lan_networks`, `list_dhcp_reservations`,
  `list_acls`, `list_ip_groups`, `list_port_forwards`, `list_static_routes`,
  `get_network_services`, `list_logs`, `get_config_snapshot`) and 31 core/extended write
  tools (`set_client_fixed_ip`, `release_client_fixed_ip`, `set_vlan_dhcp_pools`,
  `set_vlan_isolation`, `create_ip_group`, `replace_ip_group`, `delete_ip_group`,
  `create_gateway_acl`, `update_gateway_acl`, `set_acl_rule_status`, `delete_gateway_acl`,
  `upsert_dhcp_reservation`, `delete_dhcp_reservation`, `create_lan_network`,
  `update_lan_network`, `delete_lan_network`, `create_ssid`, `update_ssid`, `delete_ssid`,
  `upsert_port_forward`, `delete_port_forward`, `upsert_static_route`,
  `delete_static_route`, `upsert_mdns_rule`, `delete_mdns_rule`, `set_upnp`,
  `set_client_blocked`, `reconnect_client`, `update_client`, `update_device`,
  `reboot_device`), `OmadaClient.paginate`, JSON `-30109` re-auth, and `--doctor` `write`
  phase (verified live against Docker Omada `v6.2.14.11`).

### Fixed

- **Live `v6.2.14.11` LAN/DHCP & ACL field quirks caught during Docker testing**:
  - Updated `_extract_dhcp_pools` and `_project_lan_network` to read `ipaddrStart`/
    `ipaddrEnd` inside `ipRangePool` and lowercase `leasetime` (avoiding integer
    `ipRangeStart`/`ipRangeEnd` mirrors).
  - Normalized empty `dhcpGuard: {}` / `dhcpv6Guard: {}` and `lanNetworkIpv6Config` in
    `_ensure_lan_patch_body` so PATCHes on freshly created LAN networks do not fail
    with `-1001`.
  - Updated `update_lan_network` to persist manual DHCP DNS via `priDns`/`sndDns` +
    `dhcpns` (ignoring benign controller sync of `origName` and `existSyslog` on
    `update_gateway_acl` when `name` or `syslog` changes).
  - Aligned `create_lan_network` `pools` schema to `ipaddrStart`/`ipaddrEnd` while
    accepting `{start, end}` aliases via `_validate_dhcp_pools`.
  - Added optional `aclType` (`gateway`/`switch`/`eap`) and cross-type auto-detection
    to `set_acl_rule_status`, `update_gateway_acl`, and `delete_gateway_acl`.
  - Updated `set_upnp` and `rollback_from_snapshot` for Omada `v6.2` (`PUT setting/upnp`
    accepts `{"enable": false}` when disabling, requires non-empty `wanPortIds` +
    `networkIds` when enabling, auto-resolves site WAN/LAN IDs, and warns when no
    adopted gateway exists so `-33001` is anticipated before commit).
  - Added an idempotent no-op short-circuit to `set_client_fixed_ip` when the client
    already matches the requested fixed IP and `netId` (returns `applied=true`,
    `verified=true`, empty `diff`, `snapshot=null`, and skips redundant `PATCH` writes).
  - Scrubbed anonymized fixture & test addressing (`tests/fixtures/*.json`,
    `tests/test_bridge.py`) to documentation/private-lab ranges (`172.16.<vlan>.x`,
    `192.0.2.x`).

### Kept unshipped

- Firmware upgrade and global ACL disable (`aclDisable`) toggles remain unshipped
  pending a dedicated maintenance-window policy (`aclDisable` is advisory only).
- `/controller/setting` writes remain unshipped because the controller accepts PATCHes
  with `errorCode: 0` while silently discarding changes.

## [1.1.1] - 2026-11-13

MCP `outputSchema` declarations, documented tool output shapes, path redaction
in `--doctor --json`, and a GitHub compatibility report template.

### Added

- **MCP `outputSchema` on all 10 tools (`tools/list` / `--list-tools`)**: Every
  tool descriptor now declares an MCP `2025-06-18` `outputSchema` (`type: "object"`)
  derived from its projection and matching `structuredContent`
  (`{"items": [...], "count": N}` for `list_*` tools; projected object schemas
  for `get_*`, `get_site_info`, `network_audit`, and `explain_error`).
- **Controller compatibility issue template**: Added
  `.github/ISSUE_TEMPLATE/controller-report.yml` so users can paste
  `omada-mcp --doctor --json` output to help verify new hardware/firmware builds.
- **Output shape documentation (`README.md`)**: Documented the exact `content[0].text`
  and `structuredContent` formats for list vs. single-object tools.

### Changed

- **Output shape note (`list_*` tools vs legacy wrapper objects)**: `list_devices`,
  `list_clients`, `list_wifi_clients`, `list_wired_clients`, and `list_wlans`
  emit a **bare JSON array** (`[...]`) in `content[0].text` and
  `{"items": [...], "count": <int>}` in `structuredContent` (unlike earlier
  private bridge wrappers such as `{"devices": [...]}`), while `get_device`,
  `get_client`, `get_site_info`, `network_audit`, and `explain_error` emit a
  JSON object in both `content[0].text` and `structuredContent`.
- **Demoted `software-5.x` (`5.13.30.8`) in `docs/compatibility.md` and `README.md`**:
  Moved `software-5.x` (`5.13.30.8`) from "Verified Controllers" to
  "Expected / Community-Reportable Builds" until a reproducible `--doctor --json`
  capture is attached.

### Fixed

- **Filesystem path redaction in `--doctor --json`**: Config origin (`OMADA_ENV_FILE`,
  `cwd`, `appdata`, `xdg`, `environment`) and `OMADA_CA_BUNDLE` are emitted as
  canonical labels instead of local filesystem paths when `--json` is passed,
  keeping pasted issue diagnostics free of user home/profile directories.

## [1.1.0] - 2026-11-13

Hardware/v5.x session compatibility, error-code decoder, composite network audit,
machine-readable `--doctor --json`, and CA-pinned TLS hostname override.

### Added

- **Composite `network_audit` tool (`readOnlyHint: true`)**: One idempotent, paced
  call checking WAN state, offline devices, pending firmware upgrades (`needUpgrade`),
  0-client APs, guest/unexpected VLAN clients, unisolated VLANs, and DHCP pool
  utilization (`ipRangePool`), emitting stable finding codes.
- **First-class `explain_error` tool + `ERROR_CATALOG`**: Exposes the Omada
  `errorCode` decoder (`-1`, `-1001`, `-1505`, `-1600`, `-30104`, `-30109`, `-33726`,
  `-41011`, `-44116`) offline without touching the controller, with endpoint context
  for `-1600` (GET vs write) and `-30109` (login vs session expiry).
- **`omada-mcp --doctor --json` + `schemas/doctor.schema.json`**: Machine-readable
  doctor report including `controller.family` (`software-6.x`, `hardware-5.x`, etc.)
  and `controller.sessionCookie` (`TPOMADA_SESSIONID` / `TPEAP_SESSIONID`).
- **`OMADA_TLS_SERVER_NAME`**: Optional TLS `server_hostname` override (e.g. `Omada`)
  so connecting by IP against the controller's default certificate (`SAN=DNS:Omada`)
  works with `OMADA_CA_BUNDLE` + `OMADA_VERIFY_SSL=true` instead of disabling TLS
  verification.
- **`docs/compatibility.md`**: Tracked compatibility matrix for software and hardware
  controllers.

### Fixed

- **`test_missing_config_exits_non_zero` hang on configured developer machines**:
  Isolated `_xdg_config_home` when an explicit `environ` dict is provided and
  isolated `APPDATA`, `XDG_CONFIG_HOME`, `HOME`, `USERPROFILE`, and `stdin` in the
  CLI test so `python -m unittest discover -s tests` runs cleanly even when
  `~/.config/omada-mcp/.env` or `%APPDATA%\omada-mcp\.env` exists.
- **Misleading `-30109` message on `/api/v2/login`**: Wrong credentials on login
  now report `"Invalid username or password (or account temporarily locked)"`
  instead of `"Session expired or invalid; re-authenticate."`.
- **v6.x `list_wlans` WLAN group expansion**: `list_wlans` now expands v6.x WLAN
  groups into their SSIDs via `setting/wlans/{groupId}/ssids` while still redacting
  `securityKey`, `pskSetting`, and `ppskSetting` and reporting `hasPresharedKey`.
- **v5.x / OC200 / OC300 compatibility**: Added `TPEAP_SESSIONID` cookie detection,
  legacy `result.omadacId` / top-level `token` login handling, and `needUpgrade` on
  device projections.

## [1.0.1] - 2026-11-13

Windows support, without changing the tool surface or the safety model.

### Added

- `%APPDATA%\omada-mcp\.env` is discovered on Windows, ahead of the POSIX
  `~/.config/omada-mcp/.env`, and documented (including a PowerShell setup block).
- `OMADA_USE_SYSTEM_PROXY` (default `false`): system/WinINET proxies are ignored
  for controller calls. On Windows, `urllib` inherits the registry proxy, which
  turns a one-hop controller into a timeout.
- `--doctor` prints the host platform and Python version, so a pasted report is
  triageable without asking.

### Fixed

- **Stdio encoding.** Streams are forced to UTF-8. A Windows console code page
  (cp1252, cp1256, cp437) raised `UnicodeEncodeError` on the first non-ASCII SSID
  or device name, killing the session mid-frame.
- **Frame terminators.** Frames are written with a single `\n`; text mode on
  Windows emitted `\r\n`, which strict MCP clients can mis-frame. Incoming CRLF
  frames are also accepted (regression test included).
- **Permissions advice.** `--doctor` no longer suggests `chmod 600` on Windows,
  where it silently does nothing; it points at `icacls` in the README instead.

### Changed

- `.gitattributes` normalises text files to LF on checkout, so a Windows clone
  cannot rewrite the tree.
- CI runs the suite on `windows-latest` (3.10 / 3.12 / 3.14) alongside Ubuntu, and
  asserts, from the installed wheel, that frames are LF-only and complete.

## [1.0.0] - 2026-11-13

First public release. Extracted from a working private bridge and generalised so
that any Omada controller can be driven by an MCP host.

### Added

- Eight read-only MCP tools over the Omada **Web API v2**: `list_devices`,
  `list_clients`, `list_wifi_clients`, `list_wired_clients`, `get_device`,
  `get_client`, `list_wlans`, `get_site_info`.
- Configuration discovery chain: `OMADA_ENV_FILE` -> `./.env` ->
  `~/.config/omada-mcp/.env`, with the process environment always winning.
- Automatic `omadacId` discovery and site resolution via `OMADA_SITE_ID` or
  `OMADA_SITE_NAME`, defaulting to the first visible site.
- `OMADA_VERIFY_SSL`, `OMADA_CA_BUNDLE` and `OMADA_STRICT_X509` for controller
  certificates, including the Python 3.13+ `VERIFY_X509_STRICT` opt-out.
- `OMADA_READ_ONLY` safety mode: anything not declared read-only is refused with
  JSON-RPC error `-32003`, before tool lookup (fails closed).
- `omada-mcp --doctor`: ordered self-test for dotenv, TLS/CA, login, controller
  version, site discovery and one live read call, each failure with an exact fix.
- MCP tool annotations: `readOnlyHint`, `destructiveHint`, `idempotentHint`,
  `openWorldHint`, plus `title`.
- Session recovery: a 200 response containing the web UI shell triggers one
  re-authentication and a replay, never a loop.
- PACING: calls are spaced (`OMADA_MIN_INTERVAL_SECONDS`, default 0.25 s) and a
  burst `-1600` is retried once after 0.8 s.
- WLAN pre-shared keys are redacted; `hasPresharedKey` reports their presence.
- Zero runtime dependencies; 59 stdlib unit tests; CI on Python 3.10-3.14.
- Verified live on software controller v6.2.10.17: `--doctor` passes and all
  eight read tools return live data (4 devices, 15 clients, 1 WLAN, PSK not
  exposed); write refusal confirmed with `OMADA_READ_ONLY=true`.
