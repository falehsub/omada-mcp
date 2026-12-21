"""Stateful mock TP-Link Omada SDN v2 controller with realistic quirks & fault injection."""

from __future__ import annotations

import copy
import http.cookiejar
import http.server
import json
import re
import threading
import time
import urllib.parse
from collections.abc import Callable, Mapping, Sequence
from pathlib import Path
from typing import Any

FIXTURES_DIR = Path(__file__).resolve().parent / "fixtures"
MOCK_CONTROLLER_ID = "mockctrl000000000000000000000001"
MOCK_SITE_ID = "mocksite0000000000000001"


def load_fixture(name: str) -> Any:
    return json.loads((FIXTURES_DIR / name).read_text(encoding="utf-8"))


def _normalize_mac(value: str) -> str:
    cleaned = "".join(ch for ch in str(value or "") if ch.isalnum()).lower()
    if len(cleaned) == 12:
        return "-".join(cleaned[i:i + 2] for i in range(0, 12, 2)).upper()
    return str(value or "").strip().upper()


DEFAULT_WLANS: list[dict[str, Any]] = [
    {
        "id": "wlan-grp-1",
        "name": "Default",
    }
]

DEFAULT_SSIDS_BY_GROUP: dict[str, list[dict[str, Any]]] = {
    "wlan-grp-1": [
        {
            "id": "ssid-corp",
            "name": "Lab-Main",
            "band": 7,
            "security": 3,
            "guestNetEnable": False,
            "broadcast": True,
            "pmfMode": 2,
            "enable11r": True,
            "bandSteeringForMultiBand": {"mode": 1},
            "loadBalance": False,
            "wifiCallingEnable": False,
            "condBroadcastCtrl": False,
            "macFilterEnable": False,
            "rateLimitEnable": False,
            "wlanScheduleEnable": False,
            "mloEnable": False,
            "vlanSetting": {"mode": 0, "currentVlanId": 1},
            "pskSetting": {"securityKey": "synthetic-test-passphrase-never-leak"},
        },
        {
            "id": "ssid-guest",
            "name": "Lab-Guest",
            "band": 3,
            "security": 3,
            "guestNetEnable": True,
            "broadcast": True,
            "pmfMode": 3,
            "enable11r": False,
            "bandSteeringForMultiBand": {"mode": 0},
            "loadBalance": False,
            "wifiCallingEnable": False,
            "condBroadcastCtrl": False,
            "macFilterEnable": False,
            "rateLimitEnable": False,
            "wlanScheduleEnable": False,
            "mloEnable": False,
            "vlanSetting": {"mode": 1, "currentVlanId": 30},
            "pskSetting": {"securityKey": "synthetic-guest-secret-never-leak"},
        },
    ]
}


class MockController:
    """Stateful Omada Web API v2 controller double modeled from live controller probes."""

    def __init__(
        self,
        *,
        username: str = "admin-writer",
        password: str = "pw",
        role: str = "Administrator",
        controller_ver: str = "6.2.10.17",
        cookie_name: str = "TPOMADA_SESSIONID",
        acl_disable: bool = True,
    ) -> None:
        self.username = username
        self.password = password
        self.role = role
        self.openapi_api_key = "AK-mock-secret-key"
        self.openapi_client_id = "oa-client"
        self.openapi_client_secret = "oa-secret"
        self.openapi_token = ""
        self.openapi_token_requests = 0
        self.openapi_invalid_token_error = -44112
        self.openapi_rate_limit_once: set[tuple[str, str]] = set()
        self.webapi_port_patch_error: int | None = None
        self.controller_ver = controller_ver
        self.cookie_name = cookie_name
        self.acl_disable = acl_disable

        self.sites_list_unsupported = False  # Omada 6.4: GET sites -> -1600
        self.sites: list[dict[str, Any]] = [
            {
                "id": MOCK_SITE_ID,
                "name": "Mock Lab Site",
                "type": 0,
                "wan": True,
                "lan": True,
                "wlan": True,
            }
        ]
        self.devices: list[dict[str, Any]] = load_fixture("devices.json")
        client_one = load_fixture("client_detail.json")
        client_two = copy.deepcopy(client_one)
        client_two.update({
            "mac": "AA-BB-CC-11-11-02",
            "name": "guest-tablet",
            "hostName": "guest-tablet",
            "ip": "192.168.30.88",
            "wireless": True,
            "networkName": "Guest",
            "networkId": "net-guest-30",
            "vid": 30,
            "vlan": 30,
            "guest": True,
            "ssid": "Lab-Guest",
            "apMac": "AA-BB-CC-00-00-03",
            "apName": "ap-living",
            "connectType": "wireless",
            "connectDevType": "ap",
            "ipSetting": {
                "useFixedAddr": False,
                "netId": "net-guest-30",
                "ip": "192.168.30.88",
            },
        })
        client_three = copy.deepcopy(client_one)
        client_three.update({
            "mac": "AA-BB-CC-11-11-03",
            "name": "legacy-bridge",
            "hostName": "legacy-bridge",
            "ip": "192.168.20.99",
            "supportFixedIp": False,
            "ipSetting": {
                "useFixedAddr": False,
                "netId": "net-iot-20",
                "ip": "192.168.20.99",
            },
        })
        self.clients: dict[str, dict[str, Any]] = {
            _normalize_mac(client_one["mac"]): client_one,
            _normalize_mac(client_two["mac"]): client_two,
            _normalize_mac(client_three["mac"]): client_three,
        }

        lan_fixture = load_fixture("lan_networks.json")
        self.lan_collection: list[dict[str, Any]] = lan_fixture["collection"]
        self.lan_interfaces: list[dict[str, Any]] = lan_fixture["interface"]
        self.groups: list[dict[str, Any]] = load_fixture("ip_groups.json")
        acl_fixture = load_fixture("gateway_acls.json")
        self.acls: list[dict[str, Any]] = acl_fixture["data"]
        if acl_disable is not None:
            self.acl_disable = acl_disable
        else:
            self.acl_disable = acl_fixture.get("aclDisable", True)

        self.wlans: list[dict[str, Any]] = copy.deepcopy(DEFAULT_WLANS)
        self.ssids_by_group: dict[str, list[dict[str, Any]]] = copy.deepcopy(DEFAULT_SSIDS_BY_GROUP)
        self.dhcp_reservations: list[dict[str, Any]] = []
        self.port_forwards: list[dict[str, Any]] = []
        self.static_routes: list[dict[str, Any]] = []
        self.mdns_rules: list[dict[str, Any]] = []
        self.mdns_profiles: list[dict[str, Any]] = [
            {"id": "buildIn-1", "name": "AirPlay", "serviceId": ["_airplay._tcp.local"], "defaultProfile": True},
            {"id": "buildIn-7", "name": "Printers", "serviceId": ["_ipp._tcp.local"], "defaultProfile": True},
        ]
        self.upnp: dict[str, Any] = {"enable": False, "resource": 0}
        self.dns_proxy: dict[str, Any] = {"enable": False, "supportDnsOverride": True}
        self.ddns: dict[str, Any] = {"data": [], "totalRows": 0}
        self.wan: dict[str, Any] = {
            "wanMode": 0,
            "osgPortInfo": {
                "wanLanPortSettings": [
                    {"portUuid": "wan-port-1", "portName": "WAN", "mode": 0, "status": 1},
                    {"portUuid": "lan-port-1", "portName": "LAN1", "mode": 1, "status": 1},
                ]
            },
        }
        now_ms = int(time.time() * 1000)
        self.logs_alerts: list[dict[str, Any]] = [
            {"id": "al-1", "level": 2, "type": 1, "module": 1, "content": "Mock alert entry", "time": now_ms - 60000, "resolved": False},
        ]
        self.logs_events: list[dict[str, Any]] = [
            {"id": "ev-1", "level": 4, "type": 10, "module": 2, "content": "Client connected", "time": now_ms - 30000},
        ]
        self.logs_audit: list[dict[str, Any]] = [
            {"id": "au-1", "level": 4, "auditType": 1, "content": "Admin session started", "operator": username, "time": now_ms - 15000},
        ]

        # Milestone 1 / Milestone 2 diagnostic & config fixtures mapped to MockController MACs
        sp_fx = load_fixture("switch_ports.json")
        er_fx = load_fixture("eap_radios.json")
        tw_fx = load_fixture("topology_and_wan.json")

        sw_detail = copy.deepcopy(sp_fx["switch_detail"])
        sw_detail.update({"mac": "AA-BB-CC-00-00-02", "name": "sw-access"})
        sw_detail.setdefault("stp", 2)
        sw_detail.setdefault("priority", 32768)
        sw_detail.setdefault("helloTime", 2)
        sw_detail.setdefault("maxAge", 20)
        sw_detail.setdefault("forwardDelay", 15)
        sw_detail.setdefault("txHoldCount", 5)
        sw_detail.setdefault("maxHops", 20)
        sw_detail.setdefault("loopbackDetectEnable", True)
        sw_detail.setdefault("jumbo", 1518)
        sw_detail.setdefault("jumboEnable", False)
        sw_detail.setdefault("multicast", True)
        sw_detail.setdefault("es", False)
        sw_cap = sw_detail.setdefault("devCap", {})
        sw_cap.setdefault("maxLagNum", 8)
        sw_cap.setdefault("maxLagMember", 8)
        sw_cap.setdefault("maxLacpMember", 8)
        sw_cap.setdefault("lagCap", {"lacpModSupport": True})
        sw_cap.setdefault("jumboSupport", True)
        sw_cap.setdefault("stpExtendSupport", True)
        sw_cap.setdefault("mirrorSupport", True)
        sw_cap.setdefault("maxMirrorGroup", 4)
        sw_cap.setdefault("maxMirroredPort", 4)
        if isinstance(sw_detail.get("uplink"), dict):
            sw_detail["uplink"].update({"mac": "AA-BB-CC-00-00-01", "name": "gw-core"})
        self.switch_details: dict[str, dict[str, Any]] = {"AA-BB-CC-00-00-02": sw_detail}

        sw_ports = copy.deepcopy(sp_fx["ports"])
        for p in sw_ports:
            p["switchMac"] = "AA-BB-CC-00-00-02"
            ps = p.get("portStatus")
            if isinstance(ps, dict) and ps.get("port") == 3:
                ps["chassisId"] = "AA-BB-CC-00-00-03"
                ps["portId"] = "AA-BB-CC-00-00-03"
            elif isinstance(ps, dict) and ps.get("port") == 17:
                ps["chassisId"] = "AA-BB-CC-00-00-01"
                ps["portId"] = "AA-BB-CC-00-00-01"
        self.switch_ports: dict[str, list[dict[str, Any]]] = {"AA-BB-CC-00-00-02": sw_ports}
        seed_lags = copy.deepcopy(sp_fx.get("lags", [])) or [
            {
                "lagId": 1,
                "name": "LAG 1",
                "lagType": 2,
                "ports": [1, 2],
                "disable": False,
                "profileId": "650000000000000000000003",
                "profileName": "All",
                "profileOverrideEnable": False,
            }
        ]
        self.switch_lags: dict[str, list[dict[str, Any]]] = {"AA-BB-CC-00-00-02": seed_lags}

        self.switch_insight_counters: dict[str, list[dict[str, Any]]] = {
            "AA-BB-CC-00-00-02": [
                {**copy.deepcopy(r), "switchMac": "AA-BB-CC-00-00-02", "switchName": "sw-access"}
                for r in sp_fx.get("insight_counters", [])
            ]
        }
        self.switch_insight_poe: dict[str, list[dict[str, Any]]] = {
            "AA-BB-CC-00-00-02": [
                {**copy.deepcopy(r), "switchMac": "AA-BB-CC-00-00-02", "switchName": "sw-access"}
                for r in sp_fx.get("insight_poe", [])
            ]
        }
        ins_detail = copy.deepcopy(sp_fx.get("insight_switch_detail", []))
        if ins_detail:
            ins_detail[0]["mac"] = "AA-BB-CC-00-00-02"
        self.switch_insight_detail: list[dict[str, Any]] = ins_detail
        self.switch_stat: dict[str, dict[str, Any]] = {
            "AA-BB-CC-00-00-02": copy.deepcopy(sp_fx.get("stat_switch", {}))
        }
        ct_ports = copy.deepcopy(sp_fx.get("cable_test_ports", []))
        for ctp in ct_ports:
            for dl in ctp.get("downlinkDevices") or []:
                if isinstance(dl, dict):
                    if dl.get("type") == "ap":
                        dl.update({"mac": "AA-BB-CC-00-00-03", "name": "ap-living"})
                    elif dl.get("type") == "gateway":
                        dl.update({"mac": "AA-BB-CC-00-00-01", "name": "gw-core"})
        self.cable_test_ports: dict[str, list[dict[str, Any]]] = {"AA-BB-CC-00-00-02": ct_ports}
        self.cable_test_results: dict[str, dict[str, Any]] = {
            "AA-BB-CC-00-00-02": copy.deepcopy(sp_fx.get("cable_test_full", {"status": 0, "data": []}))
        }
        self.port_profiles: list[dict[str, Any]] = copy.deepcopy(sp_fx["lan_profiles"]["data"])

        ap_detail = copy.deepcopy(er_fx["eap_detail"])
        ap_detail.update({"mac": "AA-BB-CC-00-00-03", "name": "ap-living", "wlanId": "wlan-grp-1"})
        ap_detail.setdefault("deviceMisc", {"supportMesh": True})
        ap_cap = ap_detail.setdefault("devCap", {})
        ap_cap.setdefault("meshChainNum", 4)
        ap_detail.setdefault(
            "ssidOverrides",
            [
                {
                    "index": 0,
                    "globalSsid": "Lab-WiFi",
                    "ssid": "Lab-WiFi",
                    "enable": False,
                    "ssidEnable": True,
                    "vlanEnable": False,
                    "vlanId": None,
                }
            ],
        )
        self.eap_details: dict[str, dict[str, Any]] = {"AA-BB-CC-00-00-03": ap_detail}
        self.eap_channel_info: dict[str, Any] = {
            "AA-BB-CC-00-00-03": copy.deepcopy(er_fx["eap_channel_info"])
        }
        self.eap_rf_scan: dict[str, dict[str, Any]] = {
            "AA-BB-CC-00-00-03": copy.deepcopy(er_fx["eap_rf_scan"])
        }

        gw_detail = copy.deepcopy(tw_fx["gateway_detail"])
        gw_detail.update({"mac": "AA-BB-CC-00-00-01", "name": "gw-core"})
        self.gateway_details: dict[str, dict[str, Any]] = {"AA-BB-CC-00-00-01": gw_detail}
        self.wan_lan_status: dict[str, Any] = copy.deepcopy(tw_fx["wanlanstatus"])
        self.port_state_details: dict[str, Any] = copy.deepcopy(tw_fx["portstatedetails"])
        self.speedtest_result: dict[str, Any] | None = None
        topo = copy.deepcopy(tw_fx["topology_v2"])
        if topo.get("topologyArray"):
            gw_node = topo["topologyArray"][0]
            gw_node.update({"mac": "AA-BB-CC-00-00-01", "name": "gw-core"})
            for sw_node in gw_node.get("successors") or []:
                if sw_node.get("type") == "switch":
                    sw_node.update({"mac": "AA-BB-CC-00-00-02", "name": "sw-access"})
                    for child in sw_node.get("successors") or []:
                        if child.get("type") == "ap":
                            child.update({"mac": "AA-BB-CC-00-00-03", "name": "ap-living"})
        self.topology_v2: dict[str, Any] = topo

        self.ips_settings: dict[str, Any] = copy.deepcopy(tw_fx["setting_ips"])
        self.threat_alerts: list[dict[str, Any]] = copy.deepcopy(tw_fx["ips_threat_management"].get("data", []))
        self.attack_defense: dict[str, Any] = copy.deepcopy(tw_fx["setting_attackdefense"])
        self.rogue_aps: list[dict[str, Any]] = copy.deepcopy(tw_fx["insight_rogueaps"].get("data", []))
        self.wids_events: list[dict[str, Any]] = []
        self.wids_blacklist: list[dict[str, Any]] = []
        self.wids_supported: bool = False

        self.vpn_tunnels: list[dict[str, Any]] = []
        self.vpn_configs: list[dict[str, Any]] = []
        self.wireguard_configs: list[dict[str, Any]] = []
        self.wireguard_peers: list[dict[str, Any]] = []
        self.past_connections: list[dict[str, Any]] = []
        self.url_filtering_gw: list[dict[str, Any]] = []
        self.url_filtering_ap: list[dict[str, Any]] = []
        self.bandwidth_controls: dict[str, Any] = {"bandwidthControl": False, "table": {"data": [], "totalRows": 0}}
        self.session_limits: dict[str, Any] = {"sessionLimitEnable": False, "ipSessionEnable": False, "table": {"data": [], "totalRows": 0}}
        self.qos_bwc: list[dict[str, Any]] = []
        self.qos_class_rules: list[dict[str, Any]] = []
        self.qos_voip: dict[str, Any] = {"enable": False}
        self.qos_wans: list[dict[str, Any]] = []
        self.qos_switch_profiles: list[dict[str, Any]] = []
        self.auto_backup_task: dict[str, Any] = {"enable": True, "retention": 30, "password": "synthetic-backup-secret"}
        self.auto_backup_files: list[dict[str, Any]] = [
            {"fileName": "autobackup_20261115.cfg", "size": 24, "time": 1700000000000},
        ]
        self.backup_bytes: bytes = b"OMADA-MOCK-BACKUP-PAYLOAD"
        self.voucher_groups: list[dict[str, Any]] = [
            {"id": "vg-seed-1", "name": "Guest-Pass", "amount": 5, "codeLength": 6, "durationNum": 480, "durationUnit": 0},
        ]
        self.vouchers: list[dict[str, Any]] = [
            {"id": "v-seed-1", "code": "123456", "groupId": "vg-seed-1", "status": 0},
        ]

        self.policy_routes: list[dict[str, Any]] = copy.deepcopy(tw_fx["policy_routings"].get("data", []))
        self.lan_dns_rules: list[dict[str, Any]] = copy.deepcopy(tw_fx["lan_dns"].get("data", []))
        self.switch_acls: list[dict[str, Any]] = copy.deepcopy(tw_fx["acls_switch"].get("data", []))
        self.eap_acls: list[dict[str, Any]] = copy.deepcopy(tw_fx["acls_eap"].get("data", []))
        self.ppsk_corrupt_next_post = False
        self.ppsk_profiles: list[dict[str, Any]] = [
            {
                "id": "ppsk-prof-1",
                "profileName": "Lab_PPSK",
                "type": 0,
                "ssid": ["Lab-PPSK"],
                "expiration": {"type": 0},
                "rateLimit": {"rateLimitId": "rl-default"},
                "ppsk": [
                    {"name": "Main", "psk": "synthetic-ppsk-main-secret-1", "vlan": 10},
                    {"name": "Staff", "psk": "synthetic-ppsk-staff-secret-2", "vlan": 40},
                    {"name": "Guest", "psk": "synthetic-ppsk-guest-secret-3", "vlan": 50},
                ],
            }
        ]
        self.rate_limit_profiles: list[dict[str, Any]] = [
            {
                "id": "rl-prof-1",
                "name": "Guest-10M",
                "isDefault": False,
                "downLimit": {"enable": True, "limit": 10000, "unit": 1},
                "upLimit": {"enable": True, "limit": 5000, "unit": 1},
            },
            {
                "id": "rl-prof-2",
                "name": "IoT-2M",
                "isDefault": False,
                "downLimit": {"enable": True, "limit": 2000, "unit": 1},
                "upLimit": {"enable": True, "limit": 1000, "unit": 1},
            },
        ]
        self.schedules: list[dict[str, Any]] = [
            {
                "id": "sched-seed-1",
                "name": "Work-Hours",
                "dayMode": 1,
                "dayMon": True,
                "dayTue": True,
                "dayWed": True,
                "dayThu": True,
                "dayFri": True,
                "daySat": False,
                "daySun": False,
                "timeList": [{"dayType": -1, "startTimeH": 8, "startTimeM": 0, "endTimeH": 17, "endTimeM": 30}],
                "resource": 0,
            }
        ]
        self.poe_schedules: list[dict[str, Any]] = [
            {
                "id": "poe-sched-1",
                "name": "PoE-Night-Hours",
                "status": True,
                "turnOnTime": "",
                "poeScheduleType": 0,
                "poePortsMap": {"AA-BB-CC-00-00-02": [1]},
            }
        ]
        self.wireless_feature: dict[str, Any] = {
            "roaming": {
                "fastRoamingEnable": True,
                "aiRoamingEnable": False,
                "dualBand11kReportEnable": True,
                "forceDisassociationEnable": False,
                "nonStickRoamingEnable": False,
                "nonPingPongRoamingEnable": True,
            },
            "bandSteering": {"enable": True, "connectionThreshold": 10, "differenceThreshold": 12, "maxFailures": 3},
            "bandSteeringForMultiBand": {"mode": 1},
            "airtimeFairness": {"enable2g": False, "enable5g": True, "enable6g": False},
            "mesh": {"meshEnable": True, "autoFailoverEnable": True, "defGatewayEnable": False, "fullSector": True},
            "beaconControl": {"dtim2g": 1, "dtim5g": 1},
            "lldp": {"enable": True},
            "advancedFeature": {"enable": True},
            "mcastRateLimit": {"enable": False},
        }
        self.eap_mesh_candidates: dict[str, list[dict[str, Any]]] = {
            "AA-BB-CC-00-00-03": [
                {
                    "mac": "AA-BB-CC-00-00-09",
                    "name": "ap-mesh-root",
                    "rssi": -58,
                    "channel": "36",
                    "hop": 1,
                    "linkStatus": 1,
                    "recommend": True,
                }
            ]
        }
        self.rf_planning: dict[str, Any] = {
            "mode": 0,
            "scheduleEnable": False,
            "occurrence": {"timingType": 1, "hour": 3, "minute": 0},
            "channelDeployEnable": True,
            "powerAdjustEnable": True,
            "channelWidthDeployEnable": True,
            "bandDeployEnable": True,
            "channelDeployEnable2g": True,
            "channelDeployEnable5g": True,
            "channelDeployEnable6g": True,
            "powerAdjustEnable2g": True,
            "powerAdjustEnable5g": True,
            "powerAdjustEnable6g": True,
            "chanWidth2g": 0,
            "chanWidth5g": 0,
            "chanWidth6g": 0,
        }
        self.rf_planning_result: dict[str, Any] = {"status": 1, "planningHistoryId": "rf-hist-1"}
        self.rf_planning_history: dict[str, Any] = {"firstDeploy": True}
        self.experience_index: dict[str, Any] = {"lastScan": [{"time": 1700000000000, "score": 92}]}
        self.users: list[dict[str, Any]] = [
            {
                "id": "usr-admin-1",
                "type": 0,
                "roleType": 0,
                "roleId": "role-admin",
                "roleName": "Main Administrator",
                "name": username,
                "verified": True,
                "alert": True,
                "privilege": {"all": True, "sites": []},
            },
            {
                "id": "usr-viewer-1",
                "type": 0,
                "roleType": 2,
                "roleId": "role-viewer",
                "roleName": "Viewer",
                "name": "mock_viewer",
                "verified": True,
                "alert": False,
                "privilege": {"all": False, "sites": [MOCK_SITE_ID]},
            },
        ]
        self.controller_status: dict[str, Any] = {
            "controllerVer": controller_ver,
            "apiVer": "v2",
            "configured": True,
        }
        self.controller_setting: dict[str, Any] = {
            "controllerName": "Mock-Omada-Controller",
            "general": {"httpsPort": 8043},
            "mailServer": {"enable": False},
            "remoteLogging": {"enable": False},
            "autoBackup": {"enable": True},
        }
        self.site_ntp: dict[str, Any] = {"ntpEnable": True, "ntpServer1": "pool.ntp.org"}
        self.network_checks: list[dict[str, Any]] = []
        self.cable_test_runs: list[dict[str, Any]] = []

        self.has_gateway: bool = True
        self.lan_dns_supported: bool = True
        self.topology_v2_supported: bool = True

        self.cookie_jar = http.cookiejar.CookieJar()
        self.token: str = "tok-mock-001"
        self.logins: int = 0
        self.requests: list[dict[str, Any]] = []
        self._id_seq: int = 100

        # Fault-injection controls
        self.html_once_for: set[Any] = set()
        self.html_always_for: set[Any] = set()
        self.burst_once_for: set[Any] = set()
        self.expired_once_for: set[Any] = set()
        self.silent_noop_for: set[Any] = set()
        self.corrupt_dhcp_on_patch: bool = False
        self.drop_collection_isolation_sync: bool = False
        self.omada62_lan_normalization: bool = False
        self.rf_scan_poll_sequence: list[dict[str, Any]] = []
        self.rf_scan_post_poll_sequence: list[dict[str, Any]] = []
        self.next_fault_hook: Callable[[str, str, Any], tuple[int, dict[str, Any]] | None] | None = None

    @property
    def write_request_count(self) -> int:
        return sum(1 for req in self.requests if req["method"] in ("POST", "PATCH", "PUT", "DELETE")
                   and not req["path"].endswith("/api/v2/login"))

    def _next_id(self, prefix: str) -> str:
        self._id_seq += 1
        return f"{prefix}-{self._id_seq}"

    def _set_cookie(self, host: str = "controller.test") -> None:
        self.cookie_jar.clear()
        cookie = http.cookiejar.Cookie(
            version=0,
            name=self.cookie_name,
            value=f"sess-{self.logins}",
            port=None,
            port_specified=False,
            domain=host,
            domain_specified=False,
            domain_initial_dot=False,
            path="/",
            path_specified=True,
            secure=True,
            expires=int(time.time()) + 3600,
            discard=False,
            comment=None,
            comment_url=None,
            rest={},
        )
        self.cookie_jar.set_cookie(cookie)

    @staticmethod
    def _match_fault_set(faults: set[Any], method: str, path: str) -> Any | None:
        for entry in list(faults):
            if isinstance(entry, tuple) and len(entry) == 2:
                f_method, frag = entry
                if f_method.upper() == method.upper() and frag in path:
                    return entry
            elif isinstance(entry, str) and entry in path:
                return entry
        return None

    @staticmethod
    def _json_response(payload: Any, status: int = 200) -> tuple[int, bytes]:
        return status, json.dumps(payload).encode("utf-8")

    def _ok(self, result: Any = None, msg: str = "Success.") -> tuple[int, bytes]:
        return self._json_response({"errorCode": 0, "msg": msg, "result": result})

    def _err(self, code: int, msg: str, status: int = 200) -> tuple[int, bytes]:
        return self._json_response({"errorCode": code, "msg": msg}, status=status)

    def _is_authenticated(self, headers: Mapping[str, str]) -> bool:
        if not list(self.cookie_jar):
            return False
        csrf = headers.get("Csrf-Token") or headers.get("csrf-token")
        return csrf == self.token

    def request(
        self,
        method: str,
        url: str,
        headers: dict[str, str] | None = None,
        data: bytes | None = None,
        timeout: float | None = None,
    ) -> tuple[int, bytes]:
        parsed = urllib.parse.urlsplit(url)
        full_path = parsed.path + (f"?{parsed.query}" if parsed.query else "")
        req_headers = dict(headers or {})
        body_obj: Any = None
        if data:
            try:
                body_obj = json.loads(data.decode("utf-8"))
            except (UnicodeDecodeError, json.JSONDecodeError):
                body_obj = data.decode("utf-8", errors="replace")

        self.requests.append({
            "method": method.upper(),
            "url": url,
            "path": parsed.path,
            "query": parsed.query,
            "headers": req_headers,
            "body": body_obj,
        })

        # Unauthenticated bootstrap endpoint
        if parsed.path.endswith("/api/info"):
            return self._ok({
                "omadacId": MOCK_CONTROLLER_ID,
                "controllerVer": self.controller_ver,
                "configured": True,
                "type": 0,
                "supportApp": True,
            })

        # Open API (Static API Key 6.4+ & client-credentials) -- independent of Web API session
        if parsed.path.endswith("/openapi/authorize/token"):
            self.openapi_token_requests += 1
            if not isinstance(body_obj, Mapping) or (
                body_obj.get("client_id") != self.openapi_client_id
                or body_obj.get("client_secret") != self.openapi_client_secret
            ):
                return self._err(-44106, "The Client Id Or Client Secret is Invalid.")
            self.openapi_token = f"oa-tok-{self.openapi_token_requests:03d}"
            return self._ok({"accessToken": self.openapi_token, "tokenType": "bearer",
                             "expiresIn": 7200})
        m_oa_prefix = re.fullmatch(r"/openapi/v\d+/[^/]+/(.+)", parsed.path)
        if m_oa_prefix:
            oa_ep = m_oa_prefix.group(1)
            auth = req_headers.get("Authorization") or ""
            if auth.startswith("Bearer "):
                if auth != f"Bearer {self.openapi_api_key}":
                    return self._err(-44211, "The API Key is Invalid.")
            elif not self.openapi_token or auth != f"AccessToken={self.openapi_token}":
                msg = (
                    "The access token is Invalid"
                    if self.openapi_invalid_token_error == -44113
                    else "The access token has expired"
                )
                return self._err(self.openapi_invalid_token_error, msg)
            rl_key = (method.upper(), oa_ep)
            if rl_key in self.openapi_rate_limit_once:
                self.openapi_rate_limit_once.discard(rl_key)
                return self._err(-7132, "Our server is receiving too many requests now. Please try again later.")
            if oa_ep == "sites" and method.upper() == "GET":
                oa_sites = [
                    {
                        "siteId": s["id"],
                        "name": s["name"],
                        "type": s.get("type", 0),
                        "region": "United States",
                        "timeZone": "UTC",
                        "scenario": "Office",
                    }
                    for s in self.sites
                ]
                return self._ok({
                    "totalRows": len(oa_sites),
                    "currentPage": 1,
                    "currentSize": len(oa_sites),
                    "data": oa_sites,
                })
            if re.fullmatch(r"sites/[^/]+/switches/[^/]+/ports/\d+", oa_ep):
                if method.upper() != "PATCH":
                    return 405, b"<html>405</html>"
                return self._dispatch("PATCH", "/api/v2/" + oa_ep, "", body_obj, _openapi=True)
            m_oa_ap = re.fullmatch(r"(sites/[^/]+)/aps/([^/]+)/radio-config", oa_ep)
            if m_oa_ap:
                if method.upper() != "PATCH":
                    return 405, b"<html>405</html>"
                return self._dispatch(
                    "PUT",
                    f"/api/v2/{m_oa_ap.group(1)}/eaps/{m_oa_ap.group(2)}/config/radios",
                    "",
                    body_obj,
                    _openapi=True,
                )
            return 404, b"<html>404</html>"

        # Login endpoint (rotates token and sets session cookie, mimicking single-session eviction)
        if parsed.path.endswith("/api/v2/login"):
            self.logins += 1
            if not isinstance(body_obj, Mapping) or (
                body_obj.get("username") != self.username
                or body_obj.get("password") != self.password
            ):
                return self._err(-30109, "Invalid username or password.")
            self.token = f"tok-mock-{self.logins:03d}"
            host = parsed.hostname or "controller.test"
            self._set_cookie(host)
            return self._ok({
                "token": self.token,
                "roleType": 0 if "admin" in self.role.lower() else 2,
                "privilege": self.role,
                "sitePrivilege": "All",
            })

        if parsed.path.endswith("/api/v2/loginStatus"):
            if not list(self.cookie_jar):
                return self._ok({"login": False})
            return self._ok({"login": True, "username": self.username, "role": self.role})

        # Fault-injection hooks for HTML-on-200 / rate-limit / custom faults
        if self._match_fault_set(self.html_always_for, method, full_path):
            return 200, b"<!DOCTYPE html><html><title>Login</title></html>"
        hit_once = self._match_fault_set(self.html_once_for, method, full_path)
        if hit_once is not None:
            self.html_once_for.discard(hit_once)
            self.cookie_jar.clear()
            return 200, b"<!DOCTYPE html><html><title>Login</title></html>"
        burst_once = self._match_fault_set(self.burst_once_for, method, full_path)
        if burst_once is not None:
            self.burst_once_for.discard(burst_once)
            return self._err(-1600, "Too many requests.")
        expired_once = self._match_fault_set(self.expired_once_for, method, full_path)
        if expired_once is not None:
            self.expired_once_for.discard(expired_once)
            self.cookie_jar.clear()
            return self._err(-30109, "Session expired.")

        if not self._is_authenticated(req_headers):
            return 200, b"<!DOCTYPE html><html><title>Login</title></html>"

        if self.next_fault_hook is not None:
            custom = self.next_fault_hook(method.upper(), full_path, body_obj)
            if custom is not None:
                status, payload = custom
                return self._json_response(payload, status=status)

        if method.upper() in ("POST", "PATCH", "PUT", "DELETE") and "viewer" in self.role.lower():
            return self._err(-1007, "The current user does not have permissions to access this page.")

        if self._match_fault_set(self.silent_noop_for, method, full_path) and method.upper() != "GET":
            return self._ok({})

        return self._dispatch(method.upper(), parsed.path, parsed.query, body_obj)

    def _strip_api_prefix(self, path: str) -> str:
        marker = f"/{MOCK_CONTROLLER_ID}/api/v2/"
        if marker in path:
            return path.split(marker, 1)[1]
        marker2 = "/api/v2/"
        if marker2 in path:
            return path.split(marker2, 1)[1]
        return path.lstrip("/")

    @staticmethod
    def _paginate_rows(rows: Sequence[dict[str, Any]], params: Mapping[str, list[str]]) -> dict[str, Any]:
        total = len(rows)
        if "currentPage" in params:
            page = max(1, int(params["currentPage"][0]))
            size = max(1, int(params.get("currentPageSize", ["100"])[0]))
            start = (page - 1) * size
            chunk = list(rows[start:start + size])
            return {
                "data": copy.deepcopy(chunk),
                "totalRows": total,
                "currentPage": page,
                "currentSize": size,
            }
        return {"data": copy.deepcopy(list(rows)), "totalRows": total}

    def _dispatch(self, method: str, raw_path: str, query: str, body: Any,
                  _openapi: bool = False) -> tuple[int, bytes]:
        ep = self._strip_api_prefix(raw_path)
        params = urllib.parse.parse_qs(query)

        if ep == "users/current" and method == "GET":
            priv: Any = self.role
            if self.sites_list_unsupported:
                priv = {"all": True, "sites": [{"name": s["name"], "key": s["id"]} for s in self.sites]}
            return self._ok({"name": self.username, "role": {"name": self.role}, "privilege": priv})

        if ep == "sites" and method == "GET":
            if self.sites_list_unsupported:
                return self._err(-1600, "Unsupported request path.")
            return self._ok({"data": self.sites, "totalRows": len(self.sites)})

        m_site = re.fullmatch(r"sites/([^/]+)", ep)
        if m_site and method == "GET":
            site = next((s for s in self.sites if s["id"] == m_site.group(1)), None)
            if site is None:
                return self._err(-1600, "Site not found.")
            return self._ok(site)

        m_dev = re.fullmatch(r"sites/([^/]+)/devices", ep)
        if m_dev and method == "GET":
            return self._ok(self._paginate_rows(self.devices, params))

        m_sw_cfg = re.fullmatch(r"sites/([^/]+)/switches/(?:(es)/)?([^/]+)/config/(general|services)", ep)
        if m_sw_cfg and method in ("PUT", "PATCH"):
            is_es_req = bool(m_sw_cfg.group(2))
            mac = _normalize_mac(urllib.parse.unquote(m_sw_cfg.group(3)))
            section = m_sw_cfg.group(4)
            dev = next((d for d in self.devices if _normalize_mac(d["mac"]) == mac and d.get("type") == "switch"), None)
            if dev is None or mac not in self.switch_details:
                return self._err(-39700, "Switch does not exist.")
            if not isinstance(body, Mapping):
                return self._err(-1001, "Switch config body must be JSON object.")
            sw_detail = self.switch_details[mac]
            if section == "general" and is_es_req != bool(sw_detail.get("es", False)):
                return self._err(-1600, "Easy Smart path mismatch.")
            for k, v in body.items():
                dev[k] = copy.deepcopy(v)
                sw_detail[k] = copy.deepcopy(v)
            if section == "general" and "jumbo" in body and "jumboEnable" not in body:
                sw_detail["jumboEnable"] = int(body["jumbo"]) > 1518
                dev["jumboEnable"] = sw_detail["jumboEnable"]
            return self._ok(copy.deepcopy(sw_detail))

        m_dev_cfg = re.fullmatch(r"sites/([^/]+)/(eaps|switches|gateways)/([^/]+)(?:/config/general)?", ep)
        if m_dev_cfg:
            kind, mac_raw = m_dev_cfg.group(2), m_dev_cfg.group(3)
            has_general = ep.endswith("/config/general")
            if method == "PUT" and not has_general:
                return self._err(-1600, "PUT on device root requires /config/general.")
            mac = _normalize_mac(urllib.parse.unquote(mac_raw))
            kind_map = {"eaps": ("ap", -39303), "switches": ("switch", -39700), "gateways": ("gateway", -39501)}
            expected_type, err_code = kind_map[kind]
            dev = next((d for d in self.devices if _normalize_mac(d["mac"]) == mac and d.get("type") == expected_type), None)
            if dev is None:
                return self._err(err_code, f"{kind} device does not exist.")
            if method == "GET" and not has_general:
                store = {
                    "eaps": self.eap_details,
                    "switches": self.switch_details,
                    "gateways": self.gateway_details,
                }[kind]
                merged = copy.deepcopy(dev)
                merged.update(copy.deepcopy(store.get(mac, {})))
                return self._ok(merged)
            if method in ("PATCH", "PUT"):
                if not isinstance(body, Mapping):
                    return self._err(-1001, "Device update body must be JSON object.")
                store = {
                    "eaps": self.eap_details,
                    "switches": self.switch_details,
                    "gateways": self.gateway_details,
                }[kind]
                for k, v in body.items():
                    dev[k] = copy.deepcopy(v)
                    if mac in store:
                        store[mac][k] = copy.deepcopy(v)
                return self._ok(copy.deepcopy(dev))
            return self._err(-1600, "Method not supported.")

        m_dev_cmd = re.fullmatch(r"sites/([^/]+)/cmd/devices/([^/]+)/(locate|reboot)", ep)
        if m_dev_cmd and method == "POST":
            mac = _normalize_mac(urllib.parse.unquote(m_dev_cmd.group(2)))
            action = m_dev_cmd.group(3)
            dev = next((d for d in self.devices if _normalize_mac(d["mac"]) == mac), None)
            if dev is None:
                return self._err(-39303, "Device does not exist.")
            if action == "locate":
                if isinstance(body, Mapping) and "locateEnable" in body:
                    dev["locateEnable"] = bool(body["locateEnable"])
            elif action == "reboot":
                dev["lastReboot"] = int(time.time() * 1000)
            return self._ok({})

        m_ic = re.fullmatch(r"sites/([^/]+)/insight/clients", ep)
        if m_ic and method == "GET":
            want_block = params["filters.block"][0].lower() == "true" if "filters.block" in params else None
            rows = []
            for c in self.clients.values():
                is_blocked = bool(c.get("block") or c.get("blocked", False))
                if want_block is not None and is_blocked != want_block:
                    continue
                rows.append({
                    "mac": c["mac"],
                    "name": c.get("name") or c["mac"],
                    "hostName": c.get("hostName", ""),
                    "ip": c.get("ip", ""),
                    "wireless": bool(c.get("wireless")),
                    "guest": bool(c.get("guest")),
                    "active": bool(c.get("active", True)),
                    "block": is_blocked,
                    "ssid": c.get("ssid", ""),
                    "apName": c.get("apName") or c.get("switchName", ""),
                    "networkName": c.get("networkName", ""),
                    "vid": c.get("vid", 1),
                    "download": c.get("trafficDown", 0),
                    "upload": c.get("trafficUp", 0),
                    "duration": c.get("uptime", 0),
                    "lastSeen": c.get("lastSeen", 0),
                    "signalLevel": c.get("signalLevel", 0),
                })
            return self._ok(self._paginate_rows(rows, params))

        m_clients_col = re.fullmatch(r"sites/([^/]+)/clients", ep)
        if m_clients_col and method == "GET":
            if "viewer" in self.role.lower():
                return self._err(-1007, "Insufficient user permissions for clients endpoint.")
            if "filters.block" in params:
                want_block = params["filters.block"][0].lower() == "true"
                rows = [
                    copy.deepcopy(c) for c in self.clients.values()
                    if bool(c.get("block") or c.get("blocked", False)) == want_block
                ]
                return self._ok(self._paginate_rows(rows, params))
            if "filters.active" not in params:
                return self._err(-1, "filters.active parameter is required.")
            want_active = params["filters.active"][0].lower() == "true"
            rows = [
                copy.deepcopy(c) for c in self.clients.values()
                if bool(c.get("active", True)) == want_active
            ]
            return self._ok(self._paginate_rows(rows, params))

        m_client_cmd = re.fullmatch(r"sites/([^/]+)/cmd/clients/([^/]+)/(block|unblock|reconnect)", ep)
        if m_client_cmd and method == "POST":
            mac = _normalize_mac(urllib.parse.unquote(m_client_cmd.group(2)))
            action = m_client_cmd.group(3)
            if any(_normalize_mac(d["mac"]) == mac for d in self.devices):
                return self._err(-41011, "Managed device MAC is not a client.")
            client_obj = self.clients.get(mac)
            if client_obj is None:
                return self._err(-41011, "Client not found.")
            if action == "block":
                client_obj["blocked"] = True
                client_obj["block"] = True
            elif action == "unblock":
                client_obj["blocked"] = False
                client_obj["block"] = False
            elif action == "reconnect":
                if not client_obj.get("wireless") or not client_obj.get("active", True):
                    return self._err(-41002, "Client is not an online wireless client.")
                client_obj["lastReconnect"] = int(time.time() * 1000)
            return self._ok({})

        m_client = re.fullmatch(r"sites/([^/]+)/clients/([^/]+)", ep)
        if m_client:
            mac = _normalize_mac(urllib.parse.unquote(m_client.group(2)))
            # Managed device MAC answers -41011 because devices are not clients
            if any(_normalize_mac(d["mac"]) == mac for d in self.devices):
                return self._err(-41011, "Managed device MAC is not a client.")
            client_obj = self.clients.get(mac)
            if client_obj is None:
                return self._err(-41011, "Client not found.")
            if method == "GET":
                return self._ok(copy.deepcopy(client_obj))
            if method == "PATCH":
                if not isinstance(body, Mapping):
                    return self._err(-1001, "PATCH body must be JSON object.")
                ip_setting = body.get("ipSetting")
                if isinstance(ip_setting, Mapping) and ip_setting.get("useFixedAddr"):
                    if not ip_setting.get("netId"):
                        # Real Omada returns opaque -1 with no field hint when netId is omitted
                        return self._err(-1, "General error.")
                    if not ip_setting.get("ip"):
                        return self._err(-1001, "Missing fixed ip.")
                lock_setting = body.get("clientLockToApSetting")
                if isinstance(lock_setting, Mapping):
                    aps = lock_setting.get("aps")
                    if isinstance(aps, list) and any(not isinstance(a, str) for a in aps):
                        return self._err(-1001, "clientLockToApSetting.aps must be wire MAC strings.")
                updated = copy.deepcopy(client_obj)
                for k, v in body.items():
                    updated[k] = copy.deepcopy(v)
                self.clients[mac] = updated
                return self._ok(copy.deepcopy(updated))
            return self._err(-1600, "Method not supported.")

        m_wan = re.fullmatch(r"sites/([^/]+)/setting/wan/networks", ep)
        if m_wan and method == "GET":
            return self._ok(copy.deepcopy(self.wan))

        m_lan_col = re.fullmatch(r"sites/([^/]+)/setting/lan/networks", ep)
        if m_lan_col:
            if method == "GET":
                return self._ok(self._paginate_rows(self.lan_collection, params))
            if method == "POST":
                if not isinstance(body, Mapping):
                    return self._err(-1001, "Invalid LAN network body.")
                if body.get("domain") == "":
                    return self._err(-1001, "domain must not be empty string.")
                purpose = str(body.get("purpose") or "interface")
                if purpose == "interface" and not (body.get("interfaceIds") or []):
                    return self._err(-33515, "Select at least one LAN interface port.")
                new_id = self._next_id("net-new")
                col_item = {
                    "id": new_id,
                    "name": str(body.get("name") or new_id),
                    "vlan": int(body.get("vlan", 1)),
                    "purpose": purpose,
                    "isolation": bool(body.get("isolation", False)),
                    "existNetworkIsolation": bool(body.get("isolation", False)),
                    "accessControlRule": False,
                    "igmpSnoopEnable": bool(body.get("igmpSnoopEnable", False)),
                    "gatewaySubnet": body.get("gatewaySubnet"),
                    "dhcpSettings": copy.deepcopy(body.get("dhcpSettings") or {"enable": False}),
                }
                self.lan_collection.append(col_item)
                if purpose == "interface":
                    iface_item = copy.deepcopy(dict(body))
                    iface_item["id"] = new_id
                    iface_item.setdefault("origName", str(body.get("name") or new_id))
                    iface_item["lanNetworkIpv6Config"] = {"enable": 0}
                    iface_item.setdefault("dhcpGuard", {})
                    iface_item.setdefault("dhcpv6Guard", {})
                    iface_item.setdefault("icmpPingEnable", True)
                    self.lan_interfaces.append(iface_item)
                return self._ok({"id": new_id})
            return self._err(-1600, "Method not supported.")

        m_lan_iface = re.fullmatch(r"sites/([^/]+)/setting/lan/networks/interface", ep)
        if m_lan_iface and method == "GET":
            return self._ok(self._paginate_rows(self.lan_interfaces, params))

        m_lan_id = re.fullmatch(r"sites/([^/]+)/setting/lan/networks/([^/]+)", ep)
        if m_lan_id:
            nid = m_lan_id.group(2)
            if method == "GET":
                # Collection/{id} GET is rejected with -1600 on real controller
                return self._err(-1600, "GET on setting/lan/networks/{id} is not supported.")
            if method == "PATCH":
                if not isinstance(body, Mapping):
                    return self._err(-1001, "PATCH body must be JSON object.")
                v6 = body.get("lanNetworkIpv6Config")
                if not isinstance(v6, Mapping) or not v6.get("proto"):
                    return self._err(-1001, "Parameter [proto] should not be null.")
                if v6.get("enable") is None:
                    return self._err(-1001, "Parameter [enable] should not be null.")
                for gk in ("dhcpGuard", "dhcpv6Guard"):
                    gv = body.get(gk)
                    if isinstance(gv, Mapping) and gv.get("enable") is None:
                        return self._err(-1001, f"Parameter [{gk}.enable] should not be null.")
                idx = next((i for i, item in enumerate(self.lan_interfaces) if str(item["id"]) == nid), None)
                if idx is None:
                    return self._err(-1600, "Network not found.")
                prev_iface = self.lan_interfaces[idx]
                new_iface = copy.deepcopy(dict(body))
                new_iface["id"] = nid
                if self.omada62_lan_normalization:
                    new_v6 = dict(new_iface.get("lanNetworkIpv6Config") or {})
                    new_v6.pop("proto", None)
                    new_iface["lanNetworkIpv6Config"] = new_v6
                    new_iface["qosQueueEnable"] = False
                    if "name" in new_iface and (
                        "origName" in prev_iface or new_iface.get("name") != prev_iface.get("name")
                    ):
                        new_iface["origName"] = new_iface["name"]
                    if isinstance(new_iface.get("dhcpSettings"), dict):
                        for legacy_dns in ("dns1", "dns2"):
                            new_iface["dhcpSettings"].pop(legacy_dns, None)
                if self.corrupt_dhcp_on_patch and isinstance(new_iface.get("dhcpSettings"), dict):
                    new_iface["dhcpSettings"]["leaseTime"] = 999
                self.lan_interfaces[idx] = new_iface

                col_item = next((c for c in self.lan_collection if str(c["id"]) == nid), None)
                if col_item is not None:
                    for field in ("name", "igmpSnoopEnable", "dhcpSettings"):
                        if field in new_iface:
                            col_item[field] = copy.deepcopy(new_iface[field])
                    if "isolation" in new_iface and not self.drop_collection_isolation_sync:
                        col_item["isolation"] = bool(new_iface["isolation"])
                    dhcp_new = new_iface.get("dhcpSettings") or {}
                    pools = dhcp_new.get("ipRangePool") or []
                    if pools:
                        # Mirror ipRangeStart/End as stale/first-pool mirrors
                        col_item.setdefault("dhcpSettings", {})
                        col_item["dhcpSettings"]["ipRangeStart"] = pools[0]["ipaddrStart"]
                        col_item["dhcpSettings"]["ipRangeEnd"] = pools[-1]["ipaddrEnd"]
                return self._ok({})
            if method == "DELETE":
                target_col = next((c for c in self.lan_collection if str(c.get("id")) == nid), None)
                if target_col is None:
                    return self._err(-1600, "Network not found.")
                if int(target_col.get("vlan", 0)) == 1:
                    return self._err(-33501, "Cannot delete default LAN network.")
                self.lan_collection = [c for c in self.lan_collection if str(c.get("id")) != nid]
                self.lan_interfaces = [i for i in self.lan_interfaces if str(i.get("id")) != nid]
                return self._ok({})
            return self._err(-1600, "Method not allowed.")

        m_dhcp = re.fullmatch(r"sites/([^/]+)/setting/service/dhcp", ep)
        if m_dhcp:
            if method == "GET":
                return self._ok(self._paginate_rows(self.dhcp_reservations, params))
            if method == "POST":
                if not isinstance(body, Mapping) or not body.get("mac") or not body.get("ip") or not body.get("netId"):
                    return self._err(-1001, "mac, ip, and netId are required.")
                mac_norm = _normalize_mac(body["mac"])
                if any(_normalize_mac(r.get("mac", "")) == mac_norm for r in self.dhcp_reservations):
                    return self._err(-34522, "MAC reservation already exists.")
                if any(str(r.get("ip")) == str(body["ip"]) and str(r.get("netId")) == str(body["netId"]) for r in self.dhcp_reservations):
                    return self._err(-34522, "IP reservation already exists.")
                new_id = self._next_id("dhcp-new")
                created = copy.deepcopy(dict(body))
                created["id"] = new_id
                created.setdefault("status", True)
                created.setdefault("description", "")
                created.setdefault("exportToIpMacBinding", True)
                self.dhcp_reservations.append(created)
                return self._ok({"id": new_id})
            return self._err(-1600, "Method not supported.")

        m_dhcp_mac = re.fullmatch(r"sites/([^/]+)/setting/service/dhcp/([^/]+)", ep)
        if m_dhcp_mac:
            mac_norm = _normalize_mac(urllib.parse.unquote(m_dhcp_mac.group(2)))
            idx = next((i for i, r in enumerate(self.dhcp_reservations) if _normalize_mac(r.get("mac", "")) == mac_norm), None)
            if idx is None:
                return self._err(-1600, "DHCP reservation not found.")
            if method == "PUT":
                if not isinstance(body, Mapping):
                    return self._err(-1001, "Invalid body.")
                updated = copy.deepcopy(self.dhcp_reservations[idx])
                updated.update(copy.deepcopy(dict(body)))
                self.dhcp_reservations[idx] = updated
                return self._ok({})
            if method == "DELETE":
                self.dhcp_reservations.pop(idx)
                return self._ok({})
            return self._err(-1600, "Method not supported.")

        m_groups = re.fullmatch(r"sites/([^/]+)/setting/profiles/groups", ep)
        if m_groups:
            if method == "GET":
                return self._ok(self._paginate_rows(self.groups, params))
            if method == "POST":
                if not isinstance(body, Mapping):
                    return self._err(-1001, "Invalid body.")
                ip_list = body.get("ipList") or []
                if len(ip_list) > 16:
                    return self._err(-33726, "IP group entries exceed 16.")
                name = str(body.get("name") or "")
                gtype = int(body.get("type", 0))
                if any(g.get("name") == name and int(g.get("type", 0)) == gtype for g in self.groups):
                    return self._err(-1, "Group name already exists.")
                new_id = self._next_id("grp-new")
                created = copy.deepcopy(dict(body))
                created["groupId"] = new_id
                self.groups.append(created)
                return self._ok(new_id)
            return self._err(-1600, "No PATCH support on setting/profiles/groups.")

        # DELETE without {type} segment returns -1600
        m_group_no_type = re.fullmatch(r"sites/([^/]+)/setting/profiles/groups/([^/]+)", ep)
        if m_group_no_type:
            return self._err(-1600, "DELETE group requires /{type}/{id}.")

        m_group_typed = re.fullmatch(r"sites/([^/]+)/setting/profiles/groups/(\d+)/([^/]+)", ep)
        if m_group_typed:
            gtype = int(m_group_typed.group(2))
            gid = m_group_typed.group(3)
            if method == "PATCH":
                if gtype == 0:
                    return self._err(-1600, "IP groups (type=0) do not support PATCH.")
                if not isinstance(body, Mapping):
                    return self._err(-1001, "Invalid body.")
                idx = next(
                    (
                        i for i, g in enumerate(self.groups)
                        if str(g.get("groupId") or g.get("id")) == gid and int(g.get("type", 0)) == gtype
                    ),
                    None,
                )
                if idx is None:
                    return self._err(-1600, "Group not found.")
                updated = copy.deepcopy(self.groups[idx])
                updated.update(copy.deepcopy(dict(body)))
                updated["groupId"] = gid
                self.groups[idx] = updated
                return self._ok({})
            if method != "DELETE":
                return self._err(-1600, "Only DELETE or type>=1 PATCH is supported on /groups/{type}/{id}.")
            # Check ACL reference (-33717)
            for acl in self.acls:
                if (int(acl.get("sourceType", -1)) == 1 and gid in (acl.get("sourceIds") or [])) or (
                    int(acl.get("destinationType", -1)) == 1 and gid in (acl.get("destinationIds") or [])
                ):
                    return self._err(-33717, f"Group {gid} is referenced by ACL {acl.get('id')}.")
            before_len = len(self.groups)
            self.groups = [
                g for g in self.groups
                if not (str(g.get("groupId") or g.get("id")) == gid and int(g.get("type", 0)) == gtype)
            ]
            if len(self.groups) == before_len:
                return self._err(-1600, "Group not found.")
            return self._ok({})

        m_acls = re.fullmatch(r"sites/([^/]+)/setting/firewall/acls", ep)
        if m_acls:
            acl_t = params.get("type", ["0"])[0]
            acl_store = {"0": self.acls, "1": self.switch_acls, "2": self.eap_acls}.get(acl_t)
            if acl_store is None:
                return self._err(-1600, f"Invalid ACL type {acl_t!r}.")
            if method == "GET":
                paged = self._paginate_rows(acl_store, params)
                paged["aclDisable"] = self.acl_disable
                return self._ok(paged)
            if method == "POST":
                if not isinstance(body, Mapping):
                    return self._err(-1001, "Invalid ACL body.")
                direction = body.get("direction") if isinstance(body.get("direction"), Mapping) else {}
                if acl_t == "0" and direction.get("lanToWan") and not direction.get("lanToLan") and int(body.get("destinationType", -1)) == 0:
                    return self._err(-33601, "Invalid Destination Type.")
                new_id = self._next_id("acl-new")
                created = copy.deepcopy(dict(body))
                created["id"] = new_id
                created.setdefault("index", len(acl_store))
                acl_store.append(created)
                return self._ok({"id": new_id})
            return self._err(-1600, "Method not supported.")

        m_acl_id = re.fullmatch(r"sites/([^/]+)/setting/firewall/acls/([^/]+)", ep)
        if m_acl_id:
            if method == "PATCH":
                return self._err(-1600, "Unsupported request path.")
            acl_t = params.get("type", [""])[0]
            acl_store = {"0": self.acls, "1": self.switch_acls, "2": self.eap_acls}.get(acl_t)
            if acl_store is None:
                return self._err(-1600, "ACL PUT/DELETE requires ?type=0, 1, or 2.")
            acl_id = m_acl_id.group(2)
            idx = next((i for i, a in enumerate(acl_store) if str(a.get("id")) == acl_id), None)
            if idx is None:
                return self._err(-1600, "ACL rule not found.")
            if method == "PUT":
                updated = copy.deepcopy(acl_store[idx])
                if isinstance(body, Mapping):
                    for k, v in body.items():
                        updated[k] = copy.deepcopy(v)
                updated["id"] = acl_id
                if isinstance(body, Mapping) and "syslog" in body and body["syslog"] != acl_store[idx].get("syslog"):
                    updated["existSyslog"] = bool(updated.get("syslog"))
                acl_store[idx] = updated
                return self._ok({})
            if method == "DELETE":
                acl_store.pop(idx)
                return self._ok({})
            return self._err(-1600, "Method not supported.")

        m_wlans = re.fullmatch(r"sites/([^/]+)/setting/wlans", ep)
        if m_wlans and method == "GET":
            return self._ok(self._paginate_rows(self.wlans, params))

        m_ssids = re.fullmatch(r"sites/([^/]+)/setting/wlans/([^/]+)/ssids", ep)
        if m_ssids:
            gid = m_ssids.group(2)
            if method == "GET":
                return self._ok(self._paginate_rows(self.ssids_by_group.get(gid, []), params))
            if method == "POST":
                if not isinstance(body, Mapping) or not body.get("name"):
                    return self._err(-1001, "SSID name is required.")
                new_id = self._next_id("ssid-new")
                created = copy.deepcopy(dict(body))
                created["id"] = new_id
                created["wlanId"] = gid
                self.ssids_by_group.setdefault(gid, []).append(created)
                return self._ok({"id": new_id})
            return self._err(-1600, "Method not supported.")

        m_ssid_id = re.fullmatch(r"sites/([^/]+)/setting/wlans/([^/]+)/ssids/([^/]+)", ep)
        if m_ssid_id:
            gid, sid = m_ssid_id.group(2), m_ssid_id.group(3)
            items = self.ssids_by_group.get(gid, [])
            idx = next((i for i, s in enumerate(items) if str(s.get("id")) == sid), None)
            if idx is None:
                return self._err(-1600, "SSID not found.")
            if method == "PATCH":
                if not isinstance(body, Mapping) or "band" not in body or "security" not in body:
                    return self._err(-1001, "SSID PATCH requires full DTO (band/security missing).")
                if any(k in body for k in ("id", "wlanId", "site")):
                    return self._err(-1001, "SSID PATCH rejects server-only keys.")
                updated = copy.deepcopy(dict(body))
                updated["id"] = sid
                updated["wlanId"] = gid
                items[idx] = updated
                return self._ok({})
            if method == "DELETE":
                items.pop(idx)
                return self._ok({})
            return self._err(-1600, "Method not supported.")

        crud_collections = {
            "setting/transmission/portForwardings": (self.port_forwards, "pf-new"),
            "setting/transmission/staticRoutings": (self.static_routes, "sr-new"),
            "setting/service/mdns": (self.mdns_rules, "mdns-new"),
        }
        for path_suffix, (store, id_prefix) in crud_collections.items():
            m_col = re.fullmatch(rf"sites/([^/]+)/{re.escape(path_suffix)}", ep)
            if m_col:
                if method == "GET":
                    return self._ok(self._paginate_rows(store, params))
                if method == "POST":
                    if not isinstance(body, Mapping):
                        return self._err(-1001, "Invalid body.")
                    new_id = self._next_id(id_prefix)
                    created = copy.deepcopy(dict(body))
                    created["id"] = new_id
                    store.append(created)
                    return self._ok({"id": new_id})
                return self._err(-1600, "Method not supported.")
            m_item = re.fullmatch(rf"sites/([^/]+)/{re.escape(path_suffix)}/([^/]+)", ep)
            if m_item:
                rid = m_item.group(2)
                idx = next((i for i, item in enumerate(store) if str(item.get("id")) == rid), None)
                if idx is None:
                    return self._err(-1600, "Rule not found.")
                if method == "PUT":
                    if not isinstance(body, Mapping):
                        return self._err(-1001, "Invalid body.")
                    updated = copy.deepcopy(store[idx])
                    updated.update(copy.deepcopy(dict(body)))
                    updated["id"] = rid
                    store[idx] = updated
                    return self._ok({})
                if method == "DELETE":
                    store.pop(idx)
                    return self._ok({})
                return self._err(-1600, "Method not supported.")

        m_mdns_prof = re.fullmatch(r"sites/([^/]+)/setting/profiles/mdns", ep)
        if m_mdns_prof and method == "GET":
            return self._ok(self._paginate_rows(self.mdns_profiles, params))

        m_upnp = re.fullmatch(r"sites/([^/]+)/setting/upnp", ep)
        if m_upnp:
            if method == "GET":
                return self._ok(copy.deepcopy(self.upnp))
            if method == "PUT":
                if not isinstance(body, Mapping) or "enable" not in body:
                    return self._err(-1001, "enable is required.")
                enabled = bool(body["enable"])
                if enabled:
                    wan_ports = body.get("wanPortIds")
                    net_ids = body.get("networkIds")
                    if not isinstance(wan_ports, list) or not wan_ports or not isinstance(net_ids, list) or not net_ids:
                        return self._err(-1001, "Invalid request parameters.")
                    self.upnp["wanPortIds"] = [str(p) for p in wan_ports]
                    self.upnp["networkIds"] = [str(n) for n in net_ids]
                else:
                    self.upnp.pop("wanPortIds", None)
                    self.upnp.pop("networkIds", None)
                self.upnp["enable"] = enabled
                return self._ok({})
            return self._err(-1600, "Method not supported.")

        m_dns_proxy = re.fullmatch(r"sites/([^/]+)/setting/dns-proxy", ep)
        if m_dns_proxy and method == "GET":
            return self._ok(copy.deepcopy(self.dns_proxy))

        m_ddns = re.fullmatch(r"sites/([^/]+)/setting/service/ddns", ep)
        if m_ddns:
            rows = self.ddns.setdefault("data", [])
            if method == "GET":
                return self._ok(self._paginate_rows(rows, params))
            if method == "POST":
                if not isinstance(body, Mapping) or not body.get("domainName"):
                    return self._err(-1001, "domainName required.")
                new_id = self._next_id("ddns-new")
                created = copy.deepcopy(dict(body))
                created["id"] = new_id
                rows.append(created)
                self.ddns["totalRows"] = len(rows)
                return self._ok({"id": new_id})
            return self._err(-1600, "Method not supported.")

        m_ddns_id = re.fullmatch(r"sites/([^/]+)/setting/service/ddns/([^/]+)", ep)
        if m_ddns_id:
            did = m_ddns_id.group(2)
            rows = self.ddns.setdefault("data", [])
            idx = next((i for i, r in enumerate(rows) if str(r.get("id")) == did), None)
            if idx is None:
                return self._err(-1600, "DDNS entry not found.")
            if method == "PUT":
                if not isinstance(body, Mapping):
                    return self._err(-1001, "Invalid body.")
                updated = copy.deepcopy(rows[idx])
                updated.update(copy.deepcopy(dict(body)))
                updated["id"] = did
                rows[idx] = updated
                return self._ok({})
            if method == "DELETE":
                rows.pop(idx)
                self.ddns["totalRows"] = len(rows)
                return self._ok({})
            return self._err(-1600, "Method not supported.")

        m_logs = re.fullmatch(r"sites/([^/]+)/logs/(alerts|events)", ep)
        if m_logs and method == "GET":
            kind = m_logs.group(2)
            if "filters.timeStart" not in params or "filters.timeEnd" not in params:
                return self._err(-1001 if kind == "alerts" else -1, "timeStart and timeEnd required.")
            if params.get("filters.timeStart") == ["0"] and params.get("filters.timeEnd") == ["0"]:
                # Real 6.2 controllers treat timeStart=0&timeEnd=0 as an empty window.
                return self._ok(self._paginate_rows([], params))
            rows = self.logs_alerts if kind == "alerts" else self.logs_events
            return self._ok(self._paginate_rows(rows, params))

        m_audit = re.fullmatch(r"sites/([^/]+)/audit/logs", ep)
        if m_audit and method == "GET":
            return self._ok(self._paginate_rows(self.logs_audit, params))

        # -- Milestone 1 & Milestone 2 endpoints ------------------------------
        m_sw_ports = re.fullmatch(r"sites/([^/]+)/switches/([^/]+)/ports", ep)
        if m_sw_ports and method == "GET":
            mac = _normalize_mac(urllib.parse.unquote(m_sw_ports.group(2)))
            if mac not in self.switch_ports:
                return self._err(-39700, "Switch does not exist.")
            return self._ok(copy.deepcopy(self.switch_ports[mac]))

        m_sw_port_item = re.fullmatch(r"sites/([^/]+)/switches/([^/]+)/ports/(\d+)", ep)
        if m_sw_port_item:
            mac = _normalize_mac(urllib.parse.unquote(m_sw_port_item.group(2)))
            pnum = int(m_sw_port_item.group(3))
            ports = self.switch_ports.get(mac)
            if ports is None:
                return self._err(-39700, "Switch does not exist.")
            idx = next((i for i, r in enumerate(ports) if int(r.get("port", 0)) == pnum), None)
            if idx is None:
                return self._err(-1001, f"Switch port {pnum} does not exist.")
            if method == "GET":
                return self._ok(copy.deepcopy(ports[idx]))
            if method != "PATCH":
                return self._err(-1600, "Method not supported.")
            if self.webapi_port_patch_error is not None and not _openapi:
                return self._err(self.webapi_port_patch_error, "Invalid request parameters.")
            if not isinstance(body, Mapping):
                return self._err(-1001, "Invalid body.")
            op = str(body.get("operation") or ports[idx].get("operation") or "switching")
            if op == "switching" and not body.get("profileOverrideEnable") and any(
                k in body for k in ("poe", "portIsolationEnable", "lldpMedEnable", "spanningTreeEnable")
            ):
                return self._err(-1001, "Override fields require profileOverrideEnable=True.")
            updated = copy.deepcopy(ports[idx])
            for k, v in body.items():
                updated[k] = copy.deepcopy(v)
            if "profileId" in body and body["profileId"]:
                prof = next((p for p in self.port_profiles if str(p.get("id")) == str(body["profileId"])), None)
                if prof is None:
                    return self._err(-1001, f"Unknown profileId {body['profileId']!r}.")
                updated["profileName"] = prof.get("name", updated.get("profileName"))
                updated["disable"] = int(prof.get("type", 0)) == 1
            ports[idx] = updated
            if op == "aggregating" and isinstance(body.get("lagSetting"), Mapping):
                ls = body["lagSetting"]
                lid = int(ls.get("lagId", 0))
                ltype = int(ls.get("lagType", 1))
                members = [int(x) for x in (ls.get("ports") or [])]
                lags = self.switch_lags.setdefault(mac, [])
                existing_idx = next((i for i, row in enumerate(lags) if int(row.get("lagId", -1)) == lid), None)
                old_members = set(lags[existing_idx].get("ports") or []) if existing_idx is not None else set()
                for row in ports:
                    rp = int(row.get("port", 0))
                    if rp in old_members and rp not in members:
                        row["operation"] = "switching"
                        row.pop("lagId", None)
                    elif rp in members:
                        row["operation"] = "aggregating"
                        row["lagId"] = lid
                lag_entry = {
                    "lagId": lid,
                    "name": str(body.get("name") or f"LAG {lid}"),
                    "lagType": ltype,
                    "ports": members,
                    "disable": False,
                    "profileId": str(updated.get("profileId") or ""),
                    "profileName": str(updated.get("profileName") or ""),
                    "profileOverrideEnable": bool(updated.get("profileOverrideEnable", False)),
                }
                if existing_idx is not None:
                    lags[existing_idx] = lag_entry
                else:
                    lags.append(lag_entry)
            return self._ok({})

        m_sw_port_restart = re.fullmatch(r"sites/([^/]+)/cmd/switches/([^/]+)/ports/(\d+)/restart", ep)
        if m_sw_port_restart and method == "POST":
            mac = _normalize_mac(urllib.parse.unquote(m_sw_port_restart.group(2)))
            pnum = int(m_sw_port_restart.group(3))
            ports = self.switch_ports.get(mac)
            if ports is None:
                return self._err(-39700, "Switch does not exist.")
            row = next((r for r in ports if int(r.get("port", 0)) == pnum), None)
            if row is None:
                return self._err(-1001, f"Switch port {pnum} does not exist.")
            row["lastPoeCycleAt"] = int(time.time() * 1000)
            return self._ok({})

        m_sw_lags = re.fullmatch(r"sites/([^/]+)/switches/([^/]+)/lags", ep)
        if m_sw_lags and method == "GET":
            mac = _normalize_mac(urllib.parse.unquote(m_sw_lags.group(2)))
            return self._ok(copy.deepcopy(self.switch_lags.get(mac, [])))

        m_sw_lag_id = re.fullmatch(r"sites/([^/]+)/switches/([^/]+)/lags/(\d+)", ep)
        if m_sw_lag_id:
            mac = _normalize_mac(urllib.parse.unquote(m_sw_lag_id.group(2)))
            lid = int(m_sw_lag_id.group(3))
            lags = self.switch_lags.setdefault(mac, [])
            idx = next((i for i, row in enumerate(lags) if int(row.get("lagId", -1)) == lid), None)
            if idx is None:
                return self._err(-1600, f"LAG {lid} not found.")
            if method in ("PATCH", "PUT"):
                if not isinstance(body, Mapping):
                    return self._err(-1001, "Invalid body.")
                updated = copy.deepcopy(lags[idx])
                updated.update(copy.deepcopy(dict(body)))
                updated["lagId"] = lid
                lags[idx] = updated
                return self._ok({})
            if method == "DELETE":
                removed = lags.pop(idx)
                for row in self.switch_ports.get(mac, []):
                    if int(row.get("port", 0)) in (removed.get("ports") or []):
                        row["operation"] = "switching"
                        row.pop("lagId", None)
                return self._ok({})
            return self._err(-1600, "Method not supported.")

        m_ins_cnt = re.fullmatch(r"sites/([^/]+)/insight/switch/port/counters", ep)
        if m_ins_cnt and method == "GET":
            all_rows = [row for rows in self.switch_insight_counters.values() for row in rows]
            return self._ok(self._paginate_rows(all_rows, params))

        m_ins_poe = re.fullmatch(r"sites/([^/]+)/insight/switch/port/poe", ep)
        if m_ins_poe and method == "GET":
            all_rows = [row for rows in self.switch_insight_poe.values() for row in rows]
            return self._ok(self._paginate_rows(all_rows, params))

        m_ins_sw_detail = re.fullmatch(r"sites/([^/]+)/insight/switch/detail", ep)
        if m_ins_sw_detail and method == "GET":
            return self._ok(copy.deepcopy(self.switch_insight_detail))

        m_ct_ports = re.fullmatch(r"sites/([^/]+)/cable-test/switches/([^/]+)/ports", ep)
        if m_ct_ports and method == "GET":
            mac = _normalize_mac(urllib.parse.unquote(m_ct_ports.group(2)))
            return self._ok(copy.deepcopy(self.cable_test_ports.get(mac, [])))

        m_ct_full = re.fullmatch(r"sites/([^/]+)/cable-test/switches/([^/]+)/full-results", ep)
        if m_ct_full and method == "GET":
            mac = _normalize_mac(urllib.parse.unquote(m_ct_full.group(2)))
            return self._ok(copy.deepcopy(self.cable_test_results.get(mac, {"status": 0, "data": []})))

        m_stat_sw = re.fullmatch(r"sites/([^/]+)/stat/switches/([^/]+)", ep)
        if m_stat_sw and method == "GET":
            mac = _normalize_mac(urllib.parse.unquote(m_stat_sw.group(2)))
            return self._ok(copy.deepcopy(self.switch_stat.get(mac, {"ports": []})))

        m_eap_ci = re.fullmatch(r"sites/([^/]+)/eaps/([^/]+)/channelInfo", ep)
        if m_eap_ci and method == "GET":
            mac = _normalize_mac(urllib.parse.unquote(m_eap_ci.group(2)))
            if mac not in self.eap_channel_info:
                return self._err(-39303, "EAP does not exist.")
            return self._ok(copy.deepcopy(self.eap_channel_info[mac]))

        m_eap_rf = re.fullmatch(r"sites/([^/]+)/eaps/([^/]+)/tools/rfScan", ep)
        if m_eap_rf and method == "GET":
            mac = _normalize_mac(urllib.parse.unquote(m_eap_rf.group(2)))
            if mac not in self.eap_rf_scan:
                return self._err(-39303, "EAP does not exist.")
            if self.rf_scan_poll_sequence:
                nxt = self.rf_scan_poll_sequence.pop(0)
                self.eap_rf_scan[mac].update(copy.deepcopy(nxt))
            return self._ok(copy.deepcopy(self.eap_rf_scan[mac]))

        m_eap_rf_cmd = re.fullmatch(r"sites/([^/]+)/cmd/eaps/([^/]+)/tools/rfScan", ep)
        if m_eap_rf_cmd and method == "POST":
            mac = _normalize_mac(urllib.parse.unquote(m_eap_rf_cmd.group(2)))
            if mac not in self.eap_details:
                return self._err(-39303, "EAP does not exist.")
            rf_obj = self.eap_rf_scan.setdefault(mac, {"status": 0})
            rf_obj["lastScanAt"] = int(time.time() * 1000)
            if isinstance(body, Mapping) and "radioIdList" in body:
                rf_obj["lastRadioIdList"] = copy.deepcopy(body["radioIdList"])
            if isinstance(body, Mapping) and "scanType" in body:
                rf_obj["lastScanBands"] = copy.deepcopy(body["scanType"])
            if self.rf_scan_post_poll_sequence:
                self.rf_scan_poll_sequence = copy.deepcopy(self.rf_scan_post_poll_sequence)
                self.rf_scan_post_poll_sequence = []
            return self._ok({})

        m_eap_radios = re.fullmatch(r"sites/([^/]+)/eaps/([^/]+)/config/radios", ep)
        if m_eap_radios:
            mac = _normalize_mac(urllib.parse.unquote(m_eap_radios.group(2)))
            ap = self.eap_details.get(mac)
            if ap is None:
                return self._err(-39303, "EAP does not exist.")
            if method == "GET":
                out = {k: copy.deepcopy(ap[k]) for k in ("radioSetting2g", "radioSetting5g", "radioSetting5g1", "radioSetting5g2", "radioSetting6g") if k in ap}
                return self._ok(out)
            if method in ("PUT", "PATCH"):
                if not isinstance(body, Mapping):
                    return self._err(-1001, "Invalid radio body.")
                for k, v in body.items():
                    if k.startswith("radioSetting"):
                        ap[k] = copy.deepcopy(v)
                        dev = next((d for d in self.devices if _normalize_mac(d["mac"]) == mac), None)
                        if dev is not None:
                            dev[k] = copy.deepcopy(v)
                return self._ok({})
            return self._err(-1600, "Method not supported.")

        m_eap_wlans = re.fullmatch(r"sites/([^/]+)/eaps/([^/]+)/config/wlans", ep)
        if m_eap_wlans and method in ("PUT", "PATCH"):
            mac = _normalize_mac(urllib.parse.unquote(m_eap_wlans.group(2)))
            ap = self.eap_details.get(mac)
            if ap is None:
                return self._err(-39303, "EAP does not exist.")
            if not isinstance(body, Mapping) or "wlanId" not in body:
                return self._err(-1001, "wlanId is required.")
            wid = str(body["wlanId"])
            if not any(str(w.get("id")) == wid for w in self.wlans):
                return self._err(-1001, f"Unknown wlanId {wid!r}.")
            ap["wlanId"] = wid
            if "ssidOverrides" in body:
                ap["ssidOverrides"] = copy.deepcopy(body["ssidOverrides"])
            dev = next((d for d in self.devices if _normalize_mac(d["mac"]) == mac), None)
            if dev is not None:
                dev["wlanId"] = wid
            return self._ok({})

        m_wlan_ssid = re.fullmatch(r"sites/([^/]+)/wlanSsid", ep)
        if m_wlan_ssid and method == "GET":
            rows = [
                {
                    "wlanId": g["id"],
                    "wlanName": g["name"],
                    "primary": g.get("primary", False),
                    "ssids": copy.deepcopy(self.ssids_by_group.get(g["id"], [])),
                }
                for g in self.wlans
            ]
            return self._ok(rows)

        m_profiles = re.fullmatch(r"sites/([^/]+)/setting/lan/profiles", ep)
        if m_profiles:
            if method == "GET":
                return self._ok(self._paginate_rows(self.port_profiles, params))
            if method == "POST":
                if not isinstance(body, Mapping) or not body.get("name"):
                    return self._err(-1001, "Profile name required.")
                new_id = self._next_id("prof-new")
                created = copy.deepcopy(dict(body))
                created.update({"id": new_id, "type": 0, "prohibitModify": False})
                self.port_profiles.append(created)
                return self._ok({"id": new_id})
            return self._err(-1600, "Method not supported.")

        m_profile_id = re.fullmatch(r"sites/([^/]+)/setting/lan/profiles/([^/]+)", ep)
        if m_profile_id:
            pid = m_profile_id.group(2)
            idx = next((i for i, p in enumerate(self.port_profiles) if str(p.get("id")) == pid), None)
            if idx is None:
                return self._err(-1600, "Port profile not found.")
            if method in ("PATCH", "PUT"):
                if self.port_profiles[idx].get("prohibitModify"):
                    return self._err(-1001, "Built-in port profile cannot be modified.")
                if not isinstance(body, Mapping):
                    return self._err(-1001, "Invalid body.")
                updated = copy.deepcopy(self.port_profiles[idx])
                updated.update(copy.deepcopy(dict(body)))
                updated["id"] = pid
                self.port_profiles[idx] = updated
                return self._ok({})
            if method == "DELETE":
                if self.port_profiles[idx].get("prohibitModify"):
                    return self._err(-1001, "Built-in port profile cannot be deleted.")
                self.port_profiles.pop(idx)
                return self._ok({})
            return self._err(-1600, "Method not supported.")

        m_ppsk_list = re.fullmatch(r"sites/([^/]+)/setting/profiles/ppsk", ep)
        if m_ppsk_list:
            if method == "GET":
                summaries = [
                    {k: copy.deepcopy(v) for k, v in p.items() if k != "ppsk"}
                    for p in self.ppsk_profiles
                ]
                return self._ok(summaries)
            if method == "POST":
                if not isinstance(body, Mapping) or not body.get("profileName"):
                    return self._err(-1001, "PPSK profileName required.")
                new_id = self._next_id("ppsk-new")
                created = copy.deepcopy(dict(body))
                created["id"] = new_id
                created.setdefault("ssid", [])
                self.ppsk_profiles.append(created)
                return self._ok({"id": new_id})
            return self._err(-1600, "Unsupported request path.")

        m_ppsk_id = re.fullmatch(r"sites/([^/]+)/setting/profiles/ppsk/([^/]+)", ep)
        if m_ppsk_id:
            pid = m_ppsk_id.group(2)
            idx = next((i for i, p in enumerate(self.ppsk_profiles) if str(p.get("id")) == pid), None)
            if idx is None:
                return self._err(-1600, "PPSK profile not found.")
            if method == "GET":
                cur = self.ppsk_profiles[idx]
                return self._ok({
                    "profileName": cur["profileName"],
                    "ppsk": copy.deepcopy(cur.get("ppsk", [])),
                })
            if method == "POST":
                if not isinstance(body, Mapping) or not body.get("profileName") or not isinstance(body.get("ppsk"), list):
                    return self._err(-1001, "Invalid PPSK profile body.")
                entries = copy.deepcopy(body["ppsk"])
                if self.ppsk_corrupt_next_post:
                    self.ppsk_corrupt_next_post = False
                    entries = entries[:-1]  # simulate silent drop to test verification/restore
                updated = copy.deepcopy(self.ppsk_profiles[idx])
                updated["profileName"] = str(body["profileName"])
                updated["ppsk"] = entries
                for k in ("type", "rateLimit", "expiration", "resource"):
                    if k in body:
                        updated[k] = copy.deepcopy(body[k])
                self.ppsk_profiles[idx] = updated
                return self._ok({})
            if method == "DELETE":
                if self.ppsk_profiles[idx].get("ssid"):
                    return self._err(-33744, "PPSK profile is referenced by SSIDs.")
                self.ppsk_profiles.pop(idx)
                return self._ok({})
            # Omada 6.4.0.53 rejects PATCH/PUT on setting/profiles/ppsk/{id} with -1600.
            return self._err(-1600, "Unsupported request path.")

        m_rate_limits = re.fullmatch(r"sites/([^/]+)/setting/profiles/rateLimits", ep)
        if m_rate_limits:
            if method == "GET":
                return self._ok(self._paginate_rows(self.rate_limit_profiles, params))
            if method == "POST":
                if not isinstance(body, Mapping) or not body.get("name"):
                    return self._err(-1001, "Rate-limit profile name required.")
                new_id = self._next_id("rl-new")
                created = copy.deepcopy(dict(body))
                created["id"] = new_id
                created.setdefault("isDefault", False)
                self.rate_limit_profiles.append(created)
                return self._ok({"id": new_id})
            return self._err(-1600, "Method not supported.")

        m_rate_limit_id = re.fullmatch(r"sites/([^/]+)/setting/profiles/rateLimits/([^/]+)", ep)
        if m_rate_limit_id:
            rid = m_rate_limit_id.group(2)
            idx = next((i for i, r in enumerate(self.rate_limit_profiles) if str(r.get("id")) == rid), None)
            if idx is None:
                return self._err(-1600, "Rate-limit profile not found.")
            if method in ("PATCH", "PUT"):
                if not isinstance(body, Mapping):
                    return self._err(-1001, "Invalid body.")
                updated = copy.deepcopy(self.rate_limit_profiles[idx])
                updated.update(copy.deepcopy(dict(body)))
                updated["id"] = rid
                self.rate_limit_profiles[idx] = updated
                return self._ok({})
            if method == "DELETE":
                if self.rate_limit_profiles[idx].get("isDefault"):
                    return self._err(-1001, "Default rate-limit profile cannot be deleted.")
                self.rate_limit_profiles.pop(idx)
                return self._ok({})
            return self._err(-1600, "Method not supported.")

        m_wls = re.fullmatch(r"sites/([^/]+)/setting/wanlanstatus", ep)
        if m_wls and method == "GET":
            if not self.has_gateway:
                return self._err(-1007, "No adopted gateway.")
            return self._ok(copy.deepcopy(self.wan_lan_status))

        m_psd = re.fullmatch(r"sites/([^/]+)/dashboard/portstatedetails", ep)
        if m_psd and method == "GET":
            if not self.has_gateway:
                return self._err(-1007, "No adopted gateway.")
            return self._ok(copy.deepcopy(self.port_state_details))

        m_st_cmd = re.fullmatch(r"sites/([^/]+)/cmd/(speedTest|speedTestPure)", ep)
        if m_st_cmd and method == "POST":
            if not self.has_gateway:
                return self._err(-1007, "No adopted gateway.")
            self.speedtest_result = {
                "speedTestStatus": 2,
                "speedTestResults": [{"port": "WAN1", "downSpeed": 920.5, "upSpeed": 480.2, "latency": 8}],
            }
            return self._ok({"triggered": True})

        m_st = re.fullmatch(r"sites/([^/]+)/cmd/getSpeedTestResult", ep)
        if m_st and method == "GET":
            if self.speedtest_result is None:
                return self._err(-1600, "No speedtest result available.")
            return self._ok(copy.deepcopy(self.speedtest_result))

        m_netcheck = re.fullmatch(r"sites/([^/]+)/tools/network-check/(0|1)", ep)
        if m_netcheck and method == "POST":
            if not isinstance(body, Mapping):
                return self._err(-1001, "Invalid body.")
            rec = {"test": int(m_netcheck.group(2)), **copy.deepcopy(dict(body))}
            self.network_checks.append(rec)
            return self._ok({"nid": body.get("nid")})

        m_cable_start = re.fullmatch(r"sites/([^/]+)/cable-test/switches/([^/]+)/start", ep)
        if m_cable_start and method == "POST":
            mac = _normalize_mac(urllib.parse.unquote(m_cable_start.group(2)))
            ports = list((body or {}).get("ports") or []) if isinstance(body, Mapping) else []
            self.cable_test_runs.append({"mac": mac, "ports": ports})
            self.cable_test_results[mac] = {
                "status": 0,
                "data": [{"port": p, "cableState": 1, "cableLength": 12} for p in ports],
            }
            return self._ok({})

        m_cable_res = re.fullmatch(r"sites/([^/]+)/cable-test/switches/([^/]+)/full-results", ep)
        if m_cable_res and method == "GET":
            mac = _normalize_mac(urllib.parse.unquote(m_cable_res.group(2)))
            return self._ok(copy.deepcopy(self.cable_test_results.get(mac, {"status": 0, "data": []})))

        m_timeranges = re.fullmatch(r"sites/([^/]+)/setting/profiles/timeranges", ep)
        if m_timeranges:
            if method == "GET":
                return self._ok(self._paginate_rows(self.schedules, params))
            if method == "POST":
                if not isinstance(body, Mapping):
                    return self._err(-1001, "Invalid body.")
                new_id = self._next_id("sched-new")
                created = copy.deepcopy(dict(body))
                created["id"] = new_id
                created.setdefault("resource", 0)
                self.schedules.append(created)
                return self._ok({"profileId": new_id})
            return self._err(-1600, "Method not supported.")

        m_timerange_id = re.fullmatch(r"sites/([^/]+)/setting/profiles/timeranges/([^/]+)", ep)
        if m_timerange_id:
            tid = m_timerange_id.group(2)
            idx = next((i for i, r in enumerate(self.schedules) if str(r.get("id")) == tid), None)
            if idx is None:
                return self._err(-1600, "Schedule not found.")
            if method == "PATCH":
                if not isinstance(body, Mapping):
                    return self._err(-1001, "Invalid body.")
                updated = copy.deepcopy(self.schedules[idx])
                updated.update(copy.deepcopy(dict(body)))
                updated["id"] = tid
                self.schedules[idx] = updated
                return self._ok({})
            if method == "DELETE":
                if any(str(p.get("turnOnTime") or "") == tid for p in self.poe_schedules):
                    return self._err(-33722, "Schedule is referenced by a PoE schedule.")
                self.schedules.pop(idx)
                return self._ok({})
            return self._err(-1600, "Method not supported.")

        if ep == "users" and method == "GET":
            if "viewer" in self.role.lower():
                rows = [u for u in self.users if "viewer" in str(u.get("roleName") or "").lower()][:1]
            else:
                rows = self.users
            return self._ok(self._paginate_rows(rows, params))

        if ep == "maintenance/controllerStatus" and method == "GET":
            return self._ok(copy.deepcopy(self.controller_status))

        if ep == "controller/setting" and method == "GET":
            return self._ok(copy.deepcopy(self.controller_setting))

        m_site_ntp = re.fullmatch(r"sites/([^/]+)/setting/ntp", ep)
        if m_site_ntp and method == "GET":
            if "viewer" in self.role.lower():
                return self._err(-1007, "Insufficient user permissions for NTP settings.")
            return self._ok(copy.deepcopy(self.site_ntp))

        m_vpn_stats = re.fullmatch(r"sites/([^/]+)/setting/vpn/stats/(tunnel|ipsec|sslvpn)", ep)
        if m_vpn_stats and method == "GET":
            if not self.has_gateway:
                return self._err(-1007, "No adopted gateway.")
            kind = m_vpn_stats.group(2)
            rows = [t for t in self.vpn_tunnels if t.get("vpnCategory") == kind]
            return self._ok(self._paginate_rows(rows, params))

        m_vpn_dash = re.fullmatch(r"sites/([^/]+)/dashboard/(wireguardtunnels|ipsectunnels|sslvpntunnels|openvpntunnels)", ep)
        if m_vpn_dash and method == "GET":
            if not self.has_gateway:
                return self._err(-1007, "No adopted gateway.")
            seg = m_vpn_dash.group(2)
            wanted = {"wireguardtunnels": "wireguard", "ipsectunnels": "ipsec", "sslvpntunnels": "sslvpn"}.get(seg)
            if seg == "openvpntunnels":
                ov_type = "openvpn_server" if params.get("type", ["0"])[0] == "0" else "openvpn_client"
                rows = [t for t in self.vpn_tunnels if t.get("vpnCategory") == ov_type]
            else:
                rows = [t for t in self.vpn_tunnels if t.get("vpnCategory") == wanted]
            return self._ok(copy.deepcopy(rows))

        m_vpn_status = re.fullmatch(r"sites/([^/]+)/setting/vpns/([^/]+)/status", ep)
        if m_vpn_status and method == "POST":
            if not self.has_gateway:
                return self._err(-1007, "No adopted gateway.")
            vid = m_vpn_status.group(2)
            row = next((r for r in self.vpn_configs if str(r.get("id")) == vid), None)
            if row is None:
                return self._err(-1600, "VPN entry not found.")
            if not isinstance(body, Mapping) or "status" not in body:
                return self._err(-1001, "status required.")
            row["status"] = bool(body["status"])
            return self._ok({})

        m_wg_key = re.fullmatch(r"sites/([^/]+)/setting/wireguard/key", ep)
        if m_wg_key and method == "GET":
            return self._ok({
                "privateKey": "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopq=",
                "publicKey": "0123456789ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefg=",
            })

        m_wg_summary = re.fullmatch(r"sites/([^/]+)/setting/wireguard-summary", ep)
        if m_wg_summary and method == "GET":
            return self._ok([{"id": t.get("id"), "name": t.get("name")} for t in self.wireguard_configs])

        m_wg_peer_id = re.fullmatch(r"sites/([^/]+)/setting/wireguard/peer/([^/]+)", ep)
        if m_wg_peer_id:
            if not self.has_gateway:
                return self._err(-1007, "No adopted gateway.")
            pid = m_wg_peer_id.group(2)
            idx = next((i for i, r in enumerate(self.wireguard_peers) if str(r.get("id")) == pid), None)
            if idx is None:
                return self._err(-1600, "WireGuard peer not found.")
            if method == "PUT":
                updated = copy.deepcopy(self.wireguard_peers[idx])
                updated.update(copy.deepcopy(dict(body or {})))
                updated["id"] = pid
                self.wireguard_peers[idx] = updated
                return self._ok({})
            if method == "DELETE":
                self.wireguard_peers.pop(idx)
                return self._ok({})
            return self._err(-1600, "Method not supported.")

        m_wg_id = re.fullmatch(r"sites/([^/]+)/setting/wireguard/(?!key$|peer$)([^/]+)", ep)
        if m_wg_id:
            if not self.has_gateway:
                return self._err(-1007, "No adopted gateway.")
            tid = m_wg_id.group(2)
            idx = next((i for i, r in enumerate(self.wireguard_configs) if str(r.get("id")) == tid), None)
            if idx is None:
                return self._err(-1600, "WireGuard interface not found.")
            if method == "PUT":
                updated = copy.deepcopy(self.wireguard_configs[idx])
                updated.update(copy.deepcopy(dict(body or {})))
                updated["id"] = tid
                self.wireguard_configs[idx] = updated
                return self._ok({})
            if method == "DELETE":
                if any(str(p.get("interfaceId") or "") == tid for p in self.wireguard_peers):
                    return self._err(-1001, "WireGuard interface still has peers.")
                self.wireguard_configs.pop(idx)
                return self._ok({})
            return self._err(-1600, "Method not supported.")

        m_vpn_cfg = re.fullmatch(r"sites/([^/]+)/setting/(vpns|wireguard|wireguard/peer)", ep)
        if m_vpn_cfg:
            if not self.has_gateway:
                return self._err(-1007, "No adopted gateway.")
            kind = m_vpn_cfg.group(2)
            store = {"vpns": self.vpn_configs, "wireguard": self.wireguard_configs, "wireguard/peer": self.wireguard_peers}[kind]
            if method == "GET":
                return self._ok(self._paginate_rows(store, params))
            if method == "POST" and kind in ("wireguard", "wireguard/peer"):
                if not isinstance(body, Mapping) or not body.get("name"):
                    return self._err(-1001, "name required.")
                new_id = self._next_id("wg-new" if kind == "wireguard" else "wgp-new")
                created = copy.deepcopy(dict(body))
                created["id"] = new_id
                store.append(created)
                return self._ok({"id": new_id})
            return self._err(-1600, "Method not supported.")

        m_topo = re.fullmatch(r"sites/([^/]+)/(topology-v2|topology)", ep)
        if m_topo and method == "GET":
            which = m_topo.group(2)
            if which == "topology-v2" and not self.topology_v2_supported:
                return self._err(-1600, "topology-v2 not supported on 5.x.")
            return self._ok(copy.deepcopy(self.topology_v2))

        m_ips = re.fullmatch(r"sites/([^/]+)/setting/ips", ep)
        if m_ips and method == "GET":
            if not self.has_gateway:
                return self._err(-1007, "No adopted gateway.")
            return self._ok(copy.deepcopy(self.ips_settings))

        m_threats = re.fullmatch(r"sites/([^/]+)/ips/threat-management", ep)
        if m_threats and method == "GET":
            if not self.has_gateway:
                return self._err(-1007, "No adopted gateway.")
            return self._ok(self._paginate_rows(self.threat_alerts, params))

        m_ad = re.fullmatch(r"sites/([^/]+)/setting/firewall/attackdefense", ep)
        if m_ad and method == "GET":
            if not self.has_gateway:
                return self._err(-1007, "No adopted gateway.")
            return self._ok(copy.deepcopy(self.attack_defense))

        m_wids = re.fullmatch(r"sites/([^/]+)/insight/wids(?:/(blacklist))?", ep)
        if m_wids and method == "GET":
            if not self.wids_supported:
                return self._err(-1001, "WIDS unsupported on this controller.")
            rows = self.wids_blacklist if m_wids.group(2) else self.wids_events
            return self._ok(self._paginate_rows(rows, params))

        m_rogue = re.fullmatch(r"sites/([^/]+)/insight/rogueaps", ep)
        if m_rogue and method == "GET":
            return self._ok(self._paginate_rows(self.rogue_aps, params))

        m_past = re.fullmatch(r"sites/([^/]+)/insight/pastConnection", ep)
        if m_past and method == "GET":
            key = params.get("searchKey", [""])[0].strip().lower()
            rows = self.past_connections
            if key:
                rows = [r for r in rows if key in json.dumps(r).lower()]
            return self._ok(self._paginate_rows(rows, params))

        m_pr = re.fullmatch(r"sites/([^/]+)/setting/transmission/policyRoutings", ep)
        if m_pr:
            if not self.has_gateway:
                return self._err(-1007, "No adopted gateway.")
            if method == "GET":
                return self._ok(self._paginate_rows(self.policy_routes, params))
            if method == "POST":
                if not isinstance(body, Mapping):
                    return self._err(-1001, "Invalid body.")
                new_id = self._next_id("pr-new")
                created = copy.deepcopy(dict(body))
                created["id"] = new_id
                self.policy_routes.append(created)
                return self._ok({"id": new_id})
            return self._err(-1600, "Method not supported.")

        m_pr_id = re.fullmatch(r"sites/([^/]+)/setting/transmission/policyRoutings/([^/]+)", ep)
        if m_pr_id:
            if not self.has_gateway:
                return self._err(-1007, "No adopted gateway.")
            rid = m_pr_id.group(2)
            idx = next((i for i, r in enumerate(self.policy_routes) if str(r.get("id")) == rid), None)
            if idx is None:
                return self._err(-1600, "Policy route not found.")
            if method in ("PUT", "PATCH"):
                if not isinstance(body, Mapping):
                    return self._err(-1001, "Invalid body.")
                updated = copy.deepcopy(self.policy_routes[idx])
                updated.update(copy.deepcopy(dict(body)))
                updated["id"] = rid
                self.policy_routes[idx] = updated
                return self._ok({})
            if method == "DELETE":
                self.policy_routes.pop(idx)
                return self._ok({})
            return self._err(-1600, "Method not supported.")

        m_dns = re.fullmatch(r"sites/([^/]+)/setting/lan/dns", ep)
        if m_dns:
            if not self.lan_dns_supported:
                return self._err(-41011, "LAN DNS not supported on this controller version.")
            if method == "GET":
                res = self._paginate_rows(self.lan_dns_rules, params)
                res["supportTtl"] = True
                return self._ok(res)
            if method == "POST":
                if not isinstance(body, Mapping):
                    return self._err(-1001, "Invalid body.")
                new_id = self._next_id("dns-new")
                created = copy.deepcopy(dict(body))
                created["id"] = new_id
                self.lan_dns_rules.append(created)
                return self._ok({"id": new_id})
            return self._err(-1600, "Method not supported.")

        m_dns_id = re.fullmatch(r"sites/([^/]+)/setting/lan/dns/([^/]+)", ep)
        if m_dns_id:
            if not self.lan_dns_supported:
                return self._err(-41011, "LAN DNS not supported on this controller version.")
            did = m_dns_id.group(2)
            idx = next((i for i, r in enumerate(self.lan_dns_rules) if str(r.get("id")) == did), None)
            if idx is None:
                return self._err(-1600, "LAN DNS rule not found.")
            if method in ("PATCH", "PUT"):
                if not isinstance(body, Mapping):
                    return self._err(-1001, "Invalid body.")
                updated = copy.deepcopy(self.lan_dns_rules[idx])
                updated.update(copy.deepcopy(dict(body)))
                updated["id"] = did
                self.lan_dns_rules[idx] = updated
                return self._ok({})
            if method == "DELETE":
                self.lan_dns_rules.pop(idx)
                return self._ok({})
            return self._err(-1600, "Method not supported.")

        m_wless_feat = re.fullmatch(r"sites/([^/]+)/setting(?:/wireless/feature)?", ep)
        if m_wless_feat:
            if method == "GET":
                return self._ok(copy.deepcopy(self.wireless_feature))
            if method in ("PATCH", "PUT"):
                if not isinstance(body, Mapping):
                    return self._err(-1001, "Invalid wireless feature payload.")
                for k, v in body.items():
                    if isinstance(v, Mapping) and isinstance(self.wireless_feature.get(k), dict):
                        self.wireless_feature[k].update(copy.deepcopy(dict(v)))
                    else:
                        self.wireless_feature[k] = copy.deepcopy(v)
                return self._ok(copy.deepcopy(self.wireless_feature))
            return self._err(-1600, "Method not supported.")

        m_mesh_cand = re.fullmatch(r"sites/([^/]+)/eaps/([^/]+)/grid/mesh/candiParents", ep)
        if m_mesh_cand and method == "GET":
            mac = _normalize_mac(urllib.parse.unquote(m_mesh_cand.group(2)))
            if mac not in self.eap_details:
                return self._err(-39303, "EAP does not exist.")
            rows = self.eap_mesh_candidates.get(mac, [])
            return self._ok({"data": copy.deepcopy(rows), "totalRows": len(rows)})

        m_rfp = re.fullmatch(r"sites/([^/]+)/rfPlanning", ep)
        if m_rfp and method == "GET":
            return self._ok(copy.deepcopy(self.rf_planning))

        m_rfp_cfg = re.fullmatch(r"sites/([^/]+)/rfPlanning/config", ep)
        if m_rfp_cfg and method in ("PUT", "PATCH"):
            if not isinstance(body, Mapping):
                return self._err(-1001, "Invalid rfPlanning config.")
            self.rf_planning["mode"] = int(body.get("mode", 0))
            if isinstance(body.get("customSetting"), Mapping):
                self.rf_planning.update(copy.deepcopy(dict(body["customSetting"])))
            return self._ok({})

        m_rfp_sched = re.fullmatch(r"sites/([^/]+)/rfPlanning/schedule", ep)
        if m_rfp_sched and method in ("PUT", "PATCH"):
            if not isinstance(body, Mapping):
                return self._err(-1001, "Invalid rfPlanning schedule.")
            if "scheduleEnable" in body:
                self.rf_planning["scheduleEnable"] = bool(body["scheduleEnable"])
            if isinstance(body.get("occurrence"), Mapping):
                self.rf_planning["occurrence"] = copy.deepcopy(dict(body["occurrence"]))
            return self._ok({})

        m_rfp_res = re.fullmatch(r"sites/([^/]+)/rfPlanning/result", ep)
        if m_rfp_res and method == "GET":
            return self._ok(copy.deepcopy(self.rf_planning_result))

        m_exp_idx = re.fullmatch(r"sites/([^/]+)/experienceIndex", ep)
        if m_exp_idx and method == "GET":
            return self._ok(copy.deepcopy(self.experience_index))

        m_rfp_hist = re.fullmatch(r"sites/([^/]+)/rfplanning/history", ep)
        if m_rfp_hist and method == "GET":
            return self._ok(copy.deepcopy(self.rf_planning_history))

        m_rfp_cmd = re.fullmatch(r"sites/([^/]+)/cmd/rfPlanning(?:/(optimization|cancel))?", ep)
        if m_rfp_cmd and method == "POST":
            sub = m_rfp_cmd.group(2)
            if sub == "cancel":
                self.rf_planning_result["status"] = 1
            else:
                self.rf_planning_result["status"] = 2
            return self._ok({})

        m_poe_sched = re.fullmatch(r"sites/([^/]+)/setting/service/poeSchedules", ep)
        if m_poe_sched:
            if method == "GET":
                return self._ok(self._paginate_rows(self.poe_schedules, params))
            if method == "POST":
                if not isinstance(body, Mapping) or not body.get("name"):
                    return self._err(-1001, "PoE schedule name required.")
                new_id = self._next_id("poe-new")
                created = copy.deepcopy(dict(body))
                created["id"] = new_id
                created.setdefault("ports", [])
                self.poe_schedules.append(created)
                return self._ok({"id": new_id})
            return self._err(-1600, "Method not supported.")

        m_poe_sched_id = re.fullmatch(r"sites/([^/]+)/setting/service/poeSchedules/([^/]+)", ep)
        if m_poe_sched_id:
            pid = m_poe_sched_id.group(2)
            idx = next((i for i, r in enumerate(self.poe_schedules) if str(r.get("id")) == pid), None)
            if idx is None:
                return self._err(-1600, "PoE schedule not found.")
            if method in ("PUT", "PATCH"):
                if not isinstance(body, Mapping):
                    return self._err(-1001, "Invalid body.")
                updated = copy.deepcopy(self.poe_schedules[idx])
                updated.update(copy.deepcopy(dict(body)))
                new_pid = self._next_id("poe-upd") if getattr(self, "poe_put_mints_new_id", False) else pid
                updated["id"] = new_pid
                self.poe_schedules[idx] = updated
                return self._ok({"id": new_pid})
            if method == "DELETE":
                self.poe_schedules.pop(idx)
                return self._ok({})
            return self._err(-1600, "Method not supported.")

        # -- Phase C routes (Traffic, QoS, WAN ports, Backups, Hotspot) -------
        if re.fullmatch(r"sites/([^/]+)/setting/wan-ports", ep) and method == "GET":
            return self._ok({"enable": True, "wanPorts": [{"portUuid": "wan-port-1", "portName": "WAN"}]})

        if re.fullmatch(r"sites/([^/]+)/setting/firewall/urlfilterings", ep) and method == "GET":
            tval = (params.get("type") or ["gateway"])[0]
            rows = self.url_filtering_gw if tval == "gateway" else self.url_filtering_ap
            return self._ok(self._paginate_rows(rows, params))

        if re.fullmatch(r"sites/([^/]+)/setting/transmission/bandwidthControls", ep) and method == "GET":
            return self._ok(copy.deepcopy(self.bandwidth_controls))

        if re.fullmatch(r"sites/([^/]+)/setting/transmission/sessionLimits", ep) and method == "GET":
            return self._ok(copy.deepcopy(self.session_limits))

        m_qos = re.fullmatch(r"sites/([^/]+)/setting/qos/(gateway/bwc|gateway/class-rule|gateway/voip|gateway/wans|switch/queue-profiles)", ep)
        if m_qos and method == "GET":
            seg = m_qos.group(2)
            if seg == "gateway/voip":
                return self._ok(copy.deepcopy(self.qos_voip))
            if seg == "gateway/wans":
                return self._ok({"data": copy.deepcopy(self.qos_wans)})
            rows = {
                "gateway/bwc": self.qos_bwc,
                "gateway/class-rule": self.qos_class_rules,
                "switch/queue-profiles": self.qos_switch_profiles,
            }[seg]
            return self._ok(self._paginate_rows(rows, params))

        if re.fullmatch(r"sites/([^/]+)/insight/qos", ep) and method == "GET":
            return self._ok(self._paginate_rows([], params))

        if ep == "autoBackup/autoBackupTask" and method == "GET":
            if "viewer" in self.role.lower():
                return self._err(-1005, "Insufficient privilege for backup configuration.")
            return self._ok(copy.deepcopy(self.auto_backup_task))
        if ep == "autoBackup/gridAutoBackupFiles" and method == "GET":
            if "viewer" in self.role.lower():
                return self._err(-1005, "Insufficient privilege for backup files.")
            return self._ok(self._paginate_rows(self.auto_backup_files, params))
        if ep == "maintenance/backup/prepareBackup" and method == "POST":
            return self._ok({})
        if ep == "maintenance/backup/result" and method == "GET":
            if "viewer" in self.role.lower():
                return self._err(-1005, "Insufficient privilege for backup status.")
            return self._ok({"status": 0, "percent": 100, "errorCode": 0, "backupType": "backup"})
        if ep in ("files/backup", "autoBackup/autoBackupFile") and method == "GET":
            return 200, self.backup_bytes

        m_vg = re.fullmatch(r"hotspot/sites/([^/]+)/voucherGroups", ep)
        if m_vg:
            if method == "GET":
                return self._ok(self._paginate_rows(self.voucher_groups, params))
            if method == "POST":
                if not isinstance(body, Mapping) or not body.get("name"):
                    return self._err(-1001, "voucher group name required.")
                new_id = self._next_id("vg-new")
                created = copy.deepcopy(dict(body))
                created["id"] = new_id
                self.voucher_groups.append(created)
                return self._ok({"id": new_id})

        m_vg_id = re.fullmatch(r"hotspot/sites/([^/]+)/voucherGroups/([^/]+)", ep)
        if m_vg_id:
            gid = m_vg_id.group(2)
            idx = next((i for i, r in enumerate(self.voucher_groups) if str(r.get("id")) == gid), None)
            if idx is None:
                return self._err(-1600, "Voucher group not found.")
            if method == "GET":
                rows = [v for v in self.vouchers if str(v.get("groupId")) == gid]
                return self._ok(self._paginate_rows(rows, params))
            if method == "DELETE":
                self.voucher_groups.pop(idx)
                return self._ok({})

        m_vs = re.fullmatch(r"hotspot/sites/([^/]+)/vouchers", ep)
        if m_vs and method == "GET":
            return self._ok(self._paginate_rows(self.vouchers, params))

        m_v_id = re.fullmatch(r"hotspot/sites/([^/]+)/vouchers/([^/]+)", ep)
        if m_v_id and method == "DELETE":
            vid = m_v_id.group(2)
            idx = next((i for i, r in enumerate(self.vouchers) if str(r.get("id")) == vid), None)
            if idx is None:
                return self._err(-1600, "Voucher not found.")
            self.vouchers.pop(idx)
            return self._ok({})

        return self._err(-1600, f"Unmocked endpoint: {method} {ep}")


class MockControllerHTTPServer:
    """Optional loopback HTTP server wrapper around MockController."""

    def __init__(self, controller: MockController | None = None) -> None:
        self.controller = controller or MockController()
        ctrl = self.controller

        class _Handler(http.server.BaseHTTPRequestHandler):
            def log_message(self, _format: str, *_args: Any) -> None:
                return

            def _handle(self, method: str) -> None:
                length = int(self.headers.get("Content-Length") or "0")
                raw = self.rfile.read(length) if length > 0 else b""
                headers = {k: v for k, v in self.headers.items()}
                status, body = ctrl.request(method, self.path, headers=headers, data=raw)
                self.send_response(status)
                self.send_header("Content-Type", "application/json")
                self.send_header("Content-Length", str(len(body)))
                for c in ctrl.cookie_jar:
                    self.send_header("Set-Cookie", f"{c.name}={c.value}; Path=/")
                self.end_headers()
                self.wfile.write(body)

            def do_GET(self) -> None:
                self._handle("GET")

            def do_POST(self) -> None:
                self._handle("POST")

            def do_PUT(self) -> None:
                self._handle("PUT")

            def do_PATCH(self) -> None:
                self._handle("PATCH")

            def do_DELETE(self) -> None:
                self._handle("DELETE")

        self.server = http.server.ThreadingHTTPServer(("127.0.0.1", 0), _Handler)
        self.thread = threading.Thread(
            target=self.server.serve_forever, kwargs={"poll_interval": 0.01}, daemon=True
        )

    @property
    def base_url(self) -> str:
        host, port = self.server.server_address
        return f"http://{host}:{port}"

    def __enter__(self) -> MockControllerHTTPServer:
        self.thread.start()
        return self

    def __exit__(self, *_exc: Any) -> None:
        self.server.shutdown()
        self.server.server_close()
