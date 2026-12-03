"""Unit tests: scenario generation, detection rules, gateway target restrictions, terminal safety."""
import asyncio
import random

import pytest

from app.lab import missions
from app.lab.detection import Detector
from app.lab.gateway import GatewayBlocked, LabGateway
from app.lab.scenarios import CATALOG, REMEDIATIONS, build_node_configs, pick_scenario


def test_scenario_sizes_and_coverage():
    for diff, n in (("easy", 5), ("normal", 7), ("hard", 10)):
        keys = pick_scenario(diff, random.Random(1))
        assert len(keys) == n
        assert {CATALOG[k]["node"] for k in keys} >= {"web-01", "db-01", "test-01"}
    assert len(REMEDIATIONS) == len(CATALOG)


def test_node_config_reflects_remediation():
    st = {"round_id": 1, "vulns": {"web-sqli": {"active": True, "flag": "CLX{x}", "remediated": False}}}
    assert build_node_configs(st)["web-01"]["web"]["vulns"]["sqli"] is True
    st["vulns"]["web-sqli"]["remediated"] = True
    assert build_node_configs(st)["web-01"]["web"]["vulns"]["sqli"] is False
    st["services_off"] = ["test-01:21"]
    assert build_node_configs(st)["test-01"]["services"]["21"]["enabled"] is False


def test_detection_rules():
    d = Detector()
    on = {"sqli_signature": True}
    alerts = d.evaluate({"type": "http_access", "node": "web-01", "src": "1", "path": "/search",
                         "query": "q=%27+OR+1%3D1--", "status": 200, "ts": 1}, on)
    assert any(a["rule"] == "sqli_signature" for a in alerts)
    assert not d.evaluate({"type": "http_access", "node": "web-01", "src": "1", "path": "/search",
                           "query": "q=%27+OR+1%3D1--", "status": 200, "ts": 1}, {"sqli_signature": False})
    hits = []
    for p in range(10):
        hits += d.evaluate({"type": "fw_conn", "node": "db-01", "src": "x", "port": p, "ts": 100 + p * 0.1}, {})
    assert any(a["rule"] == "port_scan" for a in hits)
    hp = d.evaluate({"type": "tcp_connect", "node": "hp-01", "src": "x", "port": 22, "honeypot": True, "ts": 5},
                    {"honeypot_touch": False})
    assert hp and hp[0]["rule"] == "honeypot_touch", "honeypot rule is locked on"


def test_gateway_refuses_non_lab_targets():
    gw = LabGateway(lambda: {})
    for bad in ("8.8.8.8", "192.168.1.1", "10.66.1.5"):
        with pytest.raises(GatewayBlocked):
            gw.validate_ip(bad)
    assert gw.validate_ip("10.66.0.10") == "10.66.0.10"
    with pytest.raises(GatewayBlocked):
        gw.check_node("google.com")
    with pytest.raises(GatewayBlocked):
        asyncio.run(gw.http("web-01", 80, "GET", "http://evil.example/", {}))
    with pytest.raises(GatewayBlocked):
        asyncio.run(gw.http("db-01", 5432, "GET", "/", {}))
    with pytest.raises(GatewayBlocked):
        asyncio.run(gw.tcp_exchange("web-01", 9000, []))  # control port is never reachable


def test_firewall_and_waf_enforced():
    st = {"firewall": [{"id": 1, "node": "test-01", "port": 21}], "waf": True, "attacker_blocked_until": 0}
    gw = LabGateway(lambda: st)
    with pytest.raises(GatewayBlocked):
        asyncio.run(gw.tcp_exchange("test-01", 21, []))
    assert gw.waf_check("/search", {"q": "' UNION SELECT 1,2,3--"})
    assert gw.waf_check("/greet", {"name": "<script>alert(1)</script>"})
    assert gw.waf_check("/search", {"q": "laptop"}) is None


def test_missions_generation():
    ms = missions.generate(["web-sqli", "db-weak-auth"], random.Random(3))
    assert {m["team"] for m in ms} == {"red", "blue"}
    st = {"vulns": {"web-sqli": {"captured": True, "remediated": False}}, "stats": {}, "rules": {}}
    assert missions.check("red:vuln:web-sqli", st) == "done"
    assert missions.check("blue:vuln:web-sqli", st) is None
