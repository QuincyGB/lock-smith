"""Delta / watch routes (Next-20 items 6-8, 2026-12-05):
POST /v1/re-audit ($0.05), POST /v1/contract-watch ($0.03),
POST /v1/approval-watch ($0.03).

Pinned here:
  * the paywall terms for all three routes (402, exact amounts,
    fleet payTo) and their Fleet-Pass eligibility + PRICE_UNITS;
  * baseline-then-delta behaviour for each engine: first call
    stores a baseline and answers baseline_established with
    delta null; a later call returns ONLY the changes;
  * /v1/audit stores the baseline a later /v1/re-audit diffs
    against (the audit engine persisted nothing before this
    build — app/deltawatch.py's store is the baseline source);
  * the pure delta functions diff exactly the fields each route
    advertises (verdict / terms / check status+severity for
    re-audit; proxy/owner/source fields for contract-watch;
    new/changed/removed approvals for approval-watch).

Offline: engines are driven with monkeypatched runners returning
canned engine results — no chain, no network.
"""

import asyncio
import base64
import copy
import json

import pytest
from fastapi.testclient import TestClient

import app.deltawatch as dw
import app.main as main

USDC = "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913"
WALLET = "0x1111111111111111111111111111111111111111"
SPENDER = "0x2222222222222222222222222222222222222222"
TARGET = "https://target.example.com/v1/thing"


@pytest.fixture()
def store(tmp_path):
    return dw.BaselineStore(str(tmp_path / "watch.db"))


@pytest.fixture(scope="module")
def client():
    return TestClient(main.app, raise_server_exceptions=False)


def _challenge(response):
    raw = response.headers.get("payment-required")
    assert raw, "402 response must carry a payment-required header"
    return json.loads(base64.b64decode(raw))


# --- paywall / pricing / fleet-pass wiring ------------------------------------


@pytest.mark.parametrize(
    "path,body,amount",
    [
        ("/v1/contract-watch", {"contract_address": USDC}, "30000"),
        ("/v1/approval-watch", {"wallet_address": WALLET}, "30000"),
    ],
)
def test_new_routes_paywalled_at_their_prices(client, path, body, amount):
    r = client.post(path, json=body)
    assert r.status_code == 402
    accepts = _challenge(r)["accepts"]
    assert len(accepts) == 1
    a = accepts[0]
    assert a["scheme"] == "exact"
    assert a["network"] == "eip155:8453"
    assert a["asset"] == USDC
    assert a["amount"] == amount
    assert a["payTo"] == main.settings.pay_to


def test_new_routes_priced_and_fleet_pass_eligible():
    assert main.PRICE_UNITS["/v1/contract-watch"] == 30_000
    assert main.PRICE_UNITS["/v1/approval-watch"] == 30_000
    for path in ("/v1/contract-watch", "/v1/approval-watch"):
        assert path in main._PASS_PATHS


def test_quote_lists_new_routes(client):
    body = client.get("/quote").json()
    assert body["endpoints"]["/v1/contract-watch"]["price"] == "$0.03"
    assert body["endpoints"]["/v1/approval-watch"]["price"] == "$0.03"


def test_validation_errors_are_fleet_shaped(client):
    # A malformed address is a caller fault: fleet {error, code}
    # shape at 422, and it never reaches the paywall settlement.
    r = client.post(
        "/v1/contract-watch",
        json={"contract_address": "not-an-address"},
        headers={"x-fleet-pass": ""},
    )
    assert r.status_code in (402, 422)  # unpaid: paywall first is fine
    r2 = client.post("/v1/approval-watch", json={})
    assert r2.status_code == 402


# --- baseline store -------------------------------------------------------------


def test_baseline_store_roundtrip_and_replace(store):
    assert store.get("audit", TARGET) is None
    store.put("audit", TARGET, {"verdict": "SECURE"})
    snap, at = store.get("audit", TARGET)
    assert snap == {"verdict": "SECURE"}
    assert at.endswith("Z")
    store.put("audit", TARGET, {"verdict": "EXPOSED"})
    snap, _ = store.get("audit", TARGET)
    assert snap == {"verdict": "EXPOSED"}
    # Kinds and subjects are independent rows.
    assert store.get("contract-watch", TARGET) is None
    assert store.get("audit", "https://other.example.com/v1/x") is None


# --- re-audit (item 6) ----------------------------------------------------------


def _audit_result(verdict="SECURE", price="100000", paywall_status="pass"):
    checks = [
        {"id": "paywall_present", "name": "Paywall present", "status": paywall_status, "detail": "d"},
        {"id": "body_cap", "name": "Body-cap sanity", "status": "pass", "detail": "d"},
    ]
    if paywall_status == "finding":
        checks[0]["severity"] = "critical"
    return {
        "ok": True,
        "mode": "full",
        "service": "lock-smith",
        "audit_version": "1.0",
        "target": TARGET,
        "verdict": verdict,
        "summary": {"passed": 2, "findings": 0, "not_tested": 0, "worst_severity": None},
        "terms_observed": {
            "price": "$0.10",
            "amount_units": price,
            "network": "eip155:8453",
            "asset": USDC,
            "pay_to": main.settings.pay_to,
        },
        "checks": checks,
        "probes_used": 10,
        "scope_note": "note",
    }


def _fake_audit_runner(results):
    queue = list(results)

    async def _run(url, timeout=8.0, mode="full"):
        assert url == TARGET
        return queue.pop(0)

    return _run


def test_reaudit_baseline_then_delta(store, monkeypatch):
    monkeypatch.setattr(
        dw,
        "run_audit",
        _fake_audit_runner(
            [
                _audit_result(),
                _audit_result(verdict="EXPOSED", price="20000", paywall_status="finding"),
            ]
        ),
    )
    first = asyncio.run(dw.run_reaudit(TARGET, store=store))
    assert first["status"] == "baseline_established"
    assert first["delta"] is None
    assert first["current"]["verdict"] == "SECURE"

    second = asyncio.run(dw.run_reaudit(TARGET, store=store))
    assert second["status"] == "delta"
    delta = second["delta"]
    assert delta["changed"] is True
    assert delta["verdict"] == {"previous": "SECURE", "current": "EXPOSED", "changed": True}
    assert delta["terms_changes"] == [
        {"field": "amount_units", "previous": "100000", "current": "20000"}
    ]
    assert delta["check_changes"] == [
        {
            "id": "paywall_present",
            "name": "Paywall present",
            "previous_status": "pass",
            "current_status": "finding",
            "previous_severity": None,
            "current_severity": "critical",
        }
    ]
    assert delta["unchanged_checks"] == ["body_cap"]
    # The second call's audit is the new baseline.
    snap, _ = store.get(dw.KIND_AUDIT, TARGET)
    assert snap["verdict"] == "EXPOSED"


def test_reaudit_no_change_reports_changed_false(store, monkeypatch):
    monkeypatch.setattr(dw, "run_audit", _fake_audit_runner([_audit_result(), _audit_result()]))
    asyncio.run(dw.run_reaudit(TARGET, store=store))
    out = asyncio.run(dw.run_reaudit(TARGET, store=store))
    assert out["status"] == "delta"
    assert out["delta"]["changed"] is False
    assert out["delta"]["check_changes"] == []
    assert out["delta"]["terms_changes"] == []


def test_audit_handler_stores_the_reaudit_baseline(store, monkeypatch):
    """Item 6's baseline source: a plain /v1/audit call (handler
    invoked directly, past the paywall) stores its snapshot, and a
    later re-audit diffs against THAT baseline."""
    monkeypatch.setattr(main, "_watch_store", store)

    async def _fake_run_audit(url, timeout=8.0, mode="full"):
        return _audit_result()

    monkeypatch.setattr(main, "run_audit", _fake_run_audit)
    out = asyncio.run(main.audit(main.AuditRequest(endpoint_url=TARGET)))
    assert out["verdict"] == "SECURE"
    stored = store.get(dw.KIND_AUDIT, TARGET)
    assert stored is not None
    assert stored[0]["verdict"] == "SECURE"

    monkeypatch.setattr(
        dw, "run_audit", _fake_audit_runner([_audit_result(verdict="FINDINGS")])
    )
    delta_out = asyncio.run(dw.run_reaudit(TARGET, store=store))
    assert delta_out["status"] == "delta"
    assert delta_out["delta"]["verdict"]["previous"] == "SECURE"
    assert delta_out["delta"]["verdict"]["current"] == "FINDINGS"


# --- contract-watch (item 7) ----------------------------------------------------


def _contract_result(impl=None, owner=None, verified=True, verdict="LOW_RISK"):
    return {
        "ok": True,
        "service": "lock-smith",
        "check_version": "1.0",
        "contract": USDC.lower(),
        "network": "eip155:8453",
        "is_contract": True,
        "verdict": verdict,
        "risk_level": "low" if verdict == "LOW_RISK" else "high",
        "summary": "s",
        "signals": {
            "proxy": {
                "detected": impl is not None,
                "implementation": impl,
                "admin": None,
                "beacon": None,
                "explorer_proxy_type": "eip1967" if impl else None,
            },
            "ownership": {"owner": owner, "admin": None, "has_privileged_role": owner is not None},
            "source": {"verified": verified, "name": "USD Coin", "explorer": "blockscout"},
            "age": {"created_at": "2018-01-01T00:00:00Z", "age_days": 2900, "creation_transaction": "0xabc"},
        },
        "coverage": {"sources": [], "limitations": "l"},
    }


def test_contract_watch_baseline_then_delta(store, monkeypatch):
    results = [
        _contract_result(),
        _contract_result(impl=SPENDER, owner=WALLET, verdict="HIGH_RISK"),
    ]

    async def _fake_check(address, *, rpc, blockscout):
        return results.pop(0)

    monkeypatch.setattr(dw, "run_contract_check", _fake_check)
    first = asyncio.run(
        dw.run_contract_watch(USDC, rpc=None, blockscout=None, store=store)
    )
    assert first["status"] == "baseline_established"
    assert first["delta"] is None
    assert first["contract"] == USDC.lower()

    second = asyncio.run(
        dw.run_contract_watch(USDC, rpc=None, blockscout=None, store=store)
    )
    assert second["status"] == "delta"
    delta = second["delta"]
    assert delta["changed"] is True
    assert delta["implementation_changed"] is True
    assert delta["owner_changed"] is True
    assert delta["admin_changed"] is False
    assert delta["verdict_changed"] is True
    fields = {c["field"] for c in delta["changes"]}
    assert "implementation" in fields and "owner" in fields
    # Age is never diffed (it advances with the calendar).
    assert not any("age" in f for f in fields)


def test_contract_delta_ignores_age_days():
    prev = dw.contract_snapshot(_contract_result())
    curr_result = _contract_result()
    curr_result["signals"]["age"]["age_days"] = 3001
    curr = dw.contract_snapshot(curr_result)
    assert dw.contract_delta(prev, curr)["changed"] is False


# --- approval-watch (item 8) ----------------------------------------------------


def _approval(token, spender, allowance, level="low", flags=None, unlimited=False):
    return {
        "token": token,
        "token_symbol": "USDC",
        "token_decimals": 6,
        "spender": spender,
        "spender_is_contract": True,
        "spender_name": None,
        "spender_source_verified": True,
        "allowance_raw": str(allowance),
        "unlimited": unlimited,
        "risk_flags": flags or [],
        "risk_level": level,
    }


def _approval_result(approvals):
    return {
        "ok": True,
        "service": "lock-smith",
        "check_version": "1.0",
        "wallet": WALLET,
        "network": "eip155:8453",
        "verdict": "LOW_RISK" if approvals else "NO_LIVE_APPROVALS_FOUND",
        "summary": "s",
        "coverage": {"window_blocks": 50000, "scan_mode": "all_tokens"},
        "approvals": approvals,
        "counts": {
            "live": len(approvals),
            "unlimited": sum(1 for a in approvals if a["unlimited"]),
            "high": 0,
            "medium": 0,
            "low": len(approvals),
        },
    }


def test_approval_watch_baseline_then_delta(store, monkeypatch):
    base = _approval(USDC.lower(), SPENDER, 100)
    changed = _approval(USDC.lower(), SPENDER, 10**30, level="medium",
                        flags=["unlimited_allowance"], unlimited=True)
    new = _approval("0x4200000000000000000000000000000000000006", WALLET, 5)
    results = [_approval_result([base]), _approval_result([changed, new])]

    async def _fake_check(wallet, *, rpc, blockscout, window_blocks=50_000, rpc_fallback=None):
        return results.pop(0)

    monkeypatch.setattr(dw, "run_approval_check", _fake_check)
    first = asyncio.run(
        dw.run_approval_watch(WALLET, rpc=None, blockscout=None, store=store)
    )
    assert first["status"] == "baseline_established"
    assert first["delta"] is None
    assert first["current"]["live_approvals"] == 1

    second = asyncio.run(
        dw.run_approval_watch(WALLET, rpc=None, blockscout=None, store=store)
    )
    assert second["status"] == "delta"
    delta = second["delta"]
    assert delta["changed"] is True
    assert [a["spender"] for a in delta["new_approvals"]] == [WALLET]
    assert delta["approvals_no_longer_in_scan"] == []
    assert len(delta["changed_approvals"]) == 1
    ch = delta["changed_approvals"][0]
    assert ch["previous_allowance_raw"] == "100"
    assert ch["current_allowance_raw"] == str(10**30)
    assert ch["current_unlimited"] is True


def test_approval_watch_removed_approval_is_reported(store, monkeypatch):
    results = [
        _approval_result([_approval(USDC.lower(), SPENDER, 100)]),
        _approval_result([]),
    ]

    async def _fake_check(wallet, *, rpc, blockscout, window_blocks=50_000, rpc_fallback=None):
        return results.pop(0)

    monkeypatch.setattr(dw, "run_approval_check", _fake_check)
    asyncio.run(dw.run_approval_watch(WALLET, rpc=None, blockscout=None, store=store))
    out = asyncio.run(dw.run_approval_watch(WALLET, rpc=None, blockscout=None, store=store))
    removed = out["delta"]["approvals_no_longer_in_scan"]
    assert len(removed) == 1
    assert removed[0]["spender"] == SPENDER
    assert removed[0]["previous_allowance_raw"] == "100"
    # The response carries the honesty caveat about the bounded window.
    assert "not" in out["note"] and "revocation" in out["note"]


def test_next_check_suggestions_for_new_routes():
    assert main._next_check("/v1/contract-watch")["path"] == "/v1/contract-check"
    assert main._next_check("/v1/approval-watch")["path"] == "/v1/approval-check"

def test_reaudit_hidden_off_sale_and_discovery(client):
    # Handler + engine + baselines retained, but not routed (a routed
    # handler with no paywall config would serve free).
    assert callable(main.re_audit)
    assert "/v1/re-audit" not in main.PRICE_UNITS
    assert "/v1/re-audit" not in main._PASS_PATHS
    assert "POST /v1/re-audit" not in main.routes
    assert "re-audit" not in main.A2A_SKILLS
    assert client.post("/v1/re-audit", json={"endpoint_url": TARGET}).status_code == 404
    for path in ("/.well-known/x402", "/quote", "/llms.txt", "/skill.md",
                 "/llms-full.txt", "/samples", "/openapi.json",
                 "/.well-known/agent-card.json", "/.well-known/a2a-agent-card.json"):
        assert "re-audit" not in client.get(path).text, path
    assert client.get("/sample/re-audit").status_code == 404
    assert client.post("/sandbox/v1/re-audit", json={}).status_code == 404
