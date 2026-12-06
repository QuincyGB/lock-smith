"""Evidence bundle export (Next-20 item 12) — lock-smith report routes.

Opt-in only on /v1/audit, /v1/re-audit, /v1/contract-check: without
``evidence_bundle: true`` responses carry no bundle; with it, the
bundle wraps the exact delivered report with a verifiable SHA-256
over its canonical JSON. This app holds no signing key, so the
signature ships null with the unsigned note.
"""

from __future__ import annotations

import hashlib

import pytest

import app.main as main_module
from app.evidence_bundle import canonical_json
from app.main import AuditRequest, ContractCheckRequest, ReAuditRequest, audit, contract_check, re_audit

TARGET = "https://example.com/v1/paid-thing"
ADDR = "0x0000000000000000000000000000000000000001"
CANNED_AUDIT = {"endpoint_url": TARGET, "verdict": "FINDINGS", "checks": [{"id": "paywall"}]}
CANNED_CONTRACT = {"contract_address": ADDR, "risk": "low", "summary": "ok"}


@pytest.fixture()
def stubbed(monkeypatch):
    async def fake_run_audit(url, timeout=None, mode="full"):
        return dict(CANNED_AUDIT)

    async def fake_run_reaudit(url, store=None, timeout=None):
        return {"endpoint_url": url, "status": "baseline_established", "delta": None,
                "current": dict(CANNED_AUDIT)}

    async def fake_run_contract_check(address, rpc=None, blockscout=None):
        return dict(CANNED_CONTRACT)

    monkeypatch.setattr(main_module, "run_audit", fake_run_audit)
    monkeypatch.setattr(main_module, "run_reaudit", fake_run_reaudit)
    monkeypatch.setattr(main_module, "run_contract_check", fake_run_contract_check)
    monkeypatch.setattr(main_module, "clients_for", lambda settings, http: (None, None, None))


def _check_bundle(result, route):
    bundle = result["evidence_bundle"]
    assert bundle["bundle_version"] == "1.0"
    assert bundle["stall"] == "lock-smith"
    assert bundle["route"] == route
    report = bundle["report"]
    assert report == {k: v for k, v in result.items() if k != "evidence_bundle"}
    assert bundle["report_hash"] == hashlib.sha256(canonical_json(report).encode()).hexdigest()
    assert bundle["signature"] is None
    assert "no signing key" in bundle["signature_note"]


@pytest.mark.asyncio
async def test_audit_default_has_no_bundle(stubbed):
    result = await audit(AuditRequest(endpoint_url=TARGET))
    assert "evidence_bundle" not in result


@pytest.mark.asyncio
async def test_audit_bundle(stubbed):
    result = await audit(AuditRequest(endpoint_url=TARGET, evidence_bundle=True))
    _check_bundle(result, "/v1/audit")


@pytest.mark.asyncio
async def test_re_audit_bundle(stubbed):
    result = await re_audit(ReAuditRequest(endpoint_url=TARGET, evidence_bundle=True))
    _check_bundle(result, "/v1/re-audit")


@pytest.mark.asyncio
async def test_contract_check_bundle(stubbed):
    result = await contract_check(ContractCheckRequest(contract_address=ADDR, evidence_bundle=True))
    _check_bundle(result, "/v1/contract-check")
