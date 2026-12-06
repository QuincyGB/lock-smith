"""A2A payment-gated skill dispatch (Next-20 item 17) — lock-smith.

Same contract as the fleet template: probe messages stay free; a
skill request without payment returns an input-required Task with
the route's x402 accepts under the a2a-x402 extension; a paid
request verifies + settles through the stall's own resource server
(stub facilitator, real SDK client payload from a throwaway key) and
completes with the real check result (check engine stubbed).
"""

from __future__ import annotations

import pytest
from eth_account import Account
from fastapi.testclient import TestClient
from x402.mechanisms.evm.exact.client import ExactEvmScheme as ExactEvmClientScheme
from x402.mechanisms.evm.exact.server import ExactEvmScheme as ExactEvmServerScheme
from x402.mechanisms.evm.signers import EthAccountSigner
from x402.schemas import PaymentPayload, VerifyResponse
from x402.schemas.responses import SettleResponse, SupportedKind, SupportedResponse
from x402.server import x402ResourceServer

import app.main as main_module
from app.a2a import X402_EXTENSION_URI
from app.main import app, settings

client = TestClient(app)

TARGET = "https://example.com/v1/paid-thing"
CANNED = {"endpoint_url": TARGET, "verdict": "SECURE", "checks": []}


class StubFacilitator:
    def __init__(self):
        self.verify_calls = 0
        self.settle_calls = 0

    def get_supported(self) -> SupportedResponse:
        return SupportedResponse(kinds=[
            SupportedKind(x402_version=2, scheme="exact", network="eip155:8453", extra={}),
        ])

    async def verify(self, payload, requirements) -> VerifyResponse:
        self.verify_calls += 1
        return VerifyResponse(is_valid=True, payer="stub-payer")

    async def settle(self, payload, requirements) -> SettleResponse:
        self.settle_calls += 1
        return SettleResponse(success=True, transaction="0xstubtx", network=requirements.network)


@pytest.fixture()
def stubbed_server(monkeypatch):
    facilitator = StubFacilitator()
    server = x402ResourceServer(facilitator)
    server.register("eip155:8453", ExactEvmServerScheme())
    server.initialize()
    monkeypatch.setattr(main_module, "resource_server", server)

    # A2A deliveries now record in the fleet delivery ledger
    # (final pass): stub the hub client at record_delivery, the
    # same stub point the HTTP recording tests use.
    async def fake_record_delivery(payload):
        return {"recorded": True}

    monkeypatch.setattr(
        main_module.delivery_ledger_svc, "record_delivery", fake_record_delivery)

    async def fake_run_audit(url, timeout=None, mode="full"):
        return dict(CANNED)

    monkeypatch.setattr(main_module, "run_audit", fake_run_audit)
    return facilitator


def _skill_message(*, payment=None, skill="audit", params=None):
    meta = {"skill": skill, "params": params or {"endpoint_url": TARGET}}
    if payment is not None:
        meta[X402_EXTENSION_URI] = {"paymentPayload": payment}
    return {
        "jsonrpc": "2.0", "id": "r9", "method": "message/send",
        "params": {"message": {"role": "user", "messageId": "m9",
                               "parts": [{"kind": "text", "text": "audit this"}],
                               "metadata": meta}},
    }


def test_probe_message_unchanged():
    r = client.post("/a2a", json={
        "jsonrpc": "2.0", "id": "p1", "method": "message/send",
        "params": {"message": {"role": "user", "messageId": "m1",
                               "parts": [{"kind": "text", "text": "what do you do?"}]}},
    })
    assert r.status_code == 200
    assert r.json()["result"]["status"]["state"] == "completed"


def test_unpaid_skill_request_returns_payment_required_task(stubbed_server):
    r = client.post("/a2a", json=_skill_message())
    task = r.json()["result"]
    assert task["status"]["state"] == "input-required"
    accepts = task["metadata"][X402_EXTENSION_URI]["paymentRequired"]["accepts"]
    assert len(accepts) == 1
    accept = accepts[0]
    assert accept["scheme"] == "exact"
    assert accept["network"] == "eip155:8453"
    assert accept["amount"] == "100000"  # $0.10 audit price
    assert accept["payTo"] == settings.pay_to
    assert accept["asset"] == "0x833589fCD6eDb6E08f4c7C32D4f71b54bdA02913"
    assert stubbed_server.verify_calls == 0


def test_paid_skill_request_completes_with_real_result(stubbed_server):
    reqs = main_module._a2a_requirements(settings.audit_price_usdc)
    base_req = reqs[0]
    signer = EthAccountSigner(Account.create())
    inner = ExactEvmClientScheme(signer).create_payment_payload(base_req)
    payload = PaymentPayload(x402_version=2, payload=inner, accepted=base_req)
    payment_dict = payload.model_dump(mode="json", by_alias=True)

    r = client.post("/a2a", json=_skill_message(payment=payment_dict))
    task = r.json()["result"]
    assert task["status"]["state"] == "completed"
    data_parts = [p for p in task["artifacts"][0]["parts"] if "data" in p]
    assert data_parts and data_parts[0]["data"]["verdict"] == "SECURE"
    assert stubbed_server.verify_calls == 1
    assert stubbed_server.settle_calls == 1
