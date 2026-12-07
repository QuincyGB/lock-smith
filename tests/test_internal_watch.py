"""Fleet-internal watch paths (Next-20 Round 2 item 16):
/v1/internal/contract-watch and /v1/internal/approval-watch serve
StallRow's Watch Subscription runner through the same secret gate
as /v1/internal/audit, calling the paid routes' own handlers."""

import pytest
from fastapi.testclient import TestClient

import app.main as main

CONTRACT_BODY = {"contract_address": "0x940181a94A35A4569E4529A3CDfB74e38FD98631"}
APPROVAL_BODY = {"wallet_address": "0x940181a94A35A4569E4529A3CDfB74e38FD98631"}
PATHS = ["/v1/internal/contract-watch", "/v1/internal/approval-watch"]
BODIES = {
    "/v1/internal/contract-watch": CONTRACT_BODY,
    "/v1/internal/approval-watch": APPROVAL_BODY,
}


@pytest.fixture()
def client():
    return TestClient(main.app, raise_server_exceptions=False)


def _set_secret(value):
    object.__setattr__(main.settings, "fleet_internal_secret", value)


@pytest.mark.parametrize("path", PATHS)
def test_internal_watch_404s_when_secret_unset(client, path):
    _set_secret(None)
    r = client.post(path, json=BODIES[path])
    assert r.status_code == 404


@pytest.mark.parametrize("path", PATHS)
def test_internal_watch_403s_on_wrong_secret(client, path):
    _set_secret("test-secret")
    r = client.post(
        path, json=BODIES[path], headers={"x-fleet-internal-secret": "nope"}
    )
    assert r.status_code == 403


@pytest.mark.parametrize(
    "path,handler_name",
    [
        ("/v1/internal/contract-watch", "contract_watch"),
        ("/v1/internal/approval-watch", "approval_watch"),
    ],
)
def test_internal_watch_serves_paid_handler_with_secret(
    client, monkeypatch, path, handler_name
):
    _set_secret("test-secret")

    async def stub(req):
        return {"status": "baseline_established", "stubbed": handler_name}

    monkeypatch.setattr(main, handler_name, stub)
    r = client.post(
        path, json=BODIES[path], headers={"x-fleet-internal-secret": "test-secret"}
    )
    assert r.status_code == 200
    assert r.json()["stubbed"] == handler_name


def test_internal_watch_absent_from_manifest(client):
    _set_secret("test-secret")
    body = client.get("/.well-known/x402").json()
    urls = [r["resource"] for r in body["resources"]]
    assert not any("internal" in u for u in urls)
