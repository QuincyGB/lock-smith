"""Next-20 items 13 + 16 for lock-smith.

Item 13: every priced route's 402 challenge carries the Fleet Pass
value line in the challenge's `fleet-pass` extension — $5 prepaid
credit (StallRow POST /v1/fleet-pass, 90-day expiry) spends at list
price fleet-wide; per-route call math at each route's list price.
Item 16: the app-served agent card declares the a2a-x402 extension.
"""

import base64
import json

from fastapi.testclient import TestClient

from app import main
from app.config import load_settings
from app.discovery import agent_card

A2A_X402_URI = "https://github.com/google-a2a/a2a-x402/v0.1"

# path -> (amount units, calls covered by a $5 pass)
ROUTES = {
    "/v1/audit": ("100000", 50),
    "/v1/approval-check": ("30000", 166),
    "/v1/contract-check": ("100000", 50),
    "/v1/contract-watch": ("30000", 166),
    "/v1/approval-watch": ("30000", 166),
}

PAYLOADS = {
    "/v1/audit": {"resource_url": "https://x.example/v1/y"},
    "/v1/approval-check": {"address": "0x0000000000000000000000000000000000000001"},
    "/v1/contract-check": {"address": "0x0000000000000000000000000000000000000001"},
    "/v1/contract-watch": {"address": "0x0000000000000000000000000000000000000001"},
    "/v1/approval-watch": {"address": "0x0000000000000000000000000000000000000001"},
}


def test_all_challenges_carry_fleet_pass_math():
    client = TestClient(main.app, raise_server_exceptions=False)
    for path, (amount, calls5) in ROUTES.items():
        r = client.post(path, json=PAYLOADS[path])
        assert r.status_code == 402, (path, r.text)
        header = r.headers.get("payment-required")
        assert header, f"{path}: payment-required header missing"
        ch = json.loads(base64.b64decode(header))
        assert r.json() == ch, f"{path}: body must mirror header"
        info = ch["extensions"]["fleet-pass"]["info"]
        if path in {"/v1/approval-check", "/v1/approval-watch", "/v1/audit"}:
            # B compact challenge-only (2026-12-14 header budget)
            assert info == {
                "product": "Fleet Pass",
                "buy": "POST https://stall-row-production.up.railway.app/v1/fleet-pass",
                "pass_price_usd": "5.00",
                "header": "x-fleet-pass",
            }, path
        else:
            line = info["description"]
            assert f"{calls5} calls" in line, (path, line)
            assert "$20" not in line, (path, line)
            assert "90-day" in line and "x-fleet-pass" in line
        # Default aiohttp rejects header lines over 8,190 bytes.
        assert len(header) <= 7_500, (path, len(header))
        bazaar = ch["extensions"]["bazaar"]
        assert bazaar["schema"]["properties"]["output"]["properties"]["example"] == {"type": "object"}
        assert ch["accepts"][0]["amount"] == amount, path
        assert len(ch["resource"]["description"]) <= 500, path


def test_agent_card_declares_a2a_x402():
    card = agent_card(load_settings(), "https://stall.example")
    exts = card["capabilities"]["extensions"]
    assert [e["uri"] for e in exts] == [A2A_X402_URI]
    assert exts[0]["required"] is True
