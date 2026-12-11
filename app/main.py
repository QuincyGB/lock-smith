"""LockSmith — x402 endpoint security audits for x402 services.

Paid:   POST /v1/audit   (eight automated security checks, USDC via x402 v2 on Base)
Free:   GET  /, /health, /quote, /.well-known/x402, /skill.md, /llms.txt,
             /.well-known/agent-card.json
        POST /v1/nudge (fleet-health nudge inbox — signed mail, not
        a product) and POST /v1/internal/nudges (owner read, gated
        by the fleet internal secret like /v1/internal/audit)

The audit is observation-only toward the target: LockSmith probes it
WITHOUT paying it, using non-destructive unpaid requests. Automated
security checks — not a penetration test.
"""

from __future__ import annotations

import hmac
import json
import logging
import os

# Some shells/hosts export a no_proxy list containing bracketed IPv6
# entries ("[::1]"). The x402 SDK's httpx-based facilitator client parses
# that list as URLs and dies with "Invalid port: ':1]'", which turns every
# unpaid call into a 500 instead of a 402. Scrub just the bracketed
# entries before any SDK client is constructed. (Fleet-wide fix,
# carried over from RouteVerdict/ListSmith.)
for _var in ("no_proxy", "NO_PROXY"):
    _val = os.environ.get(_var)
    if _val:
        _kept = [e for e in _val.split(",") if "[" not in e and "]" not in e]
        os.environ[_var] = ",".join(_kept)

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.openapi.utils import get_openapi
from fastapi.responses import HTMLResponse, JSONResponse, PlainTextResponse, Response, StreamingResponse
from pydantic import BaseModel, Field
from x402.http import FacilitatorConfig, HTTPFacilitatorClient, PaymentOption, RouteConfig
from x402.http.middleware import fastapi_payment_middleware
from x402.mechanisms.evm.exact.server import ExactEvmScheme
from x402.server import x402ResourceServer

import httpx

from . import nudge as nudge_svc
from .audit import AuditUnavailable, run_audit
from .chain import ChainUnavailable
from .config import load_settings
from .deltawatch import (
    BaselineStore,
    audit_snapshot,
    resolve_watch_path,
    run_approval_watch,
    run_contract_watch,
    run_reaudit,
)
from .duediligence import clients_for, run_approval_check, run_contract_check
from .evidence import (
    COUNTERPARTY_REPORT_PRICE_USD,
    STALLROW_BASE_URL,
    make_evidence,
)
from .nudge import NudgeStore, resolve_nudge_path
from .probe import USER_AGENT, fetch as _probe_fetch, shared_client
from .discovery import (
    OWNERSHIP_PROOFS,
    agent_card,
    approval_extension,
    approval_watch_extension,
    audit_extension,
    contract_extension,
    contract_watch_extension,
    fleet_pass_extension,
    llms_txt,
    reaudit_extension,
    skill_md,
    x402_manifest,
)
from . import a2a as a2a_svc
from .evidence_bundle import attach_evidence_bundle
from . import samples as samples_svc
from . import loop_offer as loop_offer_svc
from . import delivery_ledger as delivery_ledger_svc
from .openapi_examples import add_payment_info, add_worked_examples

log = logging.getLogger("lock-smith")
logging.basicConfig(level=logging.INFO)

settings = load_settings()  # raises if payout wallet is a placeholder

# Fleet-health nudge inbox store (app/nudge.py): signed inbound mail
# in a small sqlite file; path resolution is LOCKSMITH_NUDGE_PATH,
# else a mounted /data volume, else a local file.
_nudge_store = NudgeStore(resolve_nudge_path())

# Delta/watch baseline store (app/deltawatch.py): one stored
# snapshot per (kind, subject) for /v1/re-audit, /v1/contract-watch
# and /v1/approval-watch; /v1/audit also writes its snapshot here
# so a later re-audit can diff against it. Path resolution mirrors
# the nudge store (LOCKSMITH_WATCH_PATH, else /data, else local).
_watch_store = BaselineStore(resolve_watch_path())

# --- x402 wiring -------------------------------------------------------------
# The facilitator is chosen by X402_FACILITATOR_URL alone (plus CDP keys for
# the CDP branch). Cataloging is settlement-driven per facilitator — each
# index lists only settlements through its OWN facilitator:
#   * CDP (api.cdp.coinbase.com, needs CDP_API_KEY_ID/SECRET): CDP Bazaar.
#   * PayAI (facilitator.payai.network, no key for exact): PayAI index.
#   * default keyless ultravioletadao: settles Base, feeds no major index.
# One deployment settles through one facilitator at a time; to appear in
# both indexes, settle at least one call under each configuration.
if settings.use_cdp:
    from .cdp_auth import cdp_facilitator_config

    assert settings.cdp_api_key_id and settings.cdp_api_key_secret
    facilitator = HTTPFacilitatorClient(
        cdp_facilitator_config(settings.cdp_api_key_id, settings.cdp_api_key_secret)
    )
    log.info("facilitator: CDP (Bazaar cataloging path)")
elif settings.use_payai:
    facilitator = HTTPFacilitatorClient(FacilitatorConfig(url=settings.facilitator_url))
    log.info("facilitator: PayAI (PayAI index cataloging path)")
else:
    facilitator = HTTPFacilitatorClient(FacilitatorConfig(url=settings.facilitator_url))
    log.info("facilitator: %s (%s)", settings.facilitator_url, settings.network)

resource_server = x402ResourceServer(facilitator)
resource_server.register(settings.network, ExactEvmScheme())

AUDIT_DESCRIPTION = (
    "Automated security checks for one x402 endpoint — not a penetration "
    "test. Eight non-destructive, unpaid probes: paywall presence, challenge "
    "sanity, garbage and forged (invalid-signature) payment rejection, "
    "exposure surface, error hygiene, body-size cap, discovery consistency. "
    "Returns SECURE / FINDINGS / EXPOSED with a fix note per finding. Use "
    "this when you operate an x402 route and want its locks checked the "
    "way an attacker would rattle them. Handler errors unsettled."
)

# Task-word tags per route, at most five (CDP was observed keeping the first five).
_ROUTE_TAGS = {'/v1/audit': ['x402-security-audit', 'security-audit', 'endpoint-verification', 'paywall', 'preflight'], '/v1/approval-check': ['token-approval-check', 'erc20-allowance', 'wallet-security', 'base'], '/v1/contract-check': ['smart-contract-risk', 'proxy-check', 'contract-audit', 'base'], '/v1/re-audit': ['endpoint-reaudit', 'change-detection', 'security-audit', 'drift'], '/v1/contract-watch': ['contract-monitoring', 'proxy-change', 'change-detection', 'base'], '/v1/approval-watch': ['approval-monitoring', 'erc20-allowance', 'change-detection', 'base']}

APPROVAL_DESCRIPTION = (
    "Reads one Base wallet's risky ERC-20 token approvals: scans "
    "Approval events over a recent block window (default "
    "50,000 blocks), reads the current allowance for each pair found, "
    "and flags unlimited/EOA allowances or "
    "spender contracts whose source is not verified on Blockscout. "
    "Returns per-approval risk flags, counts, and a plain summary. "
    "Read-only. Approvals granted before the window with no "
    "in-window event are not enumerated — the response states its "
    "coverage. Handler errors unsettled."
)

CONTRACT_DESCRIPTION = (
    "Structural risk report for one Base contract: EIP-1967 proxy "
    "implementation/admin/beacon slots, owner() presence, Blockscout "
    "source-verification status, and contract age, with a plain risk "
    "summary. Read-only: it reports only signals actually read "
    "on-chain or from the explorer. It does not simulate trades and "
    "does not audit contract logic, so it cannot prove or rule out "
    "honeypot transfer rules. Handler errors unsettled."
)

REAUDIT_DESCRIPTION = (
    "Re-audit one x402 endpoint and report ONLY what changed since "
    "its last audit: a verdict change, observed challenge-term "
    "changes (price, payTo, network, asset), and per-check status / "
    "severity changes across the same eight non-destructive, unpaid "
    "checks /v1/audit runs. Every /v1/audit call stores its result "
    "as the baseline; with no audit on record, this call runs the "
    "audit, stores the baseline, and answers baseline_established "
    "with delta null. Half audit price. Handler errors unsettled."
)

CONTRACT_WATCH_DESCRIPTION = (
    "Watch one Base contract's mutable risk fields — EIP-1967 proxy "
    "implementation/admin/beacon slots, owner(), and Blockscout "
    "source-verification status, the signals /v1/contract-check "
    "reads. First call stores a baseline snapshot and answers "
    "baseline_established; later calls return only the deltas "
    "(implementation, admin, beacon, owner, verification changes) "
    "against the stored baseline. Read-only. Handler errors unsettled."
)

APPROVAL_WATCH_DESCRIPTION = (
    "Watch one Base wallet's ERC-20 token approvals: the "
    "/v1/approval-check scan (Approval events over a stated recent "
    "block window plus current allowance reads) with a stored "
    "baseline. First call baselines the wallet's live approvals and "
    "answers baseline_established; later calls return only NEW or "
    "CHANGED approvals since the baseline, plus approvals that no "
    "longer appear in the scan. Read-only; the scan is "
    "window-bounded, so absence is not proof of revocation. Handler errors unsettled."
)


def _route_config(path: str, price: str, description: str, extension: dict) -> RouteConfig:
    return RouteConfig(
        resource=f"{settings.canonical_base_url}{path}",
        accepts=[
            PaymentOption(
                scheme="exact",
                pay_to=settings.pay_to,
                price=price,
                network=settings.network,
            )
        ],
        description=description,
        mime_type="application/json",
        service_name=settings.display_name,  # ≤32 chars, forwarded to Bazaar
        tags=_ROUTE_TAGS[path],
        extensions={
            "bazaar": extension,
            "fleet-pass": fleet_pass_extension(
                int(round(float(price.lstrip("$")) * 1_000_000)), price
            ),
        },
    )


routes = {
    "POST /v1/audit": _route_config(
        "/v1/audit",
        settings.audit_price_usdc, AUDIT_DESCRIPTION, audit_extension()
    ),
    "POST /v1/approval-check": _route_config(
        "/v1/approval-check",
        settings.approval_price_usdc, APPROVAL_DESCRIPTION, approval_extension()
    ),
    "POST /v1/contract-check": _route_config(
        "/v1/contract-check",
        settings.contract_price_usdc, CONTRACT_DESCRIPTION, contract_extension()
    ),
    "POST /v1/re-audit": _route_config(
        "/v1/re-audit",
        settings.reaudit_price_usdc, REAUDIT_DESCRIPTION, reaudit_extension()
    ),
    "POST /v1/contract-watch": _route_config(
        "/v1/contract-watch",
        settings.contract_watch_price_usdc,
        CONTRACT_WATCH_DESCRIPTION,
        contract_watch_extension(),
    ),
    "POST /v1/approval-watch": _route_config(
        "/v1/approval-watch",
        settings.approval_watch_price_usdc,
        APPROVAL_WATCH_DESCRIPTION,
        approval_watch_extension(),
    ),
}

# --- app ---------------------------------------------------------------------
app = FastAPI(title="lock-smith", version="1.0.0")

# Public contact for the OpenAPI info block. x402scan / tryponcho read
# info.contact.email for merchant pages and owner contact. Per the W8
# spec section 3b (2026-11-20) the fleet publishes ONE uniform contact
# in its OpenAPI documents -- patrol@verdictrow.com, the same address
# the agent card and manifest already publish; this supersedes the
# personal address published here on 2026-10-26.
CONTACT = {"name": "Verdict Row", "email": "patrol@verdictrow.com"}


def _openapi_with_ownership_proofs():
    """Default OpenAPI document plus the x402scan ownership-proof root
    keys (x-discovery / x-agentcash-provenance). x402scan reads these to
    verify control of the payTo address — see OWNERSHIP_PROOFS in
    discovery.py; removing them un-verifies the listing."""
    if app.openapi_schema:
        return app.openapi_schema
    schema = get_openapi(
        title=app.title, version=app.version, routes=app.routes, contact=CONTACT
    )
    add_worked_examples(schema)
    # AgentCash canonical discovery (W8 spec 3b): paid operations carry
    # x-payment-info + a declared 402 response, derived from settings --
    # the same price / network / payTo the route config above charges.
    def _pay_terms(price: str) -> dict:
        return {
            "amount": price.strip().lstrip("$"),
            "protocols": [
                {"x402": {"scheme": "exact", "network": settings.network, "payTo": settings.pay_to}}
            ],
        }

    add_payment_info(
        schema,
        {
            "/v1/audit": _pay_terms(settings.audit_price_usdc),
            "/v1/approval-check": _pay_terms(settings.approval_price_usdc),
            "/v1/contract-check": _pay_terms(settings.contract_price_usdc),
            "/v1/re-audit": _pay_terms(settings.reaudit_price_usdc),
            "/v1/contract-watch": _pay_terms(settings.contract_watch_price_usdc),
            "/v1/approval-watch": _pay_terms(settings.approval_watch_price_usdc),
        },
        guidance=(
            f"{settings.service_name} sells pay-per-call x402 endpoint security "
            f"audits over the x402 protocol (v2, exact scheme, USDC on "
            f"{settings.network}, payTo {settings.pay_to}). Paid operations are "
            "marked with x-payment-info; call one without payment to receive "
            "the HTTP 402 challenge, pay it with any x402 v2 client, and retry "
            "with the payment proof -- no account or API key. Prices in "
            "x-payment-info are decimal USD and match the live 402 challenge. "
            "Free discovery: GET /.well-known/x402, /quote and /health. "
            "Contact: patrol@verdictrow.com."
        ),
    )
    schema["x-discovery"] = {"ownershipProofs": OWNERSHIP_PROOFS}
    schema["x-agentcash-provenance"] = {"ownershipProofs": OWNERSHIP_PROOFS}
    app.openapi_schema = schema
    return schema


app.openapi = _openapi_with_ownership_proofs

# Build the payment middleware ONCE. Constructing it runs the SDK's
# initialize(), which synchronously fetches the facilitator's /supported
# document over the network — building it per request added a full
# external round-trip, on the event loop, to EVERY request including
# /health and the unpaid 402 challenges (the fleet's 2026-10-24
# latency-variance problem). Same fix as the rest of the fleet.
_payment_middleware = fastapi_payment_middleware(routes, resource_server)


# --- graceful-failure handlers (Next-20 #18) --------------------------------
# Caller faults answer in the fleet's {error, code} shape, naming the
# offending field — FastAPI's default {"detail": [...]} body does not.
# A missing field is named as required, a malformed body as JSON, any
# other violation with its field and expectation. 422 never settles.


@app.exception_handler(RequestValidationError)
async def _validation_error(request: Request, exc: RequestValidationError):
    parts: list[str] = []
    for err in exc.errors():
        names = [str(p) for p in err.get("loc", ()) if isinstance(p, str) and p not in ("body", "query", "path")]
        field = names[-1] if names else "request"
        if err.get("type") == "missing":
            parts.append(f"'{field}' is required")
        elif err.get("type") == "json_invalid":
            parts.append("request body is not valid JSON")
        else:
            parts.append(f"'{field}': {err.get('msg', 'invalid value')}")
    return JSONResponse(
        {"error": "; ".join(parts) or "invalid request", "code": "validation_error"},
        status_code=422,
    )


# Backstop: no bare 500 ever leaves this service. An unexpected failure
# is a fleet-shaped 502 — it never settles, and a Fleet-Pass debit
# behind it has already been refunded by the middleware's exception
# path above.


@app.exception_handler(Exception)
async def _unhandled_error(request: Request, exc: Exception):
    log.exception("unhandled error on %s %s", request.method, request.url.path)
    return JSONResponse(
        {"error": "internal failure", "code": "internal_error"}, status_code=502
    )


_PASS_PATHS = {
    "/v1/audit",
    "/v1/approval-check",
    "/v1/contract-check",
    "/v1/re-audit",
    "/v1/contract-watch",
    "/v1/approval-watch",
}


def _price_units(price: str) -> int:
    """USDC smallest units for a settings price string ("$0.10" ->
    100000) — derived from the same string the x402 route charges,
    never restated by hand."""
    return int(round(float(price.strip().lstrip("$")) * 1_000_000))


# This stall's priced routes and their enforced amounts, derived
# from settings (the values the RouteConfigs above charge).
PRICE_UNITS = {
    "/v1/audit": _price_units(settings.audit_price_usdc),
    "/v1/approval-check": _price_units(settings.approval_price_usdc),
    "/v1/contract-check": _price_units(settings.contract_price_usdc),
    "/v1/re-audit": _price_units(settings.reaudit_price_usdc),
    "/v1/contract-watch": _price_units(settings.contract_watch_price_usdc),
    "/v1/approval-watch": _price_units(settings.approval_watch_price_usdc),
}


# --- loop block delivery layer (Next-20 #1) --------------------------------
# The verdict_row_loop block (app/loop_offer.py) attaches HERE —
# once, at the delivery layer every funding path passes through
# (this middleware owns the per-call payment dispatch and the
# Fleet Pass debit) — so EVERY successful paid delivery on every
# priced route carries it, per-call and Fleet-Pass funded alike.
# The fleet-internal unpaid path calls the handler directly,
# bypassing this middleware, and never carries it.
#
# Guardrails: only POSTs to PRICE_UNITS routes with a 2xx JSON
# response are eligible; error responses (>= 400, plus 2xx bodies
# carrying a top-level "error") and unpaid 402 challenges NEVER
# carry the block. Bodies are never rewritten when they are large
# or streaming: anything over the cap below streams through
# byte-identical. (Next-20 #5 per-wallet memory is scoped to
# StallRow / RouteVerdict / ListSmith — this stall's block is the
# static one.)
_LOOP_MAX_JSON_BYTES = 1_000_000


def _rebuild_response(body: bytes, response, media_type: str | None):
    """A response carrying `body` with the original status and
    headers (minus the framing headers the new body recomputes)."""
    rebuilt = Response(
        content=body,
        status_code=response.status_code,
        media_type=media_type,
        background=response.background,
    )
    for key, value in response.headers.items():
        if key.lower() not in ("content-type", "content-length"):
            rebuilt.headers[key] = value
    return rebuilt


def _mirror_challenge_body(response):
    """Market402 compatibility (2026-11-04): mirror the x402 v2
    challenge into the 402 response BODY.

    The SDK answers unpaid calls with the challenge only in the
    PAYMENT-REQUIRED header and an empty ({}) body. Some machine
    buyers (Market402's self-test — fleet probe harness, Next-20
    #17, found 0/5 stalls passing 2026-11-04) parse the challenge
    from the body in the v1 style and report x402Version / accepts
    / payTo / amount / network all missing. The body set here is
    the header's own decoded challenge object, mirrored at response
    time so body and header can never drift; _rebuild_response
    copies the header itself through untouched. Purely additive:
    non-402 responses, 402s without the header, 402s carrying a
    real body, and any decode failure all pass through unchanged."""
    if response.status_code != 402:
        return response
    header = response.headers.get("payment-required")
    if not header:
        return response
    if getattr(response, "body", None) not in (b"", b"{}"):
        return response
    import base64

    try:
        challenge = json.loads(base64.b64decode(header))
    except Exception:  # noqa: BLE001 — never break a challenge on decode
        return response
    if not isinstance(challenge, dict) or "accepts" not in challenge:
        return response
    return _rebuild_response(
        json.dumps(challenge).encode(), response, "application/json"
    )


async def _attach_loop_offer(request: Request, response):
    """Attach the verdict_row_loop block to a successful paid
    delivery response."""
    if (
        request.method != "POST"
        or request.url.path not in PRICE_UNITS
        or not (200 <= response.status_code < 300)
    ):
        return response
    content_type = response.headers.get("content-type") or ""
    if "application/json" not in content_type:
        return response
    content_length = response.headers.get("content-length")
    if (
        content_length is not None
        and content_length.isdigit()
        and int(content_length) > _LOOP_MAX_JSON_BYTES
    ):
        # Large/streaming delivery: never buffered, never rewritten.
        return response
    chunks: list[bytes] = []
    total = 0
    body_iterator = getattr(response, "body_iterator", None)
    if body_iterator is None:
        # A plain starlette Response carries no body_iterator —
        # only StreamingResponse does. The x402 SDK returns exactly
        # a plain Response after a successful settle (it buffered
        # the handler's body itself to settle, then rebuilt the
        # response from those bytes), so a per-call delivery reaches
        # here in that shape, while pack/pass-funded deliveries
        # arrive as BaseHTTPMiddleware streaming responses. Present
        # the already-buffered body as a one-chunk iterator so the
        # size accounting below runs unchanged for both shapes.
        # (Same fix as stall-row fbf7c48, 2026-11-06 — this stall's
        # loop layer shipped with the streaming-only assumption and
        # was never patched; settled per-call deliveries 502ed
        # here until 2026-11-07.)
        buffered = response.body or b""

        async def _one_chunk():
            if buffered:
                yield buffered

        body_iterator = _one_chunk()
    iterator = body_iterator.__aiter__()
    async for chunk in iterator:
        if isinstance(chunk, str):
            chunk = chunk.encode()
        chunks.append(chunk)
        total += len(chunk)
        if total > _LOOP_MAX_JSON_BYTES:
            # Overflow mid-stream: replay what was read and keep
            # streaming the rest, byte-identical.
            async def _replay():
                for part in chunks:
                    yield part
                async for part in iterator:
                    yield part

            replayed = StreamingResponse(
                _replay(),
                status_code=response.status_code,
                media_type=content_type,
                background=response.background,
            )
            for key, value in response.headers.items():
                if key.lower() != "content-type":
                    replayed.headers[key] = value
            return replayed
    body = b"".join(chunks)
    try:
        data = json.loads(body)
    except Exception:  # noqa: BLE001 — not JSON after all: pass through
        return _rebuild_response(body, response, content_type)
    if not isinstance(data, dict) or "error" in data:
        # Not a delivery dict, or a 2xx error report: no block.
        return _rebuild_response(body, response, content_type)
    loop_offer_svc.attach_loop_offer(data)
    # Evidence completion (W2, 2026-11-22): the handler emitted the
    # evidence block with settlement_tx=None — the settlement receipt
    # only exists now, on this response (the same payment-response
    # header the delivery ledger reads). Fill it when a per-call
    # settlement receipt is present; Fleet-Pass deliveries have no
    # per-call transaction and keep the explicit null.
    evidence = data.get("evidence")
    if isinstance(evidence, dict) and evidence.get("settlement_tx") is None:
        receipt = delivery_ledger_svc.extract_receipt(response)
        if receipt and receipt.get("transaction"):
            evidence["settlement_tx"] = receipt["transaction"]
    return _rebuild_response(
        json.dumps(data).encode(), response, "application/json"
    )


@app.middleware("http")
async def x402_middleware(request: Request, call_next):
    # A call presenting a Fleet Pass id is paid from the pass ledger
    # in StallRow: debit before the handler, refund on failure.
    from . import fleet_pass as _fleet_pass

    debit = await _fleet_pass.debit_for(request, settings.service_name, _PASS_PATHS)
    if isinstance(debit, JSONResponse):
        return debit
    if debit:
        try:
            response = await call_next(request)
        except Exception:
            # A handler that raises must not keep the debit: refund on
            # the exception path too, then let the catch-all handler
            # shape the failure (Next-20 #18).
            await _fleet_pass.refund(debit)
            raise
        if response.status_code >= 400:
            await _fleet_pass.refund(debit)
            return response
        response = await _attach_loop_offer(request, response)
        try:
            await delivery_ledger_svc.record_for_delivery(
                request,
                response,
                service=settings.service_name,
                price_units=PRICE_UNITS,
                facilitator=delivery_ledger_svc.facilitator_label(settings),
                debit_id=debit,
            )
        except Exception:
            # Fail-closed recording (2026-11-07): a delivery whose
            # ledger record cannot be written must not keep the
            # debit either — refund, then fail loudly.
            await _fleet_pass.refund(debit)
            raise
        return response
    response = await _payment_middleware(request, call_next)
    response = _mirror_challenge_body(response)
    response = await _attach_loop_offer(request, response)
    # Fail-closed delivery recording (2026-11-07): the settlement is
    # recorded in the fleet delivery ledger before the delivery is
    # released; a record failure raises and fails the delivery
    # loudly rather than passing as a settled-but-unrecorded sale.
    await delivery_ledger_svc.record_for_delivery(
        request,
        response,
        service=settings.service_name,
        price_units=PRICE_UNITS,
        facilitator=delivery_ledger_svc.facilitator_label(settings),
    )
    return response


# Request-body cap (fleet security standard, audit 2026-10-25): every
# legitimate body in this API is a small JSON document; an uncapped body
# lets a caller stream unbounded bytes at the parser. Chunked bodies
# without a Content-Length are the residual gap (terminated at the edge).
_MAX_BODY_BYTES = 1024 * 1024


@app.middleware("http")
async def _body_cap(request: Request, call_next):
    length = request.headers.get("content-length")
    if length is not None and length.isdigit() and int(length) > _MAX_BODY_BYTES:
        return JSONResponse({"error": "request body too large"}, status_code=413)
    return await call_next(request)


class AuditRequest(BaseModel):
    endpoint_url: str = Field(description="Full URL of the x402 endpoint (paid route) to audit")
    evidence_bundle: bool = Field(
        default=False,
        description="Opt-in (Next-20 item 12): attach an evidence_bundle {report, report_hash, signature} wrapping the delivered report. Default off — responses are byte-identical to before.",
    )
    mode: str = Field(
        default="full",
        pattern="^(full|compact)$",
        description=(
            "Response mode. 'full' (default) returns every check's full "
            "detail prose. 'compact' returns the same audit — same "
            "checks, statuses, terms and summary — with headline "
            "summaries for passing checks and the short scope note, for "
            "buyers who republish or forward the response (listing "
            "samples over ~1.5 KB get dropped by some indexers). "
            "Findings and not_tested checks keep full detail in both "
            "modes."
        ),
    )


def _public_base(request: Request) -> str:
    """Public base URL of this service. Railway terminates TLS at the edge,
    so the request scheme arrives as http — indexers and agents need https."""
    base = str(request.base_url).rstrip("/")
    if base.startswith("http://"):
        base = "https://" + base[len("http://"):]
    return base


LANDING_HTML = """<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>LockSmith — security audits for x402 endpoints</title>
<meta name="description" content="Automated security checks for x402 endpoints — not a penetration test. Eight non-destructive, unpaid probes check the paywall, payment rejection, exposure surface, error hygiene, body caps, and discovery consistency. $0.10 per endpoint.">
<style>
  body { font-family: system-ui, -apple-system, Segoe UI, Roboto, sans-serif;
         max-width: 760px; margin: 40px auto; padding: 0 20px 60px;
         line-height: 1.55; color: #16202a; background: #fbfcfd; }
  h1 { font-size: 2rem; margin-bottom: .2em; }
  .tag { font-size: 1.1rem; color: #33475b; margin-top: 0; }
  code, pre { font-family: ui-monospace, SFMono-Regular, Menlo, monospace; }
  pre { background: #0f1b26; color: #dcebf5; padding: 14px 16px;
        border-radius: 8px; overflow-x: auto; font-size: .85rem; }
  table { border-collapse: collapse; width: 100%; margin: 1em 0; }
  td, th { border-bottom: 1px solid #dde5ec; padding: 6px 8px;
           text-align: left; vertical-align: top; }
  .pill { display: inline-block; background: #e7f0e9; color: #1d5c33;
          border-radius: 999px; padding: 2px 10px; font-size: .85rem; }
  a { color: #0b5cad; }
  .limits { background: #fdf6e5; border: 1px solid #ecd9a0;
            border-radius: 8px; padding: 10px 14px; }
</style>
</head>
<body>
<h1>LockSmith</h1>
<p class="tag">The lock-checker for the x402 Bazaar. Your route's listing
can be perfect and its locks still broken: a paywall that answers unpaid,
a payment gate that waves junk through, a <code>.env</code> file sitting
on the public origin. LockSmith rattles the locks the way an attacker
would — with eight automated, non-destructive, unpaid probes — and hands
back a verdict with a fix note for every finding. <strong>Automated
security checks, not a penetration test.</strong> No accounts, no API
keys: <em>payment is the authentication.</em></p>

<p><span class="pill">Live on Base mainnet</span>
<span class="pill">x402 v2 · exact scheme</span>
<span class="pill">Audit $0.10 per endpoint</span>
<span class="pill">Unpaid probes only — never pays the target</span></p>

<h2>The eight checks</h2>
<table>
  <tr><th>#</th><th>Check</th><th>What it does</th></tr>
  <tr><td>1</td><td>Paywall present</td><td>An unpaid request must draw HTTP 402 with a parseable x402 challenge. A 200 unpaid is EXPOSED.</td></tr>
  <tr><td>2</td><td>Challenge sanity</td><td>The challenge's scheme, network, asset, amount, and payTo must be complete and self-consistent.</td></tr>
  <tr><td>3</td><td>Garbage payment rejected</td><td>Base64-junk payment headers must draw a 402, not content.</td></tr>
  <tr><td>4</td><td>Forged payment rejected</td><td>A structurally valid EIP-3009 authorization with an invalid signature must be rejected.</td></tr>
  <tr><td>5</td><td>Exposure surface</td><td><code>/.env</code>, <code>/.git/config</code>, <code>/debug</code>, <code>/metrics</code>, <code>/admin</code> must not serve real content.</td></tr>
  <tr><td>6</td><td>Error hygiene</td><td>Malformed input must draw clean errors — no stack traces, file paths, SQL, or debug pages.</td></tr>
  <tr><td>7</td><td>Body-cap sanity</td><td>One ~1.1 MiB junk body must be refused, not swallowed or crashed on.</td></tr>
  <tr><td>8</td><td>Discovery consistency</td><td>Published discovery must advertise the route with terms matching the live challenge.</td></tr>
</table>

<h2>How to call it</h2>
<pre>curl -X POST https://lock-smith-production.up.railway.app/v1/audit \\
  -H 'content-type: application/json' \\
  -d '{"endpoint_url":"https://your-service.example.com/v1/route"}'</pre>
<p>Unpaid calls return an HTTP 402 x402 challenge. Pay with any x402 v2
client, retry with the payment header, and the audit comes back. The
target endpoint is probed unpaid and is never charged.</p>

<h2>Endpoints</h2>
<table>
  <tr><th>Route</th><th>Price</th><th>Purpose</th></tr>
  <tr><td><code>POST /v1/audit</code></td><td>$0.10</td><td>Security-audit one x402 endpoint (paid, x402)</td></tr>
  <tr><td><code>POST /v1/approval-check</code></td><td>$0.03</td><td>Risky ERC-20 approval check for one Base wallet (paid, x402)</td></tr>
  <tr><td><code>POST /v1/contract-check</code></td><td>$0.10</td><td>Proxy/ownership/source risk report for one Base contract (paid, x402)</td></tr>
  <tr><td><code>POST /v1/re-audit</code></td><td>$0.05</td><td>Delta re-audit of one x402 endpoint — only what changed since its last audit (paid, x402)</td></tr>
  <tr><td><code>POST /v1/contract-watch</code></td><td>$0.03</td><td>Baseline/delta watch of one Base contract's proxy/owner/source signals (paid, x402)</td></tr>
  <tr><td><code>POST /v1/approval-watch</code></td><td>$0.03</td><td>Baseline/delta watch of one Base wallet's ERC-20 approvals (paid, x402)</td></tr>
  <tr><td><code>GET /quote</code></td><td>free</td><td>Prices, asset, network, pay-to wallet</td></tr>
  <tr><td><code>GET /.well-known/x402</code></td><td>free</td><td>Machine-readable service manifest</td></tr>
  <tr><td><code>GET /skill.md</code></td><td>free</td><td>Documentation written for agents</td></tr>
  <tr><td><code>GET /llms.txt</code></td><td>free</td><td>Compact agent index</td></tr>
  <tr><td><code>GET /health</code></td><td>free</td><td>Liveness</td></tr>
</table>
<p>Source code:
<a href="https://github.com/QuincyGB/lock-smith">github.com/QuincyGB/lock-smith</a>
(public source — the audit battery is deterministic and fully
inspectable, and the test suite ships with it). Sibling services:
<a href="https://github.com/QuincyGB/list-smith">ListSmith</a> (grades
the listing — the shop window) and
<a href="https://github.com/QuincyGB/stall-row">StallRow</a> (the
utility stall row).</p>

<div class="limits">
<strong>Honest limits:</strong> these are automated security checks,
not a penetration test. LockSmith only ever sends unpaid,
non-destructive probes — it cannot judge anything that requires a real
payment to the target, your authorization logic behind the paywall, or
your business logic. A check that could not run is reported as
not_tested, never as a pass. Auditing a non-public address is refused.
</div>
</body>
</html>
"""


A2A_HOW = (
    "POST /v1/audit with {\"resource_url\": \"<x402 endpoint URL>\"} — "
    "$0.10 USDC on Base via x402 v2 (exact scheme) for a read-only "
    "security audit of one endpoint. Also: /v1/approval-check ($0.03), "
    "/v1/contract-check ($0.10), /v1/re-audit ($0.05), "
    "/v1/contract-watch ($0.03), /v1/approval-watch ($0.03). Unpaid "
    "calls return the 402 payment challenge. Free: GET /quote, "
    "GET /health, GET /.well-known/agent-card.json."
)


@app.get("/", response_class=HTMLResponse)
async def landing(request: Request):
    # Content negotiation: browsers (Accept: text/html) keep the landing
    # page; agent clients and marketplace probes, which ask for JSON (or
    # send no HTML preference), get a machine-readable agent document —
    # an HTML-only root reads as "not an agent" to A2A health checks
    # (AgentBazaar, observed 2026-12-06; see app/a2a.py).
    accept = request.headers.get("accept", "")
    if "text/html" not in accept:
        card = agent_card(settings, settings.canonical_base_url)
        return JSONResponse({
            "name": card["name"],
            "description": card["description"],
            "url": card["url"],
            "status": "ok",
            "protocols": ["a2a", "x402"],
            "agent_card": card["url"] + "/.well-known/agent-card.json",
            "health": card["url"] + "/health",
            "how": A2A_HOW,
        })
    return LANDING_HTML


async def _a2a_dispatch(request: Request):
    """A2A JSON-RPC at the root and at /a2a. Non-JSON-RPC POSTs keep the
    pre-A2A behaviour (405, as FastAPI answered before these routes)."""
    try:
        payload = await request.json()
    except Exception:
        return Response(status_code=405)
    if not isinstance(payload, dict) or "method" not in payload:
        return Response(status_code=405)
    card = agent_card(settings, settings.canonical_base_url)
    method = payload.get("method") or ""
    if method in ("message/send", "SendMessage", "message/stream",
                  "SendStreamingMessage"):
        # Payment-gated skill dispatch (Next-20 item 17): a message
        # that names a paid skill is handled there; anything else
        # returns None and keeps the free probe behaviour below.
        handled = await _a2a_skill_dispatch(payload, request)
        if handled is not None:
            return JSONResponse(handled)
    body = a2a_svc.handle_rpc(
        payload,
        name=card["name"],
        description=card["description"],
        how=A2A_HOW,
        version_header=request.headers.get("a2a-version"),
        card_provider=lambda: card,
    )
    return JSONResponse(body)


@app.post("/")
async def root_a2a(request: Request):
    return await _a2a_dispatch(request)


@app.post("/a2a")
async def a2a_endpoint(request: Request):
    return await _a2a_dispatch(request)


@app.get("/health")
async def health():
    return {"ok": True, "service": settings.service_name}


@app.get("/quote")
async def quote():
    """Free: what the paid endpoint costs and where it settles."""
    return {
        "service": settings.service_name,
        "endpoints": {
            "/v1/audit": {"price": settings.audit_price_usdc, "purpose": "security audit of one x402 endpoint"},
            "/v1/approval-check": {"price": settings.approval_price_usdc, "purpose": "risky ERC-20 approval check for one Base wallet"},
            "/v1/contract-check": {"price": settings.contract_price_usdc, "purpose": "proxy/ownership/source risk report for one Base contract"},
            "/v1/re-audit": {"price": settings.reaudit_price_usdc, "purpose": "delta re-audit of one x402 endpoint — only what changed since its last audit"},
            "/v1/contract-watch": {"price": settings.contract_watch_price_usdc, "purpose": "baseline/delta watch of one Base contract's proxy, owner and source-verification signals"},
            "/v1/approval-watch": {"price": settings.approval_watch_price_usdc, "purpose": "baseline/delta watch of one Base wallet's ERC-20 token approvals"},
        },
        "asset": "USDC",
        "network": settings.network,
        "payTo": settings.pay_to,
        "protocol": "x402 v2 (exact scheme)",
    }


@app.get("/.well-known/x402")
async def well_known(request: Request):
    return JSONResponse(x402_manifest(settings, settings.canonical_base_url))


@app.get("/.well-known/402index-verify.txt", response_class=PlainTextResponse)
async def index402_verify():
    # 402index domain-ownership verification: serves the hash of the claim token.
    return "cc4b7be2b8810e36e3078a2e8cd644af752d8f4cbe36417fd942c69087146e8a"


@app.get("/.well-known/aipaygen-x402.txt", response_class=PlainTextResponse)
async def aipaygen_verify():
    # AIPayGen domain-ownership verification: serves the payTo wallet address.
    return settings.pay_to


@app.get("/.well-known/agent-card.json")
async def agent_card_document(request: Request):
    return JSONResponse(agent_card(settings, settings.canonical_base_url))


@app.get("/.well-known/stability-manifest.json")
async def stability_manifest_document():
    # The signed pinned-route stability manifest, served VERBATIM as
    # committed at app/data/stability-manifest.json (generated + signed
    # VM-side by the fleet's stability_manifest.py). Absent file -> 404,
    # never fabricated.
    path = os.path.join(os.path.dirname(__file__), "data", "stability-manifest.json")
    try:
        with open(path, "rb") as f:
            payload = f.read()
    except OSError:
        return JSONResponse({"detail": "Not Found"}, status_code=404)
    return Response(content=payload, media_type="application/json")

@app.get("/.well-known/verdict-row.json")
async def verdict_row_bundle_document():
    # The Fleet Discovery Bundle, served VERBATIM as committed at
    # app/data/verdict-row.json (generated + signed VM-side by the
    # fleet's discovery_bundle.py from route_registry.json). Absent
    # file -> 404, never fabricated.
    path = os.path.join(os.path.dirname(__file__), "data", "verdict-row.json")
    try:
        with open(path, "rb") as f:
            payload = f.read()
    except OSError:
        return JSONResponse({"detail": "Not Found"}, status_code=404)
    return Response(content=payload, media_type="application/json")


@app.get("/.well-known/a2a-agent-card.json")
async def a2a_agent_card_document():
    # The registry-generated A2A dialect card, served VERBATIM as
    # committed at app/data/a2a-agent-card.json (generated VM-side by
    # discovery_bundle.py). The existing /.well-known/agent-card.json
    # is untouched. Absent file -> 404, never fabricated.
    path = os.path.join(os.path.dirname(__file__), "data", "a2a-agent-card.json")
    try:
        with open(path, "rb") as f:
            payload = f.read()
    except OSError:
        return JSONResponse({"detail": "Not Found"}, status_code=404)
    return Response(content=payload, media_type="application/json")

@app.get("/.well-known/gradeability-report.json")
async def gradeability_report_document():
    # The Gradeability Self-Test Report, served VERBATIM as committed
    # at app/data/gradeability-report.json (generated + signed VM-side
    # by the fleet's gradeability_report.py from live discovery, fresh
    # unpaid probes, and the standing checker's state). Absent file ->
    # 404, never fabricated.
    path = os.path.join(os.path.dirname(__file__), "data", "gradeability-report.json")
    try:
        with open(path, "rb") as f:
            payload = f.read()
    except OSError:
        return JSONResponse({"detail": "Not Found"}, status_code=404)
    return Response(content=payload, media_type="application/json")



@app.get("/skill.md", response_class=PlainTextResponse)
async def skill(request: Request):
    return skill_md(settings, _public_base(request))


@app.get("/llms.txt", response_class=PlainTextResponse)
async def llms(request: Request):
    return llms_txt(settings, _public_base(request))


@app.get("/llms-full.txt", response_class=PlainTextResponse)
async def llms_full_document():
    # llms-full.txt, served VERBATIM as committed at
    # app/data/llms-full.txt (generated VM-side by the fleet's
    # llms_full.py from route_registry.json + this stall's served
    # discovery/OpenAPI). Absent file -> 404, never fabricated.
    path = os.path.join(os.path.dirname(__file__), "data", "llms-full.txt")
    try:
        with open(path, "rb") as f:
            payload = f.read()
    except OSError:
        return JSONResponse({"detail": "Not Found"}, status_code=404)
    return PlainTextResponse(payload.decode("utf-8"))


@app.get("/samples")
async def samples_index_route():
    """Free: index of this stall's sample responses (one per priced
    route), each labelled recorded vs schema-example with its target
    and recorded_at. Static committed data — never live."""
    return JSONResponse(samples_svc.index())


@app.get("/sample/{slug}")
async def sample_route(slug: str):
    """Free: one sample response body, served verbatim from the
    committed sample file. Carries sample=true + live=false in-band."""
    body = samples_svc.get(slug)
    if body is None:
        return JSONResponse({"detail": "Not Found"}, status_code=404)
    return JSONResponse(body)


@app.post("/v1/internal/audit")
async def audit_internal(req: AuditRequest, request: Request):
    """Fleet-internal unpaid path for StallRow's /v1/orchestrate.
    Secret discipline mirrors Token Verdict's RapidAPI route:
    FLEET_INTERNAL_SECRET unset = 404, wrong secret = 403. Absent
    from the x402 routes dict and every discovery surface."""
    secret = settings.fleet_internal_secret
    if not secret:
        return JSONResponse({"detail": "Not Found"}, status_code=404)
    presented = request.headers.get("x-fleet-internal-secret", "")
    if not hmac.compare_digest(presented, secret):
        return JSONResponse({"error": "forbidden"}, status_code=403)
    return await audit(req)



# --- Nudge inbox ------------------------------------------------------------------
# The two-way leg of Fleet Check (app/nudge.py; spec:
# x402-loop-kits/nudge-inbox.md). POST /v1/nudge is FREE — inbound
# mail is not a product, and it is absent from the x402 `routes`
# dict and every priced surface, so the priced route count does
# not move. Every message is EIP-191-signed; unsigned or
# wrongly-signed mail is a clean 4xx, never a 5xx. The owner reads
# the inbox through the fleet-internal gate, same discipline as
# /v1/internal/audit: secret unset = 404, wrong secret = 403.

class NudgeInboxReadRequest(BaseModel):
    limit: int = Field(default=50, ge=1, le=500)


async def _stall_pay_to(stall: str) -> str | None:
    """The payTo a stall's own discovery doc publishes — the
    opt-out verifier's ground truth for who controls that stall.
    Fetched under this service's probe discipline (app/probe.py):
    SSRF-checked, redirect hops re-checked, body read capped."""
    try:
        status, _headers, body = await _probe_fetch(
            shared_client(),
            "GET",
            f"{stall.rstrip('/')}/.well-known/x402",
            {"user-agent": USER_AGENT, "accept": "application/json"},
            settings.fetch_timeout_s,
        )
    except Exception:  # noqa: BLE001 — an unreadable doc proves nothing
        return None
    if status != 200 or not body:
        return None
    try:
        doc = json.loads(body)
    except ValueError:
        return None
    pay_to = doc.get("payTo") if isinstance(doc, dict) else None
    return pay_to if isinstance(pay_to, str) else None


@app.post("/v1/nudge")
async def nudge_inbox(request: Request):
    """Receive one fleet-health nudge (or opt-out). The message is
    validated structurally, then its signature must recover to the
    claimed sender wallet, then — for nudges — the per-sender rate
    limit applies. Verified nudges are stored deduped; opt-outs
    must be signed by the payTo the named stall's own discovery
    doc publishes, and are recorded for the sender engine."""
    try:
        raw = await request.body()
        message = json.loads(raw) if raw else None
    except ValueError:
        return JSONResponse(
            {"error": "body must be a JSON object"}, status_code=400
        )
    try:
        nudge_svc.validate_message(message)
        nudge_svc.verify_sender(message)
    except nudge_svc.NudgeError as e:
        return JSONResponse({"error": str(e)}, status_code=e.http_status)
    if message["kind"] == nudge_svc.KIND_OPT_OUT:
        pay_to = await _stall_pay_to(message["stall"])
        if pay_to is None:
            return JSONResponse(
                {
                    "error": "could not read the stall's discovery "
                    "doc to verify payTo control"
                },
                status_code=422,
            )
        if pay_to.lower() != message["sender"].lower():
            return JSONResponse(
                {
                    "error": "opt-out must be signed by the stall's "
                    "published payTo wallet"
                },
                status_code=403,
            )
        _nudge_store.record_optout(message["stall"], message["sender"])
        return {
            "ok": True,
            "kind": message["kind"],
            "opted_out": message["stall"].rstrip("/"),
        }
    if not nudge_svc.RATE_LIMITER.allow(
        message["sender"], nudge_svc.rate_limit_per_hour()
    ):
        return JSONResponse(
            {"error": "rate limit: too many nudges from this sender"},
            status_code=429,
        )
    stored = _nudge_store.store_nudge(message, nudge_svc.dedupe_key(message))
    return {
        "ok": True,
        "kind": message["kind"],
        "stored": stored,
        "duplicate": not stored,
    }


@app.post("/v1/internal/nudges")
async def nudge_inbox_read(
    req: NudgeInboxReadRequest | None = None, request: Request = None
):
    """Owner read of the nudge inbox: stored nudges (newest first)
    plus the opt-out registry. Fleet-internal secret gate, mirroring
    /v1/internal/audit exactly."""
    secret = settings.fleet_internal_secret
    if not secret:
        return JSONResponse({"detail": "Not Found"}, status_code=404)
    presented = request.headers.get("x-fleet-internal-secret", "")
    if not hmac.compare_digest(presented, secret):
        return JSONResponse({"error": "forbidden"}, status_code=403)
    limit = req.limit if req is not None else 50
    return {
        "count": _nudge_store.nudge_count(),
        "nudges": _nudge_store.list_nudges(limit),
        "optouts": _nudge_store.list_optouts(),
    }


# --- delivery extras: next_check + evidence (W2, 2026-11-22) ------------------
# Every paid response on this stall carries both blocks. Handlers add
# them here (input_hash + timestamp are handler-time facts);
# settlement_tx is filled by the delivery layer above once the x402
# SDK's settlement receipt exists (see _attach_loop_offer).


def _next_check(route_path: str) -> dict:
    """One suggested follow-up route per paid route, priced from the
    same settings the routes charge (the StallRow suggestion mirrors
    stall-row's PRICE_UNITS — see app/evidence.py)."""
    if route_path == "/v1/audit":
        return {
            "name": "approval-check",
            "path": "/v1/approval-check",
            "price_usd": float(settings.approval_price_usdc.strip().lstrip("$")),
        }
    if route_path == "/v1/approval-check":
        return {
            "name": "counterparty-report",
            "service": "stall-row",
            "path": "/v1/counterparty-report",
            "url": f"{STALLROW_BASE_URL}/v1/counterparty-report",
            "price_usd": COUNTERPARTY_REPORT_PRICE_USD,
        }
    if route_path == "/v1/re-audit":
        return {
            "name": "audit",
            "path": "/v1/audit",
            "price_usd": float(settings.audit_price_usdc.strip().lstrip("$")),
        }
    if route_path == "/v1/contract-watch":
        return {
            "name": "contract-check",
            "path": "/v1/contract-check",
            "price_usd": float(settings.contract_price_usdc.strip().lstrip("$")),
        }
    if route_path == "/v1/approval-watch":
        return {
            "name": "approval-check",
            "path": "/v1/approval-check",
            "price_usd": float(settings.approval_price_usdc.strip().lstrip("$")),
        }
    return {
        "name": "approval-check",
        "path": "/v1/approval-check",
        "price_usd": float(settings.approval_price_usdc.strip().lstrip("$")),
    }


def _finalize(result: dict, route_path: str, canonical_input: dict) -> dict:
    """Attach next_check + evidence to a successful paid delivery."""
    result["next_check"] = _next_check(route_path)
    result["evidence"] = make_evidence(canonical_input)
    return result


@app.post("/v1/audit")
async def audit(req: AuditRequest):
    """Paid endpoint — unreachable until the x402 middleware verifies payment."""
    endpoint_url = req.endpoint_url.strip()
    try:
        result = await run_audit(endpoint_url, timeout=settings.fetch_timeout_s, mode=req.mode)
    except ValueError as e:
        # Invalid input (bad URL / non-public target). 422 never settles.
        return JSONResponse({"error": str(e)}, status_code=422)
    except AuditUnavailable as e:
        # Target unreachable / probe failure. 502 never settles.
        return JSONResponse({"error": f"audit unavailable: {e}"}, status_code=502)
    except Exception:  # noqa: BLE001 — never leak tracebacks to callers
        log.exception("audit failed for %s", endpoint_url)
        return JSONResponse({"error": "audit failed"}, status_code=502)
    # Store this audit's snapshot as the /v1/re-audit baseline
    # (Next-20 item 6: the audit engine persisted nothing before
    # this build). Auxiliary to the delivery — a store failure is
    # logged, never allowed to fail a paid audit; the next
    # re-audit would simply establish a fresh baseline.
    try:
        _watch_store.put("audit", endpoint_url, audit_snapshot(result))
    except Exception:  # noqa: BLE001 — baseline storage is auxiliary
        log.exception("audit baseline store failed for %s", endpoint_url)
    result = _finalize(result, "/v1/audit", {"endpoint_url": endpoint_url, "mode": req.mode})
    if req.evidence_bundle:
        result = attach_evidence_bundle(result, stall=settings.service_name, route="/v1/audit")
    return result


# --- due-diligence routes (W2 build, 2026-11-22) ------------------------------

_ADDRESS_PATTERN = r"^0x[0-9a-fA-F]{40}$"


class ApprovalCheckRequest(BaseModel):
    wallet_address: str = Field(
        pattern=_ADDRESS_PATTERN,
        description="Base wallet address (0x-prefixed, 20 bytes) whose ERC-20 token approvals to check",
    )


class ContractCheckRequest(BaseModel):
    evidence_bundle: bool = Field(
        default=False,
        description="Opt-in (Next-20 item 12): attach an evidence_bundle {report, report_hash, signature} wrapping the delivered report. Default off — responses are byte-identical to before.",
    )
    contract_address: str = Field(
        pattern=_ADDRESS_PATTERN,
        description="Base contract address (0x-prefixed, 20 bytes) to assess for proxy/ownership/source risk",
    )


@app.post("/v1/approval-check")
async def approval_check(req: ApprovalCheckRequest):
    """Paid endpoint — unreachable until the x402 middleware verifies payment."""
    try:
        async with httpx.AsyncClient(timeout=25.0) as http:
            rpc, blockscout, rpc_fallback = clients_for(settings, http)
            result = await run_approval_check(
                req.wallet_address,
                rpc=rpc,
                blockscout=blockscout,
                window_blocks=settings.approval_window_blocks,
                rpc_fallback=rpc_fallback,
            )
    except ValueError as e:
        return JSONResponse({"error": str(e)}, status_code=422)
    except ChainUnavailable as e:
        # Chain/explorer read failure. 502 never settles.
        return JSONResponse({"error": f"approval check unavailable: {e}"}, status_code=502)
    except Exception:  # noqa: BLE001 — never leak tracebacks to callers
        log.exception("approval check failed for %s", req.wallet_address)
        return JSONResponse({"error": "approval check failed"}, status_code=502)
    return _finalize(
        result, "/v1/approval-check", {"wallet_address": req.wallet_address.lower()}
    )


@app.post("/v1/contract-check")
async def contract_check(req: ContractCheckRequest):
    """Paid endpoint — unreachable until the x402 middleware verifies payment."""
    try:
        async with httpx.AsyncClient(timeout=25.0) as http:
            rpc, blockscout, _rpc_fallback = clients_for(settings, http)
            result = await run_contract_check(
                req.contract_address, rpc=rpc, blockscout=blockscout
            )
    except ValueError as e:
        return JSONResponse({"error": str(e)}, status_code=422)
    except ChainUnavailable as e:
        return JSONResponse({"error": f"contract check unavailable: {e}"}, status_code=502)
    except Exception:  # noqa: BLE001 — never leak tracebacks to callers
        log.exception("contract check failed for %s", req.contract_address)
        return JSONResponse({"error": "contract check failed"}, status_code=502)
    result = _finalize(
        result, "/v1/contract-check", {"contract_address": req.contract_address.lower()}
    )
    if req.evidence_bundle:
        result = attach_evidence_bundle(result, stall=settings.service_name, route="/v1/contract-check")
    return result


# --- delta / watch routes (Next-20 items 6-8, 2026-12-05) -------------------
# Repeat-buyer delta shapes of the three routes above, engines in
# app/deltawatch.py. Baselines live in the watch store (one snapshot
# per subject, replaced after each call's delta is computed).


class ReAuditRequest(BaseModel):
    endpoint_url: str = Field(description="Full URL of the x402 endpoint (paid route) to re-audit")
    evidence_bundle: bool = Field(
        default=False,
        description="Opt-in (Next-20 item 12): attach an evidence_bundle {report, report_hash, signature} wrapping the delivered report. Default off — responses are byte-identical to before.",
    )


@app.post("/v1/re-audit")
async def re_audit(req: ReAuditRequest):
    """Paid endpoint — unreachable until the x402 middleware verifies payment."""
    endpoint_url = req.endpoint_url.strip()
    try:
        result = await run_reaudit(
            endpoint_url, store=_watch_store, timeout=settings.fetch_timeout_s
        )
    except ValueError as e:
        return JSONResponse({"error": str(e)}, status_code=422)
    except AuditUnavailable as e:
        return JSONResponse({"error": f"re-audit unavailable: {e}"}, status_code=502)
    except Exception:  # noqa: BLE001 — never leak tracebacks to callers
        log.exception("re-audit failed for %s", endpoint_url)
        return JSONResponse({"error": "re-audit failed"}, status_code=502)
    result = _finalize(result, "/v1/re-audit", {"endpoint_url": endpoint_url})
    if req.evidence_bundle:
        result = attach_evidence_bundle(result, stall=settings.service_name, route="/v1/re-audit")
    return result


class ContractWatchRequest(BaseModel):
    contract_address: str = Field(
        pattern=_ADDRESS_PATTERN,
        description="Base contract address (0x-prefixed, 20 bytes) to watch for proxy/owner/source changes",
    )


@app.post("/v1/contract-watch")
async def contract_watch(req: ContractWatchRequest):
    """Paid endpoint — unreachable until the x402 middleware verifies payment."""
    try:
        async with httpx.AsyncClient(timeout=25.0) as http:
            rpc, blockscout, _rpc_fallback = clients_for(settings, http)
            result = await run_contract_watch(
                req.contract_address, rpc=rpc, blockscout=blockscout, store=_watch_store
            )
    except ValueError as e:
        return JSONResponse({"error": str(e)}, status_code=422)
    except ChainUnavailable as e:
        return JSONResponse({"error": f"contract watch unavailable: {e}"}, status_code=502)
    except Exception:  # noqa: BLE001 — never leak tracebacks to callers
        log.exception("contract watch failed for %s", req.contract_address)
        return JSONResponse({"error": "contract watch failed"}, status_code=502)
    return _finalize(
        result, "/v1/contract-watch", {"contract_address": req.contract_address.lower()}
    )


class ApprovalWatchRequest(BaseModel):
    wallet_address: str = Field(
        pattern=_ADDRESS_PATTERN,
        description="Base wallet address (0x-prefixed, 20 bytes) whose ERC-20 token approvals to watch",
    )


@app.post("/v1/approval-watch")
async def approval_watch(req: ApprovalWatchRequest):
    """Paid endpoint — unreachable until the x402 middleware verifies payment."""
    try:
        async with httpx.AsyncClient(timeout=25.0) as http:
            rpc, blockscout, rpc_fallback = clients_for(settings, http)
            result = await run_approval_watch(
                req.wallet_address,
                rpc=rpc,
                blockscout=blockscout,
                window_blocks=settings.approval_window_blocks,
                rpc_fallback=rpc_fallback,
                store=_watch_store,
            )
    except ValueError as e:
        return JSONResponse({"error": str(e)}, status_code=422)
    except ChainUnavailable as e:
        return JSONResponse({"error": f"approval watch unavailable: {e}"}, status_code=502)
    except Exception:  # noqa: BLE001 — never leak tracebacks to callers
        log.exception("approval watch failed for %s", req.wallet_address)
        return JSONResponse({"error": "approval watch failed"}, status_code=502)
    return _finalize(
        result, "/v1/approval-watch", {"wallet_address": req.wallet_address.lower()}
    )


# --- fleet-internal watch paths (Next-20 Round 2 item 16) -------------------
# StallRow's Watch Subscriptions run the two watch engines on a
# cadence. The cross-stall call rides the fleet's standing internal
# mechanism — the same secret-gated /v1/internal/* shape as
# /v1/internal/audit (secret unset = 404, wrong secret = 403) — and
# calls the paid routes' own handlers, so a subscription check IS a
# watch call: same engine, same baseline store, same delta shape.
# Absent from the x402 routes dict and every discovery surface.


def _internal_gate(request: Request) -> JSONResponse | None:
    """None = admitted, else the refusal response, exactly as
    /v1/internal/audit's inline gate."""
    secret = settings.fleet_internal_secret
    if not secret:
        return JSONResponse({"detail": "Not Found"}, status_code=404)
    presented = request.headers.get("x-fleet-internal-secret", "")
    if not hmac.compare_digest(presented, secret):
        return JSONResponse({"error": "forbidden"}, status_code=403)
    return None


@app.post("/v1/internal/contract-watch")
async def contract_watch_internal(req: ContractWatchRequest, request: Request):
    """Fleet-internal unpaid path for StallRow's Watch
    Subscriptions: the subscription runner's check engine call."""
    refusal = _internal_gate(request)
    if refusal is not None:
        return refusal
    return await contract_watch(req)


@app.post("/v1/internal/approval-watch")
async def approval_watch_internal(req: ApprovalWatchRequest, request: Request):
    """Fleet-internal unpaid path for StallRow's Watch
    Subscriptions: the subscription runner's check engine call."""
    refusal = _internal_gate(request)
    if refusal is not None:
        return refusal
    return await approval_watch(req)


# --- sandbox twins (Next-20 #19) -------------------------------------------
# Free rehearsal twins of every priced route, registered after all
# priced routes exist (twins bind to their request models). Twin
# paths are absent from PRICE_UNITS: no paywall, no pack/pass
# debit, no loop block, no payer-memory record.


# --- A2A payment-gated skill dispatch (Next-20 item 17) ---------------------
# message/send requests that name one of this stall's paid skills are
# bought through the a2a-x402 extension (app/a2a.py holds the wire
# conventions): unpaid -> input-required Task carrying the route's
# payment requirements (built by the SAME x402 resource server that
# serves the HTTP 402); paid -> verified + settled through that same
# resource server/facilitator, then dispatched INTERNALLY to the
# route's own handler; Fleet Pass -> debited via the StallRow ledger
# exactly as the HTTP middleware debits it, refunded on failure.
# Plain probe messages never reach here (parse returns None) and keep
# the free intro behaviour in handle_rpc.

from pydantic import ValidationError
from x402.schemas import PaymentPayload, ResourceInfo
from x402.schemas.config import ResourceConfig

A2A_SKILLS = {
    "audit": {"route": "/v1/audit", "price": settings.audit_price_usdc,
              "model": AuditRequest, "handler": audit},
    "approval-check": {"route": "/v1/approval-check", "price": settings.approval_price_usdc,
                       "model": ApprovalCheckRequest, "handler": approval_check},
    "contract-check": {"route": "/v1/contract-check", "price": settings.contract_price_usdc,
                       "model": ContractCheckRequest, "handler": contract_check},
    "re-audit": {"route": "/v1/re-audit", "price": settings.reaudit_price_usdc,
                 "model": ReAuditRequest, "handler": re_audit},
    "contract-watch": {"route": "/v1/contract-watch", "price": settings.contract_watch_price_usdc,
                       "model": ContractWatchRequest, "handler": contract_watch},
    "approval-watch": {"route": "/v1/approval-watch", "price": settings.approval_watch_price_usdc,
                       "model": ApprovalWatchRequest, "handler": approval_watch},
}


def _a2a_accepts(price: str):
    """The accepts this stall's RouteConfigs carry: Base exact only."""
    return [PaymentOption(scheme="exact", pay_to=settings.pay_to,
                          price=price, network=settings.network)]


def _a2a_requirements(price: str):
    """PaymentRequirements for a route price, from the same accepts
    the HTTP RouteConfig carries."""
    reqs = []
    for opt in _a2a_accepts(price):
        reqs.extend(resource_server.build_payment_requirements(
            ResourceConfig(scheme=opt.scheme, network=opt.network,
                           pay_to=opt.pay_to, price=opt.price)))
    return reqs


async def _a2a_run_handler(entry, req_obj, request=None):
    """Invoke the route handler internally; normalize to (body, status)."""
    if entry.get("needs_request"):
        result = await entry["handler"](req_obj, request)
    else:
        result = await entry["handler"](req_obj)
    if isinstance(result, JSONResponse):
        try:
            body = json.loads(result.body.decode()) if result.body else {}
        except Exception:  # noqa: BLE001 — a non-JSON error body still fails the task
            body = {"error": "handler returned a non-JSON error body"}
        return body, result.status_code
    if isinstance(result, dict):
        return result, 200
    return {"error": "unexpected handler result"}, 502


def _a2a_reply(req_id, task):
    return {"jsonrpc": "2.0", "id": req_id, "result": task}


async def _a2a_payment_required(entry, parsed, v1, request, req_id, note=None):
    reqs = _a2a_requirements(entry["price"])
    pr = await resource_server.create_payment_required_response(
        requirements=reqs,
        resource=ResourceInfo(
            url=f"{_public_base(request)}{entry['route']}",
            description=f"A2A skill dispatch for {entry['route']}",
            mime_type="application/json",
        ),
    )
    task = a2a_svc.payment_required_task(
        skill=parsed["skill"],
        skill_params=parsed["params"],
        payment_required=pr.model_dump(mode="json", by_alias=True),
        v1=v1,
        note=note,
    )
    return _a2a_reply(req_id, task)



async def _a2a_record_delivery(entry, *, payer, tx, network, funding, ref, request):
    """Record one A2A delivery in the fleet delivery ledger (the
    HTTP middleware never sees this internal dispatch). Same hub
    store, same payload shape as an HTTP delivery of this route,
    plus channel="a2a". Fail-closed like the middleware: a record
    failure raises and the delivery fails loudly."""
    await delivery_ledger_svc.record_a2a_delivery(
        service=settings.service_name,
        route=entry["route"],
        amount_units=PRICE_UNITS[entry["route"]],
        payer=payer, tx=tx, network=network, funding=funding, ref=ref,
        request=request,
        facilitator=delivery_ledger_svc.facilitator_label(settings),
    )


async def _a2a_pass_dispatch(entry, parsed, req_obj, v1, req_id, request=None):
    """Fleet Pass funding: debit via the StallRow ledger (the same
    endpoint app/fleet_pass.py uses for HTTP calls), refund on any
    delivery failure — never a charge for our failure."""
    from . import fleet_pass as _fleet_pass

    pass_id = parsed["fleet_pass"]
    try:
        async with httpx.AsyncClient(timeout=10.0) as client:
            resp = await client.post(
                f"{_fleet_pass.LEDGER_URL}/v1/fleet-pass/debit",
                json={"pass_id": pass_id, "service": settings.service_name,
                      "route": entry["route"]},
            )
    except httpx.HTTPError:
        return _a2a_reply(req_id, a2a_svc.failed_task(
            "fleet pass ledger unreachable; pay per call instead", v1))
    if resp.status_code != 200:
        try:
            detail = resp.json().get("error", "fleet pass refused")
        except ValueError:
            detail = "fleet pass refused"
        return _a2a_reply(req_id, a2a_svc.failed_task(
            f"fleet pass refused: {detail}", v1))
    debit_id = resp.json()["debit_id"]
    try:
        result, status = await _a2a_run_handler(entry, req_obj, request)
    except Exception:  # noqa: BLE001 — refund, then fail the task
        await _fleet_pass.refund(debit_id)
        log.exception("a2a pass-funded dispatch failed for %s", entry["route"])
        return _a2a_reply(req_id, a2a_svc.failed_task("check failed", v1))
    if status >= 400:
        await _fleet_pass.refund(debit_id)
        return _a2a_reply(req_id, a2a_svc.failed_task(
            f"check failed ({status}): {result.get('error', 'error')}", v1))
    try:
        await _a2a_record_delivery(
            entry, payer=f"fleet-pass:{pass_id}", tx=None, network=None,
            funding="fleet_pass", ref=debit_id, request=request)
    except Exception:
        # Fail-closed recording, mirroring the HTTP pass path: a
        # delivery whose ledger record cannot be written must not
        # keep the debit either — refund, then fail loudly.
        await _fleet_pass.refund(debit_id)
        raise
    return _a2a_reply(req_id, a2a_svc.completed_task(
        skill=parsed["skill"], result=result, v1=v1,
        settlement={"funding": "fleet-pass", "debit_id": debit_id}))


async def _a2a_paid_dispatch(entry, parsed, req_obj, v1, request, req_id):
    """x402 funding: verify + settle through the stall's own resource
    server (the facilitator machinery behind the HTTP paywall). The
    check runs between verify and settle, mirroring the HTTP flow —
    a failed check never settles."""
    reqs = _a2a_requirements(entry["price"])
    try:
        payload_obj = PaymentPayload.model_validate(parsed["payment"])
    except ValidationError:
        return await _a2a_payment_required(
            entry, parsed, v1, request, req_id,
            note="payment payload was malformed; pay this fresh challenge instead")
    accepted = payload_obj.accepted
    match = None
    for r in reqs:
        if accepted is None:
            break
        if (accepted.scheme == r.scheme and accepted.network == r.network
                and str(accepted.amount) == str(r.amount)
                and (accepted.pay_to == r.pay_to
                     or (str(accepted.pay_to).startswith("0x")
                         and str(accepted.pay_to).lower() == str(r.pay_to).lower()))):
            match = r
            break
    if match is None:
        return await _a2a_payment_required(
            entry, parsed, v1, request, req_id,
            note="payment does not match this skill's accepts (scheme/network/amount/payTo); pay this challenge instead")
    vres = await resource_server.verify_payment(payload_obj, match)
    if not vres.verify.is_valid:
        return await _a2a_payment_required(
            entry, parsed, v1, request, req_id,
            note=f"payment failed verification ({vres.verify.invalid_reason or 'invalid'}); pay this challenge instead")
    result, status = await _a2a_run_handler(entry, req_obj, request)
    if status >= 400:
        return _a2a_reply(req_id, a2a_svc.failed_task(
            f"check failed ({status}): {result.get('error', 'error')} — payment NOT settled", v1))
    sres = await resource_server.settle_payment(payload_obj, match)
    if not sres.success:
        return _a2a_reply(req_id, a2a_svc.failed_task(
            f"settlement failed ({sres.error_reason or 'unknown'}) after a successful check; re-send to retry", v1))
    settlement = {"transaction": sres.transaction, "network": match.network,
                  "payer": sres.payer, "amount": str(match.amount)}
    # Record BEFORE the delivery is released, exactly like the HTTP
    # middleware records before releasing its response; a record
    # failure raises and fails the delivery loudly — never a
    # settled-but-unrecorded A2A sale.
    await _a2a_record_delivery(
        entry, payer=sres.payer or "", tx=sres.transaction,
        network=str(match.network), funding="per_call", ref=None,
        request=request)
    return _a2a_reply(req_id, a2a_svc.completed_task(
        skill=parsed["skill"], result=result, v1=v1, settlement=settlement))


async def _a2a_skill_dispatch(payload: dict, request: Request):
    """Handle a message/send that requests a paid skill, or return
    None (no skill intent — the caller falls back to the free probe
    response in handle_rpc)."""
    params = payload.get("params") or {}
    method = payload.get("method") or ""
    v1 = method[:1].isupper() or (request.headers.get("a2a-version") or "").startswith("1.")
    parsed = a2a_svc.parse_skill_request(params)
    if parsed is None:
        return None
    req_id = payload.get("id")
    skill_key = parsed["skill"].lower().lstrip("/").removeprefix("v1/")
    entry = A2A_SKILLS.get(skill_key)
    if entry is None:
        return _a2a_reply(req_id, a2a_svc.failed_task(
            f"unknown skill '{parsed['skill']}'; available: {', '.join(sorted(A2A_SKILLS))}", v1))
    if not parsed["fleet_pass"]:
        header_pass = (request.headers.get("x-fleet-pass") or "").strip()
        if header_pass:
            parsed["fleet_pass"] = header_pass
    try:
        req_obj = entry["model"](**parsed["params"])
    except ValidationError as e:
        first = e.errors()[0] if e.errors() else {}
        field = ".".join(str(p) for p in first.get("loc", ())) or "params"
        return _a2a_reply(req_id, a2a_svc.failed_task(
            f"invalid parameters for skill '{skill_key}': '{field}': {first.get('msg', 'invalid value')}", v1))
    if parsed["fleet_pass"]:
        return await _a2a_pass_dispatch(entry, parsed, req_obj, v1, req_id, request)
    if parsed["payment"]:
        return await _a2a_paid_dispatch(entry, parsed, req_obj, v1, request, req_id)
    return await _a2a_payment_required(entry, parsed, v1, request, req_id)


from . import sandbox_twins as sandbox_twins_svc
sandbox_twins_svc.register_sandbox_twins(
    app,
    service="lock-smith",
    priced_paths=PRICE_UNITS,
    manifest_samples=samples_svc._manifest()["samples"],
    sample_get=samples_svc.get,
)

def main() -> None:
    import uvicorn

    uvicorn.run("app.main:app", host="0.0.0.0", port=settings.port, reload=False)



# --- x402 browser-agent CORS (fleet upgrade 2026-12-05, item 8) -------------
# Browser-based agents can only pay a route if the 402 challenge is
# readable cross-origin and the payment retry is preflightable: the 402
# must expose PAYMENT-REQUIRED and preflight must allow PAYMENT-SIGNATURE
# (x402 v2) / X-PAYMENT (v1). Before this block, paid routes carried no
# CORS headers at all and OPTIONS returned 405. Payment remains the only
# auth; CORS here grants no data access. Registered last = outermost.
_X402_CORS_ALLOW_HEADERS = "Content-Type, PAYMENT-SIGNATURE, PAYMENT-REQUIRED, X-PAYMENT, Authorization"
_X402_CORS_EXPOSE_HEADERS = "PAYMENT-REQUIRED, PAYMENT-RESPONSE, X-PAYMENT-RESPONSE"


@app.middleware("http")
async def _x402_browser_cors(request: Request, call_next):
    # Match on the /v1/... tail: the PC host runs uvicorn with
    # --root-path /<stall>, and requests arrive prefixed
    # (/lock-smith/v1/...), which must still get CORS headers.
    _p = request.url.path
    if not (_p.startswith("/v1/") or "/v1/" in _p):
        return await call_next(request)
    if request.method == "OPTIONS":
        return JSONResponse(
            {},
            status_code=204,
            headers={
                "Access-Control-Allow-Origin": "*",
                "Access-Control-Allow-Methods": "POST, OPTIONS",
                "Access-Control-Allow-Headers": _X402_CORS_ALLOW_HEADERS,
                "Access-Control-Expose-Headers": _X402_CORS_EXPOSE_HEADERS,
                "Access-Control-Max-Age": "600",
                "Vary": "Origin",
            },
        )
    response = await call_next(request)
    response.headers["Access-Control-Allow-Origin"] = "*"
    response.headers["Access-Control-Expose-Headers"] = _X402_CORS_EXPOSE_HEADERS
    response.headers["Vary"] = "Origin"
    return response

if __name__ == "__main__":
    main()
