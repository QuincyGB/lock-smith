"""Delta / watch engines for LockSmith's repeat-buyer routes
(Next-20 build, 2026-12-05):

  * POST /v1/re-audit        ($0.05) — item 6: re-run the audit
    battery against an endpoint and report ONLY what changed since
    its last audit (verdict, observed terms, per-check status /
    severity). The baseline is the stored snapshot of the prior
    audit: /v1/audit itself stores one on every successful run
    (the audit engine persisted nothing before this build), and a
    re-audit with no stored baseline runs the audit, stores it,
    and answers status="baseline_established".
  * POST /v1/contract-watch  ($0.03) — item 7: the counterparty-
    watch pattern (StallRow app/services/counterparty_watch.py)
    applied to contracts. First call stores a baseline snapshot of
    the mutable risk fields contract-check already reads (EIP-1967
    proxy implementation/admin/beacon, owner(), source-verification
    status); later calls return only the deltas.
  * POST /v1/approval-watch  ($0.03) — item 8: the delta version of
    /v1/approval-check. First call baselines a wallet's live token
    approvals; later calls return only NEW or CHANGED approvals
    (plus approvals that no longer appear in the scan).

Store design mirrors StallRow's CounterpartyWatchStore and this
service's own NudgeStore (app/nudge.py): one sqlite table in a
small file, one row per (kind, subject), atomically replaced after
each call's delta is computed. No history beyond the previous
snapshot — the delta IS the product.

Path resolution mirrors resolve_nudge_path: LOCKSMITH_WATCH_PATH
wins; else a mounted /data volume; else a local file (ephemeral
across redeploys, gitignored).

Honesty rules (same discipline as the rest of this service): a
delta is computed only from signals the underlying engines
actually read, and every watch response restates the underlying
check's coverage limits where they bound what a delta can mean
(e.g. an approval that leaves the bounded scan window is reported
as "no longer in the current scan", never as "revoked").
"""

from __future__ import annotations

import json
import os
import sqlite3
import threading
import time
from datetime import datetime, timezone
from typing import Any

from .audit import run_audit
from .duediligence import run_approval_check, run_contract_check

DELTA_VERSION = "1.0"

KIND_AUDIT = "audit"
KIND_CONTRACT_WATCH = "contract-watch"
KIND_APPROVAL_WATCH = "approval-watch"

VOLUME_MOUNT_PATH = "/data"
WATCH_FILENAME = "lock-watch.db"

_isdir = os.path.isdir
_ismount = os.path.ismount
_writable = os.access


def resolve_watch_path() -> str:
    explicit = os.environ.get("LOCKSMITH_WATCH_PATH", "").strip()
    if explicit:
        return explicit
    if (
        _isdir(VOLUME_MOUNT_PATH)
        and _ismount(VOLUME_MOUNT_PATH)
        and _writable(VOLUME_MOUNT_PATH, os.W_OK)
    ):
        return os.path.join(VOLUME_MOUNT_PATH, WATCH_FILENAME)
    return WATCH_FILENAME


def _iso_of(epoch_seconds: float) -> str:
    return (
        datetime.fromtimestamp(epoch_seconds, tz=timezone.utc)
        .isoformat(timespec="seconds")
        .replace("+00:00", "Z")
    )


class BaselineStore:
    """One stored snapshot per (kind, subject) in a small sqlite
    file — the codebase's existing persistence pattern (see
    app/nudge.py's NudgeStore, StallRow's CounterpartyWatchStore)."""

    def __init__(self, path: str):
        self._path = path
        self._lock = threading.Lock()
        parent = os.path.dirname(os.path.abspath(path))
        os.makedirs(parent, exist_ok=True)
        self._conn = sqlite3.connect(path, check_same_thread=False)
        with self._lock:
            self._conn.execute(
                """
                CREATE TABLE IF NOT EXISTS watch_baselines (
                    kind TEXT NOT NULL,
                    subject TEXT NOT NULL,
                    snapshot TEXT NOT NULL,
                    updated_at REAL NOT NULL,
                    PRIMARY KEY (kind, subject)
                )
                """
            )
            self._conn.commit()

    @property
    def path(self) -> str:
        return self._path

    def close(self) -> None:
        with self._lock:
            self._conn.close()

    def get(self, kind: str, subject: str) -> tuple[dict, str] | None:
        """(snapshot, stored_at ISO) for (kind, subject), or None
        when no baseline has been stored yet."""
        with self._lock:
            row = self._conn.execute(
                "SELECT snapshot, updated_at FROM watch_baselines "
                "WHERE kind = ? AND subject = ?",
                (kind, subject),
            ).fetchone()
        if row is None:
            return None
        try:
            snapshot = json.loads(row[0])
        except ValueError:
            return None
        if not isinstance(snapshot, dict):
            return None
        return snapshot, _iso_of(float(row[1]))

    def put(self, kind: str, subject: str, snapshot: dict) -> str:
        """Atomically replace the stored snapshot; returns the
        stored_at ISO timestamp of the new row."""
        now = time.time()
        with self._lock:
            self._conn.execute(
                "INSERT INTO watch_baselines (kind, subject, snapshot, "
                "updated_at) VALUES (?, ?, ?, ?) "
                "ON CONFLICT(kind, subject) DO UPDATE SET "
                "snapshot = excluded.snapshot, "
                "updated_at = excluded.updated_at",
                (kind, subject, json.dumps(snapshot, sort_keys=True), now),
            )
            self._conn.commit()
        return _iso_of(now)


# --- audit snapshots + delta (item 6) -----------------------------------------
# The snapshot keeps exactly the fields a delta can be computed
# from: the verdict, the summary counts, the observed challenge
# terms, and each check's status + severity. Detail prose is NOT
# snapshotted — compact/full modes rewrite it without changing any
# of these fields, so one baseline serves both modes.


def audit_snapshot(result: dict[str, Any]) -> dict[str, Any]:
    return {
        "verdict": result.get("verdict"),
        "summary": result.get("summary"),
        "terms_observed": result.get("terms_observed"),
        "checks": {
            c["id"]: {
                "name": c.get("name"),
                "status": c.get("status"),
                "severity": c.get("severity"),
            }
            for c in result.get("checks", [])
            if isinstance(c, dict) and c.get("id")
        },
    }


def audit_delta(previous: dict[str, Any], current: dict[str, Any]) -> dict[str, Any]:
    """What changed between two audit snapshots: verdict, observed
    terms, and per-check status/severity changes only."""
    prev_terms = previous.get("terms_observed") or {}
    curr_terms = current.get("terms_observed") or {}
    terms_changes = [
        {"field": field, "previous": prev_terms.get(field), "current": curr_terms.get(field)}
        for field in sorted(set(prev_terms) | set(curr_terms))
        if prev_terms.get(field) != curr_terms.get(field)
    ]
    prev_checks = previous.get("checks") or {}
    curr_checks = current.get("checks") or {}
    check_changes: list[dict[str, Any]] = []
    unchanged: list[str] = []
    for check_id in sorted(set(prev_checks) | set(curr_checks)):
        prev = prev_checks.get(check_id) or {}
        curr = curr_checks.get(check_id) or {}
        if (prev.get("status"), prev.get("severity")) == (
            curr.get("status"),
            curr.get("severity"),
        ):
            if check_id in curr_checks:
                unchanged.append(check_id)
            continue
        check_changes.append(
            {
                "id": check_id,
                "name": curr.get("name") or prev.get("name"),
                "previous_status": prev.get("status"),
                "current_status": curr.get("status"),
                "previous_severity": prev.get("severity"),
                "current_severity": curr.get("severity"),
            }
        )
    verdict_changed = previous.get("verdict") != current.get("verdict")
    return {
        "changed": bool(verdict_changed or terms_changes or check_changes),
        "verdict": {
            "previous": previous.get("verdict"),
            "current": current.get("verdict"),
            "changed": verdict_changed,
        },
        "terms_changes": terms_changes,
        "check_changes": check_changes,
        "unchanged_checks": unchanged,
    }


async def run_reaudit(
    endpoint_url: str,
    *,
    store: BaselineStore,
    timeout: float = 8.0,
) -> dict[str, Any]:
    """Run the full audit battery and diff it against the stored
    baseline for this endpoint (stored by the prior /v1/audit or
    /v1/re-audit call). Raises whatever run_audit raises —
    ValueError (422) / AuditUnavailable (502); neither settles."""
    result = await run_audit(endpoint_url, timeout=timeout, mode="full")
    current = audit_snapshot(result)
    previous = store.get(KIND_AUDIT, endpoint_url)
    stored_at = store.put(KIND_AUDIT, endpoint_url, current)
    base: dict[str, Any] = {
        "ok": True,
        "service": "lock-smith",
        "delta_version": DELTA_VERSION,
        "target": endpoint_url,
        "current": {
            "verdict": current["verdict"],
            "summary": current["summary"],
            "terms_observed": current["terms_observed"],
        },
    }
    if previous is None:
        return {
            **base,
            "status": "baseline_established",
            "baseline_at": stored_at,
            "delta": None,
            "note": (
                "No prior audit of this endpoint was on record: this "
                "audit was stored as the baseline. Buy again later to "
                "receive only what changed since it."
            ),
        }
    prev_snapshot, prev_at = previous
    return {
        **base,
        "status": "delta",
        "baseline_at": prev_at,
        "delta": audit_delta(prev_snapshot, current),
        "note": (
            "Delta is computed against the stored snapshot of the "
            "previous audit of this endpoint (one snapshot kept per "
            "endpoint; this call's audit is the new baseline). Only "
            "verdict, observed challenge terms, and per-check status "
            "/ severity changes are reported — detail prose is not "
            "diffed."
        ),
    }


# --- contract-watch snapshots + delta (item 7) --------------------------------
# Snapshot = the mutable risk fields contract-check already reads.
# Contract age in days is deliberately NOT snapshotted: it advances
# with the calendar and would make every delta noisy; the creation
# timestamp itself is immutable and kept for identity only.


def contract_snapshot(result: dict[str, Any]) -> dict[str, Any]:
    signals = result.get("signals") or {}
    age = signals.get("age") or {}
    return {
        "is_contract": result.get("is_contract"),
        "verdict": result.get("verdict"),
        "risk_level": result.get("risk_level"),
        "proxy": signals.get("proxy"),
        "ownership": signals.get("ownership"),
        "source": signals.get("source"),
        "created_at": age.get("created_at"),
        "creation_transaction": age.get("creation_transaction"),
    }


_CONTRACT_FIELDS = [
    ("is_contract", "is_contract"),
    ("verdict", "verdict"),
    ("risk_level", "risk_level"),
    ("proxy.detected", "proxy_detected"),
    ("proxy.implementation", "implementation"),
    ("proxy.admin", "proxy_admin"),
    ("proxy.beacon", "beacon"),
    ("proxy.explorer_proxy_type", "explorer_proxy_type"),
    ("ownership.owner", "owner"),
    ("ownership.admin", "ownership_admin"),
    ("ownership.has_privileged_role", "has_privileged_role"),
    ("source.verified", "source_verified"),
    ("source.name", "source_name"),
]


def _dig(snapshot: dict[str, Any], dotted: str) -> Any:
    node: Any = snapshot
    for part in dotted.split("."):
        if not isinstance(node, dict):
            return None
        node = node.get(part)
    return node


def contract_delta(previous: dict[str, Any], current: dict[str, Any]) -> dict[str, Any]:
    """Field-level diff of two contract snapshots, with headline
    booleans for the changes a watcher actually alerts on."""
    changes = [
        {"field": label, "previous": _dig(previous, dotted), "current": _dig(current, dotted)}
        for dotted, label in _CONTRACT_FIELDS
        if _dig(previous, dotted) != _dig(current, dotted)
    ]

    def _changed(label: str) -> bool:
        return any(c["field"] == label for c in changes)

    return {
        "changed": bool(changes),
        "changes": changes,
        "implementation_changed": _changed("implementation"),
        "admin_changed": _changed("proxy_admin") or _changed("ownership_admin"),
        "beacon_changed": _changed("beacon"),
        "owner_changed": _changed("owner"),
        "source_verification_changed": _changed("source_verified"),
        "verdict_changed": _changed("verdict"),
    }


async def run_contract_watch(
    address: str,
    *,
    rpc,
    blockscout,
    store: BaselineStore,
) -> dict[str, Any]:
    """Baseline-or-delta contract watch. Raises ValueError /
    ChainUnavailable from run_contract_check; neither settles."""
    result = await run_contract_check(address, rpc=rpc, blockscout=blockscout)
    current = contract_snapshot(result)
    subject = address.lower()
    previous = store.get(KIND_CONTRACT_WATCH, subject)
    stored_at = store.put(KIND_CONTRACT_WATCH, subject, current)
    base: dict[str, Any] = {
        "ok": True,
        "service": "lock-smith",
        "watch_version": DELTA_VERSION,
        "contract": subject,
        "network": result.get("network"),
        "current": {
            "is_contract": current["is_contract"],
            "verdict": current["verdict"],
            "risk_level": current["risk_level"],
            "signals": {
                "proxy": current["proxy"],
                "ownership": current["ownership"],
                "source": current["source"],
            },
        },
    }
    if previous is None:
        return {
            **base,
            "status": "baseline_established",
            "baseline_at": stored_at,
            "delta": None,
            "note": (
                "First watch call for this contract: the current "
                "proxy / ownership / source signals were stored as "
                "the baseline. Buy again later to receive the "
                "upgrade / owner-change delta against it."
            ),
        }
    prev_snapshot, prev_at = previous
    return {
        **base,
        "status": "delta",
        "baseline_at": prev_at,
        "delta": contract_delta(prev_snapshot, current),
        "note": (
            "Delta is computed against the previous stored snapshot "
            "for this contract (one snapshot kept per contract; "
            "this call's signals are the new baseline). Contract "
            "age is not diffed — it advances with the calendar."
        ),
    }


# --- approval-watch snapshots + delta (item 8) --------------------------------


def _approval_key(entry: dict[str, Any]) -> str:
    return f"{entry.get('token')}|{entry.get('spender')}"


def approval_snapshot(result: dict[str, Any]) -> dict[str, Any]:
    """The wallet's live approvals keyed by (token, spender), with
    exactly the fields a delta is computed from."""
    return {
        "verdict": result.get("verdict"),
        "counts": result.get("counts"),
        "approvals": {
            _approval_key(a): {
                "token": a.get("token"),
                "token_symbol": a.get("token_symbol"),
                "spender": a.get("spender"),
                "spender_is_contract": a.get("spender_is_contract"),
                "spender_name": a.get("spender_name"),
                "spender_source_verified": a.get("spender_source_verified"),
                "allowance_raw": a.get("allowance_raw"),
                "unlimited": a.get("unlimited"),
                "risk_flags": sorted(a.get("risk_flags") or []),
                "risk_level": a.get("risk_level"),
            }
            for a in result.get("approvals", [])
            if isinstance(a, dict)
        },
    }


def approval_delta(previous: dict[str, Any], current: dict[str, Any]) -> dict[str, Any]:
    """Only NEW or CHANGED approvals, plus approvals that no longer
    appear in the current scan (see the coverage caveat in
    run_approval_watch's note — absence is not proof of revocation)."""
    prev = previous.get("approvals") or {}
    curr = current.get("approvals") or {}
    new_approvals = [curr[k] for k in sorted(set(curr) - set(prev))]
    removed = [
        {
            "token": prev[k].get("token"),
            "spender": prev[k].get("spender"),
            "previous_allowance_raw": prev[k].get("allowance_raw"),
            "previous_risk_level": prev[k].get("risk_level"),
        }
        for k in sorted(set(prev) - set(curr))
    ]
    changed: list[dict[str, Any]] = []
    for key in sorted(set(prev) & set(curr)):
        p, c = prev[key], curr[key]
        fields = ("allowance_raw", "unlimited", "risk_level", "risk_flags",
                  "spender_source_verified")
        if any(p.get(f) != c.get(f) for f in fields):
            changed.append(
                {
                    "token": c.get("token"),
                    "spender": c.get("spender"),
                    "previous_allowance_raw": p.get("allowance_raw"),
                    "current_allowance_raw": c.get("allowance_raw"),
                    "previous_unlimited": p.get("unlimited"),
                    "current_unlimited": c.get("unlimited"),
                    "previous_risk_level": p.get("risk_level"),
                    "current_risk_level": c.get("risk_level"),
                    "previous_risk_flags": p.get("risk_flags"),
                    "current_risk_flags": c.get("risk_flags"),
                }
            )
    return {
        "changed": bool(new_approvals or changed or removed)
        or previous.get("verdict") != current.get("verdict"),
        "verdict": {
            "previous": previous.get("verdict"),
            "current": current.get("verdict"),
            "changed": previous.get("verdict") != current.get("verdict"),
        },
        "new_approvals": new_approvals,
        "changed_approvals": changed,
        "approvals_no_longer_in_scan": removed,
        "counts": {"previous": previous.get("counts"), "current": current.get("counts")},
    }


async def run_approval_watch(
    wallet: str,
    *,
    rpc,
    blockscout,
    window_blocks: int = 50_000,
    rpc_fallback=None,
    store: BaselineStore,
) -> dict[str, Any]:
    """Baseline-or-delta approval watch. Raises ValueError /
    ChainUnavailable from run_approval_check; neither settles."""
    result = await run_approval_check(
        wallet,
        rpc=rpc,
        blockscout=blockscout,
        window_blocks=window_blocks,
        rpc_fallback=rpc_fallback,
    )
    current = approval_snapshot(result)
    subject = wallet.lower()
    previous = store.get(KIND_APPROVAL_WATCH, subject)
    stored_at = store.put(KIND_APPROVAL_WATCH, subject, current)
    base: dict[str, Any] = {
        "ok": True,
        "service": "lock-smith",
        "watch_version": DELTA_VERSION,
        "wallet": subject,
        "network": result.get("network"),
        "current": {
            "verdict": current["verdict"],
            "counts": current["counts"],
            "live_approvals": len(current["approvals"]),
        },
        "coverage": result.get("coverage"),
    }
    if previous is None:
        return {
            **base,
            "status": "baseline_established",
            "baseline_at": stored_at,
            "delta": None,
            "note": (
                "First watch call for this wallet: its current live "
                "approvals were stored as the baseline. Buy again "
                "later to receive only the new or changed approvals "
                "since it."
            ),
        }
    prev_snapshot, prev_at = previous
    return {
        **base,
        "status": "delta",
        "baseline_at": prev_at,
        "delta": approval_delta(prev_snapshot, current),
        "note": (
            "Delta is computed against the previous stored baseline "
            "for this wallet (one baseline kept per wallet; this "
            "call's scan is the new baseline). The underlying scan "
            "is window-bounded (see coverage): an approval listed "
            "under approvals_no_longer_in_scan may have been revoked "
            "OR may simply have left the scan window — it is not "
            "proof of revocation."
        ),
    }
