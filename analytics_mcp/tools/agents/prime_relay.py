"""Prime relay service: handoff protocol between Prime and Claude.

Implements a tamper-evident handoff mechanism so that Prime can
delegate work to Claude (or other agents) with a cryptographic
receipt.  Each handoff is hashed and can be independently verified
downstream.  A lightweight health-status endpoint exposes relay
readiness.
"""

import datetime
import hashlib
import json
import uuid
from enum import Enum
from typing import Any, Dict, List, Optional

from analytics_mcp.coordinator import mcp

# ── types ───────────────────────────────────────────────────────────


class HandoffStatus(str, Enum):
    PENDING = "pending"
    ACCEPTED = "accepted"
    COMPLETED = "completed"
    REJECTED = "rejected"


# ── in-memory stores ───────────────────────────────────────────────

# handoff_id -> handoff record
_handoffs: Dict[str, Dict[str, Any]] = {}

# chronological verification log
_verification_log: List[Dict[str, Any]] = []


def _compute_hash(data: Dict[str, Any]) -> str:
    """SHA-256 of the canonical JSON representation."""
    raw = json.dumps(data, sort_keys=True, default=str)
    return hashlib.sha256(raw.encode()).hexdigest()


# ── MCP tools ───────────────────────────────────────────────────────


@mcp.tool()
async def relay_create_handoff(
    from_agent: str,
    to_agent: str,
    task_description: str,
    payload: Optional[Dict[str, Any]] = None,
    priority: str = "normal",
) -> Dict[str, Any]:
    """Create a new handoff from *from_agent* to *to_agent*.

    Returns a handoff record that includes a unique id and a
    tamper-evident hash.  The hash covers the immutable fields
    so any downstream modification is detectable.
    """
    handoff_id = str(uuid.uuid4())
    now = datetime.datetime.utcnow().isoformat() + "Z"

    core = {
        "handoff_id": handoff_id,
        "from_agent": from_agent.strip().lower(),
        "to_agent": to_agent.strip().lower(),
        "task_description": task_description,
        "priority": priority,
        "created_at": now,
    }
    integrity_hash = _compute_hash(core)

    record = {
        **core,
        "payload": payload or {},
        "status": HandoffStatus.PENDING.value,
        "integrity_hash": integrity_hash,
        "status_history": [{"status": "pending", "timestamp": now}],
    }
    _handoffs[handoff_id] = record
    return record


@mcp.tool()
async def relay_accept_handoff(
    handoff_id: str,
    accepting_agent: str,
    notes: str = "",
) -> Dict[str, Any]:
    """Accept a pending handoff.

    Only the designated *to_agent* may accept.  The status is
    moved to ``accepted`` and an entry is appended to the
    status history.
    """
    record = _handoffs.get(handoff_id)
    if record is None:
        return {"error": "handoff_not_found"}

    accepting = accepting_agent.strip().lower()
    if accepting != record["to_agent"]:
        return {
            "error": "wrong_agent",
            "detail": (
                f"Only '{record['to_agent']}' may accept " "this handoff."
            ),
        }

    if record["status"] != HandoffStatus.PENDING.value:
        return {
            "error": "invalid_status",
            "detail": (f"Handoff is '{record['status']}', " "not 'pending'."),
        }

    now = datetime.datetime.utcnow().isoformat() + "Z"
    record["status"] = HandoffStatus.ACCEPTED.value
    record["accepted_at"] = now
    record["accept_notes"] = notes
    record["status_history"].append({"status": "accepted", "timestamp": now})
    return record


@mcp.tool()
async def relay_complete_handoff(
    handoff_id: str,
    completing_agent: str,
    result_summary: str = "",
    evidence_refs: Optional[List[str]] = None,
) -> Dict[str, Any]:
    """Mark a handoff as completed with an optional result summary.

    The completing agent must be the designated *to_agent*.
    *evidence_refs* can point to evidence-pipeline record ids.
    """
    record = _handoffs.get(handoff_id)
    if record is None:
        return {"error": "handoff_not_found"}

    completing = completing_agent.strip().lower()
    if completing != record["to_agent"]:
        return {
            "error": "wrong_agent",
            "detail": (
                f"Only '{record['to_agent']}' may complete " "this handoff."
            ),
        }

    if record["status"] != HandoffStatus.ACCEPTED.value:
        return {
            "error": "invalid_status",
            "detail": (f"Handoff is '{record['status']}', " "not 'accepted'."),
        }

    now = datetime.datetime.utcnow().isoformat() + "Z"
    record["status"] = HandoffStatus.COMPLETED.value
    record["completed_at"] = now
    record["result_summary"] = result_summary
    record["evidence_refs"] = evidence_refs or []
    record["status_history"].append({"status": "completed", "timestamp": now})
    return record


@mcp.tool()
async def relay_verify_handoff(
    handoff_id: str,
) -> Dict[str, Any]:
    """Verify the integrity of a handoff record.

    Recomputes the hash from the immutable core fields and
    compares it with the stored hash.  Returns the verification
    result and appends to the verification log.
    """
    record = _handoffs.get(handoff_id)
    if record is None:
        return {"error": "handoff_not_found"}

    core = {
        "handoff_id": record["handoff_id"],
        "from_agent": record["from_agent"],
        "to_agent": record["to_agent"],
        "task_description": record["task_description"],
        "priority": record["priority"],
        "created_at": record["created_at"],
    }
    recomputed = _compute_hash(core)
    intact = recomputed == record["integrity_hash"]

    verification = {
        "handoff_id": handoff_id,
        "stored_hash": record["integrity_hash"],
        "recomputed_hash": recomputed,
        "integrity_intact": intact,
        "verified_at": (datetime.datetime.utcnow().isoformat() + "Z"),
    }
    _verification_log.append(verification)
    return verification


@mcp.tool()
async def relay_get_handoff(
    handoff_id: str,
) -> Dict[str, Any]:
    """Retrieve a handoff record by id."""
    record = _handoffs.get(handoff_id)
    if record is None:
        return {"error": "handoff_not_found"}
    return record


@mcp.tool()
async def relay_list_handoffs(
    status: Optional[str] = None,
    agent_id: Optional[str] = None,
    limit: int = 50,
) -> List[Dict[str, Any]]:
    """List handoff records, optionally filtered by status or agent.

    *agent_id* matches either the from or to agent.  Results are
    ordered most-recent first, capped at *limit*.
    """
    results = list(_handoffs.values())

    if status:
        s = status.strip().lower()
        results = [r for r in results if r["status"] == s]

    if agent_id:
        a = agent_id.strip().lower()
        results = [
            r for r in results if r["from_agent"] == a or r["to_agent"] == a
        ]

    results.sort(key=lambda r: r["created_at"], reverse=True)
    return results[:limit]


@mcp.tool()
async def relay_health() -> Dict[str, Any]:
    """Return relay health status.

    Reports total handoff counts by status, verification stats,
    and service readiness.
    """
    counts: Dict[str, int] = {}
    for record in _handoffs.values():
        s = record["status"]
        counts[s] = counts.get(s, 0) + 1

    return {
        "status": "healthy",
        "total_handoffs": len(_handoffs),
        "by_status": counts,
        "verifications_performed": len(_verification_log),
        "checked_at": (datetime.datetime.utcnow().isoformat() + "Z"),
    }
