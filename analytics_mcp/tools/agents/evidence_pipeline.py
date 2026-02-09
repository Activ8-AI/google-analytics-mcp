"""Evidence pipeline: structured event capture with hash-chain integrity.

Captures structured evidence events, maintains a tamper-evident hash
chain (each record's hash includes the previous record's hash), and
supports source back-linking to external objects (Teamwork tasks,
GitHub PRs, Notion pages).  Includes a BigQuery staging schema so
evidence can be exported for durable storage.
"""

import datetime
import hashlib
import json
import uuid
from typing import Any, Dict, List, Optional

from analytics_mcp.coordinator import mcp

# ── BigQuery schema ─────────────────────────────────────────────────

BIGQUERY_SCHEMA = {
    "table_id": "agent_evidence",
    "dataset": "agent_governance",
    "fields": [
        {
            "name": "event_id",
            "type": "STRING",
            "mode": "REQUIRED",
            "description": "Unique event identifier (UUID).",
        },
        {
            "name": "timestamp",
            "type": "TIMESTAMP",
            "mode": "REQUIRED",
            "description": "UTC time the event was captured.",
        },
        {
            "name": "agent_id",
            "type": "STRING",
            "mode": "REQUIRED",
            "description": "Id of the agent that produced the event.",
        },
        {
            "name": "event_type",
            "type": "STRING",
            "mode": "REQUIRED",
            "description": (
                "Category such as task_created, handoff, "
                "code_committed, review_completed."
            ),
        },
        {
            "name": "description",
            "type": "STRING",
            "mode": "NULLABLE",
            "description": "Human-readable event summary.",
        },
        {
            "name": "payload_json",
            "type": "STRING",
            "mode": "NULLABLE",
            "description": ("Arbitrary JSON payload with event details."),
        },
        {
            "name": "source_type",
            "type": "STRING",
            "mode": "NULLABLE",
            "description": (
                "Type of linked source object " "(teamwork, github, notion)."
            ),
        },
        {
            "name": "source_id",
            "type": "STRING",
            "mode": "NULLABLE",
            "description": ("External id of the linked source object."),
        },
        {
            "name": "source_url",
            "type": "STRING",
            "mode": "NULLABLE",
            "description": "URL to the source object.",
        },
        {
            "name": "prev_hash",
            "type": "STRING",
            "mode": "NULLABLE",
            "description": "SHA-256 hash of the previous record.",
        },
        {
            "name": "record_hash",
            "type": "STRING",
            "mode": "REQUIRED",
            "description": (
                "SHA-256 hash of this record "
                "(includes prev_hash for chaining)."
            ),
        },
    ],
}

# ── in-memory evidence chain ───────────────────────────────────────

_evidence_chain: List[Dict[str, Any]] = []


def _hash_record(record: Dict[str, Any]) -> str:
    raw = json.dumps(record, sort_keys=True, default=str)
    return hashlib.sha256(raw.encode()).hexdigest()


def _append_event(event: Dict[str, Any]) -> Dict[str, Any]:
    """Append an event to the chain, computing its chained hash."""
    prev_hash = (
        _evidence_chain[-1]["record_hash"] if _evidence_chain else "GENESIS"
    )
    event["prev_hash"] = prev_hash
    # Hash includes prev_hash for chain integrity.
    hashable = {k: v for k, v in event.items() if k != "record_hash"}
    event["record_hash"] = _hash_record(hashable)
    _evidence_chain.append(event)
    return event


# ── MCP tools ───────────────────────────────────────────────────────


@mcp.tool()
async def evidence_capture(
    agent_id: str,
    event_type: str,
    description: str = "",
    payload: Optional[Dict[str, Any]] = None,
    source_type: Optional[str] = None,
    source_id: Optional[str] = None,
    source_url: Optional[str] = None,
) -> Dict[str, Any]:
    """Capture a structured evidence event into the hash chain.

    *agent_id* and *event_type* are required.  Optional fields
    allow linking to external objects (Teamwork task, GitHub PR,
    Notion page) via *source_type*, *source_id*, and *source_url*.
    Returns the complete event record including its chain hash.
    """
    event = {
        "event_id": str(uuid.uuid4()),
        "timestamp": (datetime.datetime.utcnow().isoformat() + "Z"),
        "agent_id": agent_id.strip().lower(),
        "event_type": event_type.strip().lower(),
        "description": description,
        "payload_json": (json.dumps(payload, default=str) if payload else None),
        "source_type": (source_type.strip().lower() if source_type else None),
        "source_id": source_id,
        "source_url": source_url,
    }
    return _append_event(event)


@mcp.tool()
async def evidence_query(
    agent_id: Optional[str] = None,
    event_type: Optional[str] = None,
    source_type: Optional[str] = None,
    limit: int = 50,
) -> List[Dict[str, Any]]:
    """Query evidence events with optional filters.

    All filters are combined with AND logic.  Results are
    returned most-recent first, capped at *limit*.
    """
    results = list(_evidence_chain)

    if agent_id:
        a = agent_id.strip().lower()
        results = [r for r in results if r["agent_id"] == a]
    if event_type:
        et = event_type.strip().lower()
        results = [r for r in results if r["event_type"] == et]
    if source_type:
        st = source_type.strip().lower()
        results = [r for r in results if r.get("source_type") == st]

    results.sort(key=lambda r: r["timestamp"], reverse=True)
    return results[:limit]


@mcp.tool()
async def evidence_verify_chain(
    start_index: int = 0,
    end_index: Optional[int] = None,
) -> Dict[str, Any]:
    """Verify the integrity of the evidence hash chain.

    Recomputes hashes from *start_index* to *end_index* (inclusive)
    and checks that each record's ``prev_hash`` matches the
    preceding record's ``record_hash``.

    Returns a summary with the first broken link (if any).
    """
    end = end_index if end_index is not None else len(_evidence_chain) - 1
    if end < start_index or not _evidence_chain:
        return {
            "verified": True,
            "records_checked": 0,
            "detail": "Empty range or empty chain.",
        }

    broken_at = None
    for i in range(start_index, min(end + 1, len(_evidence_chain))):
        record = _evidence_chain[i]
        # Check prev_hash linkage
        if i == 0:
            expected_prev = "GENESIS"
        else:
            expected_prev = _evidence_chain[i - 1]["record_hash"]

        if record["prev_hash"] != expected_prev:
            broken_at = i
            break

        # Recompute record hash
        hashable = {k: v for k, v in record.items() if k != "record_hash"}
        recomputed = _hash_record(hashable)
        if recomputed != record["record_hash"]:
            broken_at = i
            break

    checked = min(end + 1, len(_evidence_chain)) - start_index
    if broken_at is not None:
        return {
            "verified": False,
            "records_checked": checked,
            "broken_at_index": broken_at,
            "detail": (f"Chain integrity broken at index {broken_at}."),
        }
    return {
        "verified": True,
        "records_checked": checked,
        "range": f"{start_index}..{end}",
    }


@mcp.tool()
async def evidence_link_source(
    event_id: str,
    source_type: str,
    source_id: str,
    source_url: str = "",
) -> Dict[str, Any]:
    """Attach or update source back-link on an existing event.

    Allows post-hoc linking when the external object id is not
    known at capture time.  Note: updating the record will
    invalidate downstream chain hashes, so a new evidence event
    recording the linkage is also appended.
    """
    target = None
    for record in _evidence_chain:
        if record["event_id"] == event_id:
            target = record
            break

    if target is None:
        return {"error": "event_not_found"}

    target["source_type"] = source_type.strip().lower()
    target["source_id"] = source_id
    target["source_url"] = source_url

    # Append a meta-event recording the linkage so the audit
    # trail captures the change even though the original record
    # was mutated.
    link_event = await evidence_capture(
        agent_id="system",
        event_type="source_linked",
        description=(
            f"Linked {source_type}/{source_id} to " f"event {event_id}."
        ),
        payload={
            "linked_event_id": event_id,
            "source_type": source_type,
            "source_id": source_id,
            "source_url": source_url,
        },
    )

    return {
        "updated_event": target,
        "link_evidence": link_event,
    }


@mcp.tool()
async def evidence_get_bigquery_schema() -> Dict[str, Any]:
    """Return the BigQuery table schema for evidence staging.

    This schema defines the ``agent_evidence`` table in the
    ``agent_governance`` dataset.  Use it to create or validate
    the destination table before exporting evidence records.
    """
    return BIGQUERY_SCHEMA


@mcp.tool()
async def evidence_get_chain_stats() -> Dict[str, Any]:
    """Return summary statistics about the evidence chain."""
    if not _evidence_chain:
        return {
            "total_events": 0,
            "chain_intact": True,
            "agents": [],
            "event_types": [],
        }

    agents = set()
    event_types = set()
    for r in _evidence_chain:
        agents.add(r["agent_id"])
        event_types.add(r["event_type"])

    return {
        "total_events": len(_evidence_chain),
        "first_event_at": _evidence_chain[0]["timestamp"],
        "last_event_at": _evidence_chain[-1]["timestamp"],
        "agents": sorted(agents),
        "event_types": sorted(event_types),
        "genesis_hash": _evidence_chain[0]["prev_hash"],
    }
