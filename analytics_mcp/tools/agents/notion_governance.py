"""Notion governance: canonical schemas, audit trail, and ID binding.

Maintains canonical Notion database schemas for the governance
layer, an append-only audit trail for all governance events, and
bidirectional Teamwork <-> Notion ID binding so that every
Teamwork task can be traced to its Notion counterpart and vice
versa.
"""

import datetime
import hashlib
import json
import uuid
from typing import Any, Dict, List, Optional

from analytics_mcp.coordinator import mcp

# ── canonical database schemas ──────────────────────────────────────

NOTION_SCHEMAS: Dict[str, Dict[str, Any]] = {
    "governance_tasks": {
        "database_name": "Governance Tasks",
        "description": (
            "Canonical task registry mirroring Teamwork tasks "
            "with governance metadata."
        ),
        "properties": {
            "Task ID": {"type": "title"},
            "Teamwork ID": {
                "type": "rich_text",
                "description": "Bound Teamwork task id.",
            },
            "Status": {
                "type": "select",
                "options": [
                    "Pending",
                    "In Progress",
                    "Review",
                    "Completed",
                    "Blocked",
                ],
            },
            "Assigned Agent": {"type": "rich_text"},
            "Priority": {
                "type": "select",
                "options": [
                    "Critical",
                    "High",
                    "Normal",
                    "Low",
                ],
            },
            "Evidence Count": {"type": "number"},
            "Last Synced": {"type": "date"},
            "Created At": {"type": "date"},
        },
    },
    "audit_trail": {
        "database_name": "Audit Trail",
        "description": (
            "Append-only log of governance events for " "compliance and review."
        ),
        "properties": {
            "Event ID": {"type": "title"},
            "Timestamp": {"type": "date"},
            "Agent": {"type": "rich_text"},
            "Event Type": {
                "type": "select",
                "options": [
                    "task_created",
                    "task_updated",
                    "binding_created",
                    "binding_updated",
                    "policy_check",
                    "schema_change",
                    "sync_completed",
                ],
            },
            "Description": {"type": "rich_text"},
            "Related Task": {"type": "relation"},
            "Record Hash": {"type": "rich_text"},
        },
    },
    "id_bindings": {
        "database_name": "ID Bindings",
        "description": (
            "Bidirectional map between Teamwork task ids and "
            "Notion page ids."
        ),
        "properties": {
            "Binding ID": {"type": "title"},
            "Teamwork ID": {"type": "rich_text"},
            "Notion Page ID": {"type": "rich_text"},
            "Created At": {"type": "date"},
            "Last Verified": {"type": "date"},
            "Status": {
                "type": "select",
                "options": ["Active", "Stale", "Broken"],
            },
        },
    },
}

# ── in-memory stores ───────────────────────────────────────────────

_audit_trail: List[Dict[str, Any]] = []

# teamwork_id <-> notion_page_id bindings
_bindings: Dict[str, Dict[str, Any]] = {}
# Reverse index: notion_page_id -> binding_id
_notion_to_binding: Dict[str, str] = {}


def _now() -> str:
    return datetime.datetime.utcnow().isoformat() + "Z"


def _hash_record(record: Dict[str, Any]) -> str:
    raw = json.dumps(record, sort_keys=True, default=str)
    return hashlib.sha256(raw.encode()).hexdigest()


def _append_audit(
    agent_id: str,
    event_type: str,
    description: str,
    related_task_id: Optional[str] = None,
) -> Dict[str, Any]:
    """Append an entry to the append-only audit trail."""
    entry = {
        "event_id": str(uuid.uuid4()),
        "timestamp": _now(),
        "agent_id": agent_id,
        "event_type": event_type,
        "description": description,
        "related_task_id": related_task_id,
        "record_hash": "",
    }
    entry["record_hash"] = _hash_record(
        {k: v for k, v in entry.items() if k != "record_hash"}
    )
    _audit_trail.append(entry)
    return entry


# ── MCP tools ───────────────────────────────────────────────────────


@mcp.tool()
async def notion_get_schema(
    schema_name: Optional[str] = None,
) -> Dict[str, Any]:
    """Return canonical Notion database schema(s).

    If *schema_name* is given (e.g. ``governance_tasks``,
    ``audit_trail``, ``id_bindings``) return that single schema;
    otherwise return all schemas.
    """
    if schema_name:
        key = schema_name.strip().lower()
        schema = NOTION_SCHEMAS.get(key)
        if schema is None:
            return {
                "error": "schema_not_found",
                "available": list(NOTION_SCHEMAS.keys()),
            }
        return schema
    return NOTION_SCHEMAS


@mcp.tool()
async def notion_append_audit(
    agent_id: str,
    event_type: str,
    description: str,
    related_task_id: Optional[str] = None,
) -> Dict[str, Any]:
    """Append an entry to the governance audit trail.

    The trail is append-only; entries cannot be modified or
    deleted.  Each entry receives a SHA-256 hash for tamper
    detection.
    """
    return _append_audit(
        agent_id=agent_id.strip().lower(),
        event_type=event_type.strip().lower(),
        description=description,
        related_task_id=related_task_id,
    )


@mcp.tool()
async def notion_query_audit_trail(
    agent_id: Optional[str] = None,
    event_type: Optional[str] = None,
    related_task_id: Optional[str] = None,
    limit: int = 50,
) -> List[Dict[str, Any]]:
    """Query the audit trail with optional filters.

    Filters are combined with AND logic.  Returns most-recent
    entries first, capped at *limit*.
    """
    results = list(_audit_trail)

    if agent_id:
        a = agent_id.strip().lower()
        results = [r for r in results if r["agent_id"] == a]
    if event_type:
        et = event_type.strip().lower()
        results = [r for r in results if r["event_type"] == et]
    if related_task_id:
        results = [
            r for r in results if r.get("related_task_id") == related_task_id
        ]

    results.sort(key=lambda r: r["timestamp"], reverse=True)
    return results[:limit]


@mcp.tool()
async def notion_bind_ids(
    teamwork_id: str,
    notion_page_id: str,
    agent_id: str = "system",
) -> Dict[str, Any]:
    """Create or update a bidirectional Teamwork <-> Notion binding.

    If a binding already exists for *teamwork_id* it is updated.
    An audit-trail entry is created for every bind operation.
    """
    existing = _bindings.get(teamwork_id)
    now = _now()

    if existing:
        old_notion = existing["notion_page_id"]
        existing["notion_page_id"] = notion_page_id
        existing["last_verified"] = now
        existing["status"] = "active"
        # Update reverse index
        _notion_to_binding.pop(old_notion, None)
        _notion_to_binding[notion_page_id] = teamwork_id

        _append_audit(
            agent_id=agent_id.strip().lower(),
            event_type="binding_updated",
            description=(
                f"Updated binding {teamwork_id} -> "
                f"{notion_page_id} (was {old_notion})."
            ),
            related_task_id=teamwork_id,
        )
        return existing

    binding = {
        "binding_id": str(uuid.uuid4()),
        "teamwork_id": teamwork_id,
        "notion_page_id": notion_page_id,
        "created_at": now,
        "last_verified": now,
        "status": "active",
    }
    _bindings[teamwork_id] = binding
    _notion_to_binding[notion_page_id] = teamwork_id

    _append_audit(
        agent_id=agent_id.strip().lower(),
        event_type="binding_created",
        description=(
            f"Created binding {teamwork_id} <-> " f"{notion_page_id}."
        ),
        related_task_id=teamwork_id,
    )
    return binding


@mcp.tool()
async def notion_lookup_binding(
    teamwork_id: Optional[str] = None,
    notion_page_id: Optional[str] = None,
) -> Dict[str, Any]:
    """Look up a binding by Teamwork id or Notion page id.

    Exactly one of the two parameters should be provided.
    Returns the binding record or an error.
    """
    if teamwork_id:
        binding = _bindings.get(teamwork_id)
        if binding is None:
            return {"error": "binding_not_found"}
        return binding

    if notion_page_id:
        tw_id = _notion_to_binding.get(notion_page_id)
        if tw_id is None:
            return {"error": "binding_not_found"}
        return _bindings[tw_id]

    return {"error": "provide teamwork_id or notion_page_id"}


@mcp.tool()
async def notion_list_bindings(
    status: Optional[str] = None,
    limit: int = 50,
) -> List[Dict[str, Any]]:
    """List all ID bindings, optionally filtered by status."""
    results = list(_bindings.values())
    if status:
        s = status.strip().lower()
        results = [r for r in results if r["status"] == s]
    results.sort(key=lambda b: b["created_at"], reverse=True)
    return results[:limit]


@mcp.tool()
async def notion_sync_status() -> Dict[str, Any]:
    """Return synchronisation health between Teamwork and Notion.

    Reports binding counts by status, audit-trail depth, and
    last activity timestamp.
    """
    status_counts: Dict[str, int] = {}
    for b in _bindings.values():
        s = b["status"]
        status_counts[s] = status_counts.get(s, 0) + 1

    return {
        "total_bindings": len(_bindings),
        "by_status": status_counts,
        "audit_trail_depth": len(_audit_trail),
        "last_audit_entry": (
            _audit_trail[-1]["timestamp"] if _audit_trail else None
        ),
        "checked_at": _now(),
    }
