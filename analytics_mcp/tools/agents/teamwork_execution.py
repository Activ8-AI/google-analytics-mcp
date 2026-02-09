"""Teamwork execution enforcement.

Programmatic task management with evidence logging and strict
execution policy: "if it's not in Teamwork, it doesn't exist."
Every task mutation is captured in the evidence pipeline, and
enforcement checks reject work that has no corresponding
Teamwork task.
"""

import datetime
import json
import uuid
from typing import Any, Dict, List, Optional

from analytics_mcp.coordinator import mcp

# ── in-memory task store ────────────────────────────────────────────

_tasks: Dict[str, Dict[str, Any]] = {}
_execution_log: List[Dict[str, Any]] = []


def _now() -> str:
    return datetime.datetime.utcnow().isoformat() + "Z"


# ── MCP tools ───────────────────────────────────────────────────────


@mcp.tool()
async def teamwork_create_task(
    title: str,
    project_id: str,
    assigned_agent: str = "",
    description: str = "",
    priority: str = "normal",
    parent_task_id: Optional[str] = None,
    tags: Optional[List[str]] = None,
    notion_page_id: Optional[str] = None,
) -> Dict[str, Any]:
    """Create a new Teamwork task.

    Every task gets a unique id and is stored with full metadata.
    An evidence-log entry is appended so the creation is auditable.

    *notion_page_id* allows bidirectional binding at creation time.
    """
    task_id = f"TW-{uuid.uuid4().hex[:8].upper()}"
    now = _now()

    task = {
        "task_id": task_id,
        "title": title,
        "project_id": project_id,
        "assigned_agent": assigned_agent.strip().lower(),
        "description": description,
        "priority": priority,
        "status": "pending",
        "parent_task_id": parent_task_id,
        "tags": tags or [],
        "notion_page_id": notion_page_id,
        "created_at": now,
        "updated_at": now,
        "evidence": [],
        "history": [
            {
                "action": "created",
                "timestamp": now,
                "detail": f"Task '{title}' created.",
            }
        ],
    }
    _tasks[task_id] = task

    _execution_log.append(
        {
            "action": "task_created",
            "task_id": task_id,
            "timestamp": now,
        }
    )
    return task


@mcp.tool()
async def teamwork_update_task(
    task_id: str,
    status: Optional[str] = None,
    title: Optional[str] = None,
    description: Optional[str] = None,
    priority: Optional[str] = None,
    assigned_agent: Optional[str] = None,
    tags: Optional[List[str]] = None,
    evidence_note: str = "",
) -> Dict[str, Any]:
    """Update fields on an existing Teamwork task.

    Only supplied fields are changed.  Every update appends a
    history entry and an evidence-log record.
    """
    task = _tasks.get(task_id)
    if task is None:
        return {"error": "task_not_found"}

    now = _now()
    changes: Dict[str, Any] = {}

    if status is not None:
        changes["status"] = status
        task["status"] = status
    if title is not None:
        changes["title"] = title
        task["title"] = title
    if description is not None:
        changes["description"] = description
        task["description"] = description
    if priority is not None:
        changes["priority"] = priority
        task["priority"] = priority
    if assigned_agent is not None:
        agent = assigned_agent.strip().lower()
        changes["assigned_agent"] = agent
        task["assigned_agent"] = agent
    if tags is not None:
        changes["tags"] = tags
        task["tags"] = tags

    if not changes:
        return {"error": "no_changes", "task": task}

    task["updated_at"] = now
    task["history"].append(
        {
            "action": "updated",
            "timestamp": now,
            "changes": changes,
            "evidence_note": evidence_note,
        }
    )
    _execution_log.append(
        {
            "action": "task_updated",
            "task_id": task_id,
            "changes": list(changes.keys()),
            "timestamp": now,
        }
    )
    return task


@mcp.tool()
async def teamwork_get_task(
    task_id: str,
) -> Dict[str, Any]:
    """Retrieve a Teamwork task by id."""
    task = _tasks.get(task_id)
    if task is None:
        return {"error": "task_not_found"}
    return task


@mcp.tool()
async def teamwork_list_tasks(
    project_id: Optional[str] = None,
    status: Optional[str] = None,
    assigned_agent: Optional[str] = None,
    limit: int = 50,
) -> List[Dict[str, Any]]:
    """List Teamwork tasks with optional filters.

    Filters are combined with AND logic.  Results are ordered
    by creation date, most-recent first.
    """
    results = list(_tasks.values())

    if project_id:
        results = [t for t in results if t["project_id"] == project_id]
    if status:
        s = status.strip().lower()
        results = [t for t in results if t["status"] == s]
    if assigned_agent:
        a = assigned_agent.strip().lower()
        results = [t for t in results if t["assigned_agent"] == a]

    results.sort(key=lambda t: t["created_at"], reverse=True)
    return results[:limit]


@mcp.tool()
async def teamwork_enforce_policy(
    action_description: str,
    task_id: Optional[str] = None,
) -> Dict[str, Any]:
    """Enforce the execution policy: work must have a Teamwork task.

    Pass *task_id* to validate that the task exists and is in an
    actionable state.  If *task_id* is ``None`` or invalid the
    policy check fails and the action is blocked.

    Returns ``{"allowed": true, ...}`` or
    ``{"allowed": false, ...}`` with the blocking reason.
    """
    now = _now()

    if task_id is None:
        entry = {
            "allowed": False,
            "reason": "no_task_id",
            "detail": (
                "Execution policy requires a Teamwork task id. "
                "If it's not in Teamwork, it doesn't exist."
            ),
            "action_description": action_description,
            "checked_at": now,
        }
        _execution_log.append(
            {
                "action": "policy_blocked",
                "reason": "no_task_id",
                "timestamp": now,
            }
        )
        return entry

    task = _tasks.get(task_id)
    if task is None:
        entry = {
            "allowed": False,
            "reason": "task_not_found",
            "detail": f"Task '{task_id}' does not exist.",
            "action_description": action_description,
            "checked_at": now,
        }
        _execution_log.append(
            {
                "action": "policy_blocked",
                "reason": "task_not_found",
                "task_id": task_id,
                "timestamp": now,
            }
        )
        return entry

    blocked_statuses = {"completed", "cancelled", "archived"}
    if task["status"] in blocked_statuses:
        entry = {
            "allowed": False,
            "reason": "task_not_actionable",
            "detail": (
                f"Task '{task_id}' has status "
                f"'{task['status']}' and is not actionable."
            ),
            "action_description": action_description,
            "checked_at": now,
        }
        _execution_log.append(
            {
                "action": "policy_blocked",
                "reason": "task_not_actionable",
                "task_id": task_id,
                "timestamp": now,
            }
        )
        return entry

    _execution_log.append(
        {
            "action": "policy_allowed",
            "task_id": task_id,
            "timestamp": now,
        }
    )
    return {
        "allowed": True,
        "task_id": task_id,
        "task_status": task["status"],
        "action_description": action_description,
        "checked_at": now,
    }


@mcp.tool()
async def teamwork_batch_create_tasks(
    tasks: List[Dict[str, Any]],
    project_id: str,
) -> Dict[str, Any]:
    """Batch-create multiple Teamwork tasks.

    Each element in *tasks* should have at least a ``title`` key.
    Optional keys: ``description``, ``priority``, ``assigned_agent``,
    ``tags``, ``parent_task_id``, ``notion_page_id``.

    Returns the list of created task records and a summary.
    """
    created = []
    errors = []
    for i, spec in enumerate(tasks):
        title = spec.get("title")
        if not title:
            errors.append({"index": i, "error": "missing_title"})
            continue
        task = await teamwork_create_task(
            title=title,
            project_id=project_id,
            assigned_agent=spec.get("assigned_agent", ""),
            description=spec.get("description", ""),
            priority=spec.get("priority", "normal"),
            parent_task_id=spec.get("parent_task_id"),
            tags=spec.get("tags"),
            notion_page_id=spec.get("notion_page_id"),
        )
        created.append(task)

    return {
        "created_count": len(created),
        "error_count": len(errors),
        "created": created,
        "errors": errors,
    }


@mcp.tool()
async def teamwork_get_execution_log(
    limit: int = 50,
) -> List[Dict[str, Any]]:
    """Return execution-policy log entries, most-recent first."""
    return list(reversed(_execution_log[-limit:]))
