"""MCP orchestrator: routing layer with action validation.

Provides a handler registry so that each action type maps to an
owning agent and handler function.  Every routed action is validated
against the agent roster before dispatch, and an evidence record is
collected for the evidence pipeline.
"""

import datetime
import hashlib
import json
from typing import Any, Callable, Dict, List, Optional

from analytics_mcp.coordinator import mcp
from analytics_mcp.tools.agents.agent_roster import (
    AGENTS,
    _log_rejection,
)

# ── handler registry ────────────────────────────────────────────────

# Maps action_type -> handler metadata.
_handler_registry: Dict[str, Dict[str, Any]] = {}

# Collected evidence records for routed actions.
_evidence_buffer: List[Dict[str, Any]] = []


def _hash_record(record: Dict[str, Any]) -> str:
    raw = json.dumps(record, sort_keys=True, default=str)
    return hashlib.sha256(raw.encode()).hexdigest()


# ── MCP tools ───────────────────────────────────────────────────────


@mcp.tool()
async def orchestrator_register_handler(
    action_type: str,
    owning_agent_id: str,
    description: str = "",
) -> Dict[str, Any]:
    """Register a handler for *action_type* owned by *owning_agent_id*.

    The owning agent must be on the roster.  Returns the registered
    handler entry or an error.
    """
    action_type = action_type.strip().lower()
    owning_agent_id = owning_agent_id.strip().lower()

    if owning_agent_id not in AGENTS:
        return {
            "error": "agent_not_found",
            "detail": (
                f"Agent '{owning_agent_id}' is not on the "
                "roster and cannot own a handler."
            ),
        }

    entry = {
        "action_type": action_type,
        "owning_agent_id": owning_agent_id,
        "description": description,
        "registered_at": (datetime.datetime.utcnow().isoformat() + "Z"),
    }
    _handler_registry[action_type] = entry
    return entry


@mcp.tool()
async def orchestrator_list_handlers() -> List[Dict[str, Any]]:
    """List every registered action handler.

    Returns handler metadata including the action type, owning
    agent, and registration timestamp.
    """
    return list(_handler_registry.values())


@mcp.tool()
async def orchestrator_validate_action(
    action_type: str,
    requesting_agent_id: str,
    required_capability: Optional[str] = None,
) -> Dict[str, Any]:
    """Validate that *requesting_agent_id* may invoke *action_type*.

    Checks:
    1. The action type has a registered handler.
    2. The requesting agent is on the roster.
    3. If *required_capability* is provided, the agent possesses it.

    Returns ``{"valid": true, ...}`` on success or an error dict.
    """
    action_type = action_type.strip().lower()
    requesting_agent_id = requesting_agent_id.strip().lower()

    handler = _handler_registry.get(action_type)
    if handler is None:
        return {
            "valid": False,
            "reason": "no_handler",
            "detail": f"No handler registered for '{action_type}'.",
        }

    if requesting_agent_id not in AGENTS:
        _log_rejection(
            requesting_agent_id,
            required_capability,
            "agent not on roster during action validation",
        )
        return {
            "valid": False,
            "reason": "agent_not_found",
        }

    if required_capability:
        cap = required_capability.strip().lower()
        agent = AGENTS[requesting_agent_id]
        if cap not in agent["capabilities"]:
            _log_rejection(
                requesting_agent_id,
                cap,
                "capability check failed during action validation",
            )
            return {
                "valid": False,
                "reason": "capability_not_permitted",
                "detail": (
                    f"Agent '{requesting_agent_id}' lacks "
                    f"capability '{cap}'."
                ),
            }

    return {
        "valid": True,
        "action_type": action_type,
        "requesting_agent_id": requesting_agent_id,
        "handler": handler,
    }


@mcp.tool()
async def orchestrator_route_action(
    action_type: str,
    requesting_agent_id: str,
    payload: Optional[Dict[str, Any]] = None,
    required_capability: Optional[str] = None,
) -> Dict[str, Any]:
    """Route an action through the orchestrator.

    Validates the action against the handler registry and agent
    roster, collects an evidence record, and returns the routing
    result.  The actual handler execution is the caller's
    responsibility; this tool performs gate-keeping and evidence
    capture only.
    """
    validation = await orchestrator_validate_action(
        action_type, requesting_agent_id, required_capability
    )
    if not validation.get("valid"):
        return {"routed": False, "validation": validation}

    evidence = {
        "timestamp": datetime.datetime.utcnow().isoformat() + "Z",
        "action_type": action_type,
        "requesting_agent_id": requesting_agent_id,
        "owning_agent_id": validation["handler"]["owning_agent_id"],
        "payload_summary": (list(payload.keys()) if payload else []),
        "record_hash": "",
    }
    evidence["record_hash"] = _hash_record(evidence)
    _evidence_buffer.append(evidence)

    return {
        "routed": True,
        "validation": validation,
        "evidence": evidence,
    }


@mcp.tool()
async def orchestrator_get_evidence(
    limit: int = 50,
) -> List[Dict[str, Any]]:
    """Return collected evidence records for routed actions.

    Most-recent records first, capped at *limit* (default 50).
    """
    return list(reversed(_evidence_buffer[-limit:]))
