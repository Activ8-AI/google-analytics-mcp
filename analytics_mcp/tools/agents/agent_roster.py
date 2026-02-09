"""Agent roster: authoritative allowlist with capability enforcement.

Defines the canonical set of agents (Prime, Claude, MCP, Repo, Notion)
and their permitted capabilities.  Every action in the system must
originate from a rostered agent operating within its declared scope.
Unrecognised agents or out-of-scope requests are rejected and logged.
"""

import datetime
import hashlib
import json
from typing import Any, Dict, List, Optional

from analytics_mcp.coordinator import mcp

# ── agent definitions ───────────────────────────────────────────────

AGENTS: Dict[str, Dict[str, Any]] = {
    "prime": {
        "id": "prime",
        "name": "Prime",
        "description": (
            "Strategic coordinator. Owns planning, delegation, "
            "and cross-agent orchestration."
        ),
        "capabilities": [
            "plan",
            "delegate",
            "approve",
            "escalate",
            "review",
        ],
        "status": "active",
    },
    "claude": {
        "id": "claude",
        "name": "Claude",
        "description": (
            "Execution agent. Performs code generation, analysis, "
            "and documentation tasks."
        ),
        "capabilities": [
            "execute",
            "analyse",
            "generate",
            "document",
            "test",
        ],
        "status": "active",
    },
    "mcp": {
        "id": "mcp",
        "name": "MCP",
        "description": (
            "Tool-server bridge. Exposes infrastructure tools "
            "and manages tool lifecycle."
        ),
        "capabilities": [
            "serve_tools",
            "route",
            "validate",
            "monitor",
        ],
        "status": "active",
    },
    "repo": {
        "id": "repo",
        "name": "Repo",
        "description": (
            "Repository guardian. Manages version control, CI/CD "
            "triggers, and code-review gates."
        ),
        "capabilities": [
            "commit",
            "branch",
            "merge",
            "review",
            "ci_trigger",
        ],
        "status": "active",
    },
    "notion": {
        "id": "notion",
        "name": "Notion",
        "description": (
            "Governance layer. Maintains canonical project state "
            "in Notion databases and audit trails."
        ),
        "capabilities": [
            "read_db",
            "write_db",
            "audit",
            "sync",
            "schema_manage",
        ],
        "status": "active",
    },
}

# ── in-memory rejection log ────────────────────────────────────────

_rejection_log: List[Dict[str, Any]] = []


def _log_rejection(
    agent_id: str,
    capability: Optional[str],
    reason: str,
) -> Dict[str, Any]:
    """Record a rejected access attempt and return the entry."""
    entry = {
        "timestamp": datetime.datetime.utcnow().isoformat() + "Z",
        "agent_id": agent_id,
        "requested_capability": capability,
        "reason": reason,
        "entry_hash": "",
    }
    raw = json.dumps(entry, sort_keys=True)
    entry["entry_hash"] = hashlib.sha256(raw.encode()).hexdigest()
    _rejection_log.append(entry)
    return entry


# ── MCP tools ──────────────────────────────────────────────────────


@mcp.tool()
async def roster_list_agents() -> List[Dict[str, Any]]:
    """List all agents in the authoritative roster.

    Returns every registered agent with its id, name, description,
    capabilities, and current status.
    """
    return list(AGENTS.values())


@mcp.tool()
async def roster_get_agent(
    agent_id: str,
) -> Dict[str, Any]:
    """Look up a single agent by id.

    Returns the agent record or an error if the agent is not
    on the roster.
    """
    agent_id = agent_id.strip().lower()
    agent = AGENTS.get(agent_id)
    if agent is None:
        rejection = _log_rejection(agent_id, None, "agent not on roster")
        return {"error": "agent_not_found", "rejection": rejection}
    return agent


@mcp.tool()
async def roster_check_capability(
    agent_id: str,
    capability: str,
) -> Dict[str, Any]:
    """Check whether *agent_id* is permitted to use *capability*.

    Returns ``{"allowed": true}`` when the agent exists and the
    capability is in its declared set; otherwise logs a rejection
    and returns ``{"allowed": false, ...}``.
    """
    agent_id = agent_id.strip().lower()
    capability = capability.strip().lower()

    agent = AGENTS.get(agent_id)
    if agent is None:
        rejection = _log_rejection(agent_id, capability, "agent not on roster")
        return {
            "allowed": False,
            "reason": "agent_not_found",
            "rejection": rejection,
        }

    if capability not in agent["capabilities"]:
        rejection = _log_rejection(
            agent_id,
            capability,
            f"capability '{capability}' not in agent scope",
        )
        return {
            "allowed": False,
            "reason": "capability_not_permitted",
            "rejection": rejection,
        }

    return {"allowed": True, "agent_id": agent_id, "capability": capability}


@mcp.tool()
async def roster_get_rejection_log(
    limit: int = 50,
) -> List[Dict[str, Any]]:
    """Return the most recent rejection-log entries.

    Each entry includes a SHA-256 hash of the record for tamper
    detection.  *limit* caps the number of entries returned
    (default 50, most-recent first).
    """
    return list(reversed(_rejection_log[-limit:]))
