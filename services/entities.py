"""Entity graph: identifiers as nodes, findings as evidence-backed edges.

Telegram users, usernames, phones, emails, domains, IPs and wallets all end up
in one graph so /pivot can walk from any identifier to everything connected to
it — the part of OSINT that a pile of per-source text reports cannot do.

Edges carry the relation and a confidence, so a weak "same local-part" guess is
visibly weaker than a resolvable "this email's GitHub account" link.
"""
from __future__ import annotations

import logging

from db import Database

LOG = logging.getLogger("entities")

KIND_ICONS = {
    "user": "👤",
    "username": "👤",
    "handle": "@",
    "phone": "📱",
    "email": "📧",
    "domain": "🌐",
    "ip": "🛰",
    "btc": "₿",
    "eth": "⟠",
    "url": "🔗",
}


def normalize(kind: str, value: str) -> str:
    text = (value or "").strip()
    if kind in ("handle", "username"):
        return text.lstrip("@").lower()
    if kind in ("email", "domain"):
        return text.lower().rstrip("/")
    if kind == "phone":
        digits = "".join(c for c in text if c.isdigit())
        return f"+{digits}" if digits else text
    return text


async def link(
    db: Database,
    a_kind: str,
    a_value: str,
    b_kind: str,
    b_value: str,
    relation: str,
    *,
    evidence: str = "",
    confidence: float = 0.5,
) -> bool:
    """Create/refresh an edge between two identifiers. False if unusable."""
    a_value, b_value = normalize(a_kind, a_value), normalize(b_kind, b_value)
    if not a_value or not b_value or (a_kind, a_value) == (b_kind, b_value):
        return False
    a_id = await db.entity_upsert(a_kind, a_value)
    b_id = await db.entity_upsert(b_kind, b_value)
    if a_id is None or b_id is None:
        return False
    await db.entity_link(a_id, b_id, relation, evidence[:300], confidence)
    return True


async def record_findings(db: Database, kind: str, value: str, findings: dict) -> int:
    """Write a case's identifiers into the graph. Returns edges touched."""
    root = await db.entity_upsert(kind, normalize(kind, value))
    if root is None:
        return 0

    edges = 0
    user_id = findings.get("telegram_user")
    if isinstance(user_id, int):
        edges += await link(
            db, kind, value, "user", str(user_id), "telegram_account",
            evidence="telegram", confidence=0.9,
        )
    elif isinstance(user_id, str) and user_id.isdigit():
        edges += await link(
            db, kind, value, "user", user_id, "telegram_account",
            evidence="telegram", confidence=0.9,
        )

    for login in (findings.get("github") or [])[:5]:
        edges += await link(
            db, kind, value, "handle", str(login), "github_account",
            evidence="github", confidence=0.7,
        )

    if findings.get("gravatar"):
        edges += await link(
            db, kind, value, "url", str(findings["gravatar"]), "gravatar_profile",
            evidence="gravatar", confidence=0.6,
        )

    if findings.get("resolved_ip"):
        edges += await link(
            db, kind, value, "ip", str(findings["resolved_ip"]), "resolves_to",
            evidence="dns", confidence=0.9,
        )

    if kind == "email":
        local = normalize("email", value).split("@")[0]
        if local.isalnum() and len(local) >= 4:
            edges += await link(
                db, kind, value, "handle", local, "handle_guess",
                evidence="local-part guess", confidence=0.3,
            )

    if findings.get("github_profile"):
        edges += await link(
            db, kind, value, "handle", str(findings["github_profile"]),
            "github_account", evidence="github", confidence=0.7,
        )

    for item in (findings.get("profiles") or [])[:20]:
        url = item.get("url") if isinstance(item, dict) else str(item)
        if url:
            edges += await link(
                db, kind, value, "url", url, "claimed_profile",
                evidence="sherlock/maigret", confidence=0.5,
            )

    for site in (findings.get("holehe") or [])[:20]:
        edges += await link(
            db, kind, value, "handle", str(site), "registered_on",
            evidence="holehe", confidence=0.55,
        )

    for email in (findings.get("emails") or [])[:5]:
        edges += await link(
            db, kind, value, "email", str(email), "extracted_email",
            evidence="maigret extraction", confidence=0.45,
        )

    for handle in (findings.get("linked_handles") or [])[:8]:
        edges += await link(
            db, kind, value, "handle", str(handle), "linked_handle",
            evidence="maigret extraction", confidence=0.4,
        )

    for handle in (findings.get("aliases") or [])[:8]:
        edges += await link(
            db, kind, value, "handle", str(handle), "alias_variant",
            evidence="aliases", confidence=0.35,
        )
    return edges


async def neighbourhood(db: Database, kind: str, value: str, depth: int = 1) -> dict:
    """BFS around an identifier: {'root': row|None, 'nodes': [...], 'edges': [...]}."""
    root = await db.entity_get(kind, normalize(kind, value))
    if root is None:
        return {"root": None, "nodes": [], "edges": []}

    seen = {root["id"]}
    nodes = [dict(root)]
    edges: list[dict] = []
    frontier = [root["id"]]
    for _ in range(max(1, min(depth, 3))):
        next_frontier: list[int] = []
        for node_id in frontier:
            for row in await db.entity_neighbours(node_id):
                edges.append(dict(row))
                for other_id in (row["from_id"], row["to_id"]):
                    if other_id not in seen:
                        seen.add(other_id)
                        next_frontier.append(other_id)
                        other = await db.entity_get_by_id(other_id)
                        if other is not None:
                            nodes.append(dict(other))
        frontier = next_frontier
        if not frontier:
            break
    return {"root": dict(root), "nodes": nodes, "edges": edges}


def label(node: dict) -> str:
    icon = KIND_ICONS.get(node.get("kind"), "•")
    name = node.get("label") or node.get("value") or "?"
    return f"{icon} {name}"
