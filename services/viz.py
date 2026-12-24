"""Investigation-only relationship views: Connections text and a self-contained HTML diagram.

Built only from entities / entity_edges written by investigations. Group
memberships and chat sightings are never drawn.
"""
from __future__ import annotations

import html
import math
from collections import defaultdict, deque

from db import Database
from services import entities
from utils.fmt import esc

LINE_CAP = 15
UNVERIFIED_RELATIONS = frozenset(
    {"handle_guess", "alias_variant", "linked_handle", "extracted_email"}
)
KIND_COLORS = {
    "user": "#4c6ef5",
    "username": "#4c6ef5",
    "handle": "#15aabf",
    "email": "#fab005",
    "phone": "#40c057",
    "domain": "#7950f2",
    "ip": "#fd7e14",
    "btc": "#f59f00",
    "eth": "#868e96",
    "url": "#e64980",
}


def _source(edge: dict) -> str:
    return (edge.get("evidence") or edge.get("relation") or "investigation").strip()


def _unverified(edge: dict) -> bool:
    relation = str(edge.get("relation") or "")
    evidence = str(edge.get("evidence") or "").lower()
    return relation in UNVERIFIED_RELATIONS or "extract" in evidence or float(edge.get("confidence") or 0) < 0.4


def _other(edge: dict, root_id: int) -> tuple[str, str, str]:
    if edge["from_id"] == root_id:
        return edge["b_kind"], edge["b_value"], edge.get("b_label") or edge["b_value"]
    return edge["a_kind"], edge["a_value"], edge.get("a_label") or edge["a_value"]


async def graph_for_case(db: Database, case_row) -> dict:
    kind = case_row["kind"]
    target = case_row["target"]
    # Username cases store the handle; entity kind may be username.
    data = await entities.neighbourhood(db, kind, target, depth=2)
    if data["root"] is None and kind == "username":
        data = await entities.neighbourhood(db, "handle", target, depth=2)
    return data


def format_connections(
    data: dict,
    *,
    case_id: int | None,
    case_label: str | None = None,
) -> str:
    """Compact text tree of investigation links. Caps at about 15 lines."""
    root = data.get("root")
    if root is None:
        return ""
    root_id = root["id"]
    case_txt = f"case #{case_id}" if case_id else (case_label or "investigation")
    lines = [
        "🔗 <b>Connections</b>",
        f"  {esc(root.get('label') or root['value'])} ({esc(root['kind'])}) · {esc(case_txt)}",
    ]
    seen: set[tuple] = set()
    extras = 0
    for edge in data.get("edges") or []:
        other_kind, other_value, other_label = _other(edge, root_id)
        key = (other_kind, other_value, edge.get("relation"))
        if key in seen:
            continue
        seen.add(key)
        conf = int(round(float(edge.get("confidence") or 0) * 100))
        lead = " · unverified" if _unverified(edge) else ""
        line = (
            f"  ├ {esc(other_label)} ({esc(other_kind)}) · {esc(_source(edge))} "
            f"· {conf}%{lead} · {esc(case_txt)}"
        )
        if len(lines) >= LINE_CAP:
            extras += 1
            continue
        lines.append(line)
    if extras:
        viz = f"/viz {case_id}" if case_id else "/viz"
        lines.append(f"  +{extras} more · {viz}")
    elif case_id:
        lines.append(f"  /viz {case_id} opens the diagram")
    if len(lines) == 2:
        lines.append("  No identifier links recorded yet.")
    return "\n".join(lines)


def empty_viz_help(target: str) -> str:
    shown = esc(target)
    return (
        f"🕸 No investigation links for <code>{shown}</code> yet.\n"
        "Try:\n"
        f"  /investigate {shown}\n"
        f"  /lookup {shown}\n"
        f"  /sherlock {shown}\n"
        f"  /email {shown}"
    )


def _layout(nodes: list[dict], edges: list[dict], root_id: int) -> dict[int, tuple[float, float]]:
    adj: dict[int, set[int]] = defaultdict(set)
    for edge in edges:
        adj[edge["from_id"]].add(edge["to_id"])
        adj[edge["to_id"]].add(edge["from_id"])
    hops = {root_id: 0}
    queue = deque([root_id])
    while queue:
        current = queue.popleft()
        for nxt in sorted(adj[current]):
            if nxt not in hops:
                hops[nxt] = hops[current] + 1
                queue.append(nxt)
    by_hop: dict[int, list[int]] = defaultdict(list)
    for node in nodes:
        by_hop[hops.get(node["id"], 1)].append(node["id"])
    positions: dict[int, tuple[float, float]] = {}
    cx, cy = 400.0, 300.0
    positions[root_id] = (cx, cy)
    for hop, ids in sorted(by_hop.items()):
        if hop == 0:
            continue
        radius = 90.0 + hop * 110.0
        count = max(1, len(ids))
        for index, node_id in enumerate(sorted(ids)):
            angle = (2 * math.pi * index / count) - math.pi / 2
            positions[node_id] = (cx + radius * math.cos(angle), cy + radius * math.sin(angle))
    return positions


def render_html(data: dict, *, title: str, case_id: int | None) -> str:
    """Self-contained HTML + inline SVG. No external scripts or network calls."""
    root = data["root"]
    nodes = data.get("nodes") or []
    edges = data.get("edges") or []
    positions = _layout(nodes, edges, root["id"])
    parts = [
        "<!DOCTYPE html><html lang='en'><head><meta charset='utf-8'>",
        "<meta name='viewport' content='width=device-width, initial-scale=1'>",
        f"<title>{html.escape(title)}</title>",
        "<style>",
        "body{font-family:sans-serif;margin:16px;background:#111;color:#eee}",
        "svg{width:100%;height:auto;background:#1b1b1b;border-radius:8px}",
        ".legend span{display:inline-block;margin:0 8px 6px 0}",
        ".swatch{display:inline-block;width:10px;height:10px;border-radius:50%;margin-right:4px}",
        "</style></head><body>",
        f"<h1>{html.escape(title)}</h1>",
        "<p>Investigation identifier links only. Dashed edges are unverified leads.</p>",
        "<div class='legend'>",
    ]
    for kind, color in KIND_COLORS.items():
        parts.append(
            f"<span><i class='swatch' style='background:{color}'></i>{html.escape(kind)}</span>"
        )
    parts.append("</div>")
    parts.append("<svg viewBox='0 0 800 600' role='img'>")
    drawn = set()
    for edge in edges:
        a, b = edge["from_id"], edge["to_id"]
        key = (min(a, b), max(a, b), edge.get("relation"))
        if key in drawn or a not in positions or b not in positions:
            continue
        drawn.add(key)
        x1, y1 = positions[a]
        x2, y2 = positions[b]
        dash = " stroke-dasharray='6 4'" if _unverified(edge) else ""
        conf = int(round(float(edge.get("confidence") or 0) * 100))
        label = f"{_source(edge)} · {conf}%"
        mx, my = (x1 + x2) / 2, (y1 + y2) / 2
        parts.append(
            f"<line x1='{x1:.1f}' y1='{y1:.1f}' x2='{x2:.1f}' y2='{y2:.1f}' "
            f"stroke='#adb5bd' stroke-width='1.5'{dash}/>"
        )
        parts.append(
            f"<text x='{mx:.1f}' y='{my:.1f}' fill='#ced4da' font-size='10' "
            f"text-anchor='middle'>{html.escape(label)}</text>"
        )
    for node in nodes:
        if node["id"] not in positions:
            continue
        x, y = positions[node["id"]]
        color = KIND_COLORS.get(node.get("kind"), "#868e96")
        name = node.get("label") or node.get("value") or "?"
        parts.append(f"<circle cx='{x:.1f}' cy='{y:.1f}' r='16' fill='{color}'/>")
        parts.append(
            f"<text x='{x:.1f}' y='{y + 30:.1f}' fill='#f8f9fa' font-size='11' "
            f"text-anchor='middle'>{html.escape(str(name)[:28])}</text>"
        )
    parts.append("</svg>")
    if case_id:
        parts.append(f"<p>Case #{case_id}</p>")
    parts.append("</body></html>")
    return "".join(parts)
