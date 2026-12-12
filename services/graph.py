"""Entity graph export: users and chats as nodes, memberships as edges, in GEXF
(opens directly in Gephi)."""
from __future__ import annotations

import os
import tempfile

import networkx as nx

from db import Database
from utils.fmt import esc


def build_graph(rows) -> nx.Graph:
    graph = nx.Graph()
    for r in rows:
        name = " ".join(p for p in (r["first_name"], r["last_name"]) if p) or str(r["user_id"])
        if r["username"]:
            name = f"{name} (@{r['username']})"
        chat = r["chat_title"] or r["chat_username"] or str(r["chat_id"])
        uid, cid = f"user:{r['user_id']}", f"chat:{r['chat_id']}"
        graph.add_node(uid, label=name, kind="user")
        graph.add_node(cid, label=chat, kind=str(r["chat_type"] or "chat"))
        graph.add_edge(uid, cid, status=str(r["status"] or ""), msgs=int(r["msg_count"] or 0))
    return graph


async def export_gexf(db: Database) -> tuple[bytes, int, int]:
    """Returns (gexf bytes, node count, edge count)."""
    graph = build_graph(await db.export_memberships())
    with tempfile.TemporaryDirectory() as tmp:
        path = os.path.join(tmp, "graph.gexf")
        nx.write_gexf(graph, path)
        with open(path, "rb") as fh:
            data = fh.read()
    return data, graph.number_of_nodes(), graph.number_of_edges()


# Centrality and community detection are O(n^2)-ish; skip them on big graphs.
BETWEENNESS_MAX_NODES = 400
LOUVAIN_MAX_NODES = 3000


def analyse(graph: nx.Graph, top: int = 5) -> dict:
    """Structure of the entity graph: components, hubs, brokers, communities."""
    nodes = graph.number_of_nodes()
    if nodes == 0:
        return {"nodes": 0, "edges": 0, "components": [], "hubs": [], "brokers": [], "communities": []}

    components = sorted(nx.connected_components(graph), key=len, reverse=True)
    hubs = sorted(graph.degree, key=lambda item: item[1], reverse=True)[:top]

    brokers: list[tuple[str, float]] = []
    if nodes <= BETWEENNESS_MAX_NODES:
        centrality = nx.betweenness_centrality(graph)
        brokers = sorted(centrality.items(), key=lambda item: item[1], reverse=True)[:top]

    communities: list[list[str]] = []
    if nodes <= LOUVAIN_MAX_NODES:
        try:
            communities = [
                sorted(c) for c in nx.community.louvain_communities(graph, seed=7)
            ]
            communities.sort(key=len, reverse=True)
        except Exception:  # pragma: no cover - defensive
            communities = []

    return {
        "nodes": nodes,
        "edges": graph.number_of_edges(),
        "components": [len(c) for c in components[:5]],
        "hubs": hubs,
        "brokers": brokers,
        "communities": communities[:5],
    }


def _name(graph: nx.Graph, node_id: str) -> str:
    return str(graph.nodes.get(node_id, {}).get("label") or node_id)


def format_analysis(graph: nx.Graph, stats: dict) -> str:
    if not stats["nodes"]:
        return "🕸 The graph is empty — collect some memberships first."

    lines = [
        f"🕸 <b>Network analysis</b> — {stats['nodes']:,} nodes · {stats['edges']:,} memberships"
    ]
    if stats["components"]:
        sizes = ", ".join(f"{size:,}" for size in stats["components"])
        lines.append(f"🧩 components: {len(stats['components'])} shown (largest first: {sizes})")
    if stats["hubs"]:
        lines.append("\n🏆 <b>Most connected</b> (degree):")
        for node_id, degree in stats["hubs"]:
            lines.append(f"  • {esc(_name(graph, node_id))} — {degree}")
    if stats["brokers"]:
        lines.append("\n🌉 <b>Brokers</b> (betweenness — bridges between clusters):")
        for node_id, score in stats["brokers"]:
            lines.append(f"  • {esc(_name(graph, node_id))} — {score:.3f}")
    else:
        lines.append("\n🌉 brokers: graph too large for betweenness (n > 400)")
    if stats["communities"]:
        lines.append(f"\n🏘 <b>Communities</b> (Louvain): {len(stats['communities'])} largest")
        for index, members in enumerate(stats["communities"], 1):
            chat_count = sum(1 for m in members if m.startswith("chat:"))
            lines.append(
                f"  {index}. {len(members)} nodes · {chat_count} chats · "
                f"e.g. {esc(_name(graph, members[0]))}"
            )
    lines.append("\n<i>/graph exports the whole thing as GEXF for Gephi.</i>")
    return "\n".join(lines)


async def graph_summary(db: Database) -> str:
    graph = build_graph(await db.export_memberships())
    return format_analysis(graph, analyse(graph))
