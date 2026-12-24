"""Shared report pieces: key findings, source status, HIBP timelines, cases."""
from __future__ import annotations

import hashlib
import logging

from db import Database
from services import entities
from utils.fmt import esc

LOG = logging.getLogger("report")


def source(name: str, status: str, reason: str = "") -> dict:
    return {"name": name, "status": status, "reason": reason}


def format_sources(sources: list[dict]) -> str:
    """One status line: '6 answered · 1 failed (reason) · 1 skipped (no key)'."""
    answered = [s for s in sources if s.get("status") == "answered"]
    failed = [s for s in sources if s.get("status") == "failed"]
    skipped = [s for s in sources if s.get("status") == "skipped"]
    parts = [f"{len(answered)} answered"]
    if failed:
        reasons = "; ".join(
            f"{s['name']}: {s.get('reason') or 'failed'}" for s in failed[:3]
        )
        extra = f" +{len(failed) - 3} more" if len(failed) > 3 else ""
        parts.append(f"{len(failed)} failed ({reasons}{extra})")
    if skipped:
        reasons = "; ".join(
            (s.get("reason") or s["name"]) for s in skipped[:3]
        )
        extra = f" +{len(skipped) - 3} more" if len(skipped) > 3 else ""
        parts.append(f"{len(skipped)} skipped ({reasons}{extra})")
    return "📡 Sources: " + " · ".join(parts)


def format_key_findings(items: list[tuple[str, float | None]]) -> list[str]:
    lines = ["🔑 <b>Key findings</b>"]
    if not items:
        lines.append("  • No corroborated identifiers yet.")
        return lines
    for text, confidence in items[:8]:
        suffix = f" · {int(round(confidence * 100))}%" if confidence is not None else ""
        lines.append(f"  • {text}{suffix}")
    return lines


def format_next_steps(steps: list[str]) -> list[str]:
    if not steps:
        return []
    lines = ["", "💡 <b>Next steps</b>"]
    for step in steps[:6]:
        lines.append(f"  • {step}")
    return lines


def assemble(
    header: str,
    body: list[str],
    *,
    key_findings: list[tuple[str, float | None]],
    sources: list[dict],
    next_steps: list[str] | None = None,
) -> str:
    lines = [header, ""]
    lines.extend(format_key_findings(key_findings))
    if sources:
        lines.append(format_sources(sources))
    if body:
        lines.append("")
        lines.extend(body)
    lines.extend(format_next_steps(next_steps or []))
    return "\n".join(lines)


def format_hibp(
    breaches: list[dict] | None,
    *,
    status: str,
    reason: str = "",
    key_configured: bool = False,
) -> list[str]:
    """Date-sorted breach timeline with leaked data classes and password flags."""
    if status == "skipped" or (breaches is None and not key_configured and status != "failed"):
        return [
            "🩹 Breaches: not checked — get a key at "
            '<a href="https://haveibeenpwned.com/API/Key">haveibeenpwned.com</a> '
            "(low-cost) and set <code>HIBP_API_KEY</code>"
        ]
    if status == "failed" or breaches is None:
        why = esc(reason or "provider error")
        return [f"🩹 Breaches: check failed ({why})"]
    if not breaches:
        return ["🩹 Breaches: ✅ none known on Have I Been Pwned"]

    ordered = sorted(breaches, key=lambda b: b.get("date") or "9999-99-99")
    lines = [f"🩹 <b>Breaches: found in {len(ordered)}</b> (oldest first):"]
    exposed = [b["name"] for b in ordered if b.get("passwords")]
    if exposed:
        shown = ", ".join(esc(n) for n in exposed[:6])
        more = f" (+{len(exposed) - 6} more)" if len(exposed) > 6 else ""
        lines.append(f"  ⚠️ <b>Password exposure</b> in {shown}{more}")
    for b in ordered:
        when = esc(b.get("date") or "unknown date")
        data = f" — {esc(b['data'])}" if b.get("data") else ""
        flag = " · 🔑 passwords" if b.get("passwords") else ""
        lines.append(f"  • {when} · <b>{esc(b['name'])}</b>{data}{flag}")
    return lines


def keyed_line(label: str, outcome, *, skipped_html: str, ok_html: str | None = None) -> str:
    """User-facing line for a keyed provider: skipped vs failed vs answered."""
    if outcome.status == "skipped":
        return skipped_html
    if outcome.status == "failed":
        return f"{label}: check failed ({esc(outcome.reason or 'provider error')})"
    if ok_html is not None:
        return ok_html
    return f"{label}: answered"


async def save_case(
    db: Database,
    actor_id: int,
    target: str,
    kind: str,
    report: str,
    findings: dict | None = None,
) -> tuple[int, int, str]:
    """Persist a report as a case and write findings into the entity graph."""
    digest = hashlib.sha256(report.encode("utf-8")).hexdigest()
    case_id = await db.investigation_add(actor_id, target, kind, report, findings, digest)
    edges = 0
    try:
        edges = await entities.record_findings(db, kind, target, findings or {})
    except Exception:
        LOG.exception("could not record findings in the entity graph")
    return case_id, edges, digest


def case_footer(case_id: int, digest: str, edges: int, target: str) -> str:
    footer = f"\n\n💾 Saved as case #{case_id} · sha256 <code>{digest[:16]}…</code>"
    if edges:
        footer += f" · 🕸 {edges} graph link(s)"
    footer += (
        f"\n/case {case_id} reopens it · /pivot {esc(target)} walks its links"
        f" · /viz {case_id} draws them."
    )
    return footer
