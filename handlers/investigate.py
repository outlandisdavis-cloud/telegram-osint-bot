"""One-command investigations and their saved cases: /investigate, /cases,
/case, /pivot, /viz."""
from __future__ import annotations

import json

from aiogram import Router
from aiogram.filters import Command, CommandObject
from aiogram.types import BufferedInputFile, Message

from db import Database
from services import entities, guard
from services.investigate import build_report, classify, diff_findings, fmt_value
from services.jobs import Job, manager
from services.report import case_footer, save_case
from services.viz import empty_viz_help, format_connections, graph_for_case, render_html
from utils.fmt import clip, esc, short_ts

router = Router(name="investigate")

INVESTIGATE_USAGE = (
    "🧭 <b>Usage</b>: /investigate &lt;target&gt;\n"
    "Target can be a @username, phone number, email, domain, IP, BTC or ETH address.\n"
    "The type is detected automatically and the matching checks run as one job.\n"
    "Each report is saved as a case with structured findings: /cases lists them, "
    "/case &lt;id&gt; reopens one."
)

PIVOT_USAGE = (
    "🕸 <b>Usage</b>: /pivot &lt;target&gt;\n"
    "Walks the identifier graph from a known identifier: Telegram accounts, "
    "handles, emails, phones, domains, IPs and wallets that investigations "
    "linked together. Build the graph with /investigate first."
)


@router.message(Command("investigate"))
async def cmd_investigate(message: Message, command: CommandObject, db: Database) -> None:
    if message.from_user is None:
        return
    target = classify((command.args or "").strip())
    if target is None:
        await message.answer(INVESTIGATE_USAGE)
        return
    refusal = await guard.check(message, db, "investigate", target.value)
    if refusal:
        await message.answer(refusal)
        return

    actor = message.from_user.id

    async def factory(job: Job):
        job.progress = f"running {target.kind} checks"
        report, findings = await build_report(db, target)
        case_id, edges, digest = await save_case(
            db, actor, target.value, target.kind, report, findings
        )
        case_row = await db.investigation_get(case_id)
        connections = ""
        if case_row is not None:
            connections = format_connections(
                await graph_for_case(db, case_row), case_id=case_id
            )
        extra = f"\n\n{connections}" if connections else ""
        return report + extra + case_footer(case_id, digest, edges, target.value), None

    job = manager.submit(
        message.bot, message.chat.id, actor, "investigate",
        f"{target.kind} {target.value}", factory,
    )
    await message.answer(
        f"🧭 Job #{job.id} queued: investigating <b>{esc(target.kind)}</b> "
        f"<code>{esc(target.value)}</code>. /cancel {job.id} stops it."
    )


@router.message(Command("cases"))
async def cmd_cases(message: Message, db: Database) -> None:
    if message.from_user is None:
        return
    rows = await db.investigations_recent(message.from_user.id)
    if not rows:
        await message.answer("🗂 No saved investigations yet. Try /investigate &lt;target&gt;.")
        return
    lines = ["🗂 <b>Saved investigations</b> (newest first):"]
    for r in rows:
        shared = " · 🤝 shared" if r["shared"] else ""
        lines.append(
            f"  #{r['id']} · {esc(r['kind'])} <code>{esc(r['target'])}</code> · "
            f"{short_ts(r['ts'])}{shared}"
        )
    await message.answer("\n".join(lines))


@router.message(Command("case"))
async def cmd_case(message: Message, command: CommandObject, db: Database) -> None:
    if message.from_user is None:
        return
    tokens = (command.args or "").split()
    if len(tokens) == 2 and tokens[0] in {"share", "unshare"} and tokens[1].isdigit():
        row = await db.investigation_get(int(tokens[1]))
        if row is None or row["actor_id"] != message.from_user.id:
            await message.answer(f"No case #{tokens[1]} of yours.")
            return
        shared = tokens[0] == "share"
        await db.investigation_set_shared(row["id"], shared)
        await message.answer(
            f"🗂 Case #{row['id']} is "
            + ("now shared — other operators see it in /cases." if shared else "private again.")
        )
        return
    if len(tokens) != 1 or not tokens[0].isdigit():
        await message.answer(
            "🗂 <b>Usage</b>: /case &lt;id&gt; · /case share &lt;id&gt; · /case unshare &lt;id&gt;"
        )
        return
    raw = tokens[0]
    row = await db.investigation_get(int(raw))
    if row is None or (row["actor_id"] != message.from_user.id and not row["shared"]):
        await message.answer(f"No case #{raw} of yours.")
        return
    refusal = await guard.check(message, db, "investigate", row["target"])
    if refusal:
        await message.answer(refusal)
        return

    body = row["report"]
    meta: list[str] = []
    if row["actor_id"] != message.from_user.id:
        meta.append(f"🤝 shared by operator <code>{row['actor_id']}</code>")
    if row["report_hash"]:
        meta.append(f"🔐 sha256 <code>{row['report_hash'][:16]}…</code>")

    try:
        findings = json.loads(row["findings"] or "{}")
    except ValueError:
        findings = {}
    if findings:
        meta.append(f"🧾 {len(findings)} structured finding(s)")

    previous = await db.investigation_previous(row["target"], row["kind"], row["id"])
    if previous is not None:
        try:
            previous_findings = json.loads(previous["findings"] or "{}")
        except ValueError:
            previous_findings = {}
        changes = diff_findings(previous_findings, findings)
        if changes:
            meta.append(f"🔄 <b>Changed since case #{previous['id']}</b>:")
            for key, before, after in changes[:10]:
                meta.append(
                    f"  • {esc(key)}: {esc(fmt_value(before))} → <b>{esc(fmt_value(after))}</b>"
                )
        elif previous_findings:
            meta.append(f"🔄 No changes since case #{previous['id']} (same findings).")

    if meta:
        body += "\n\n" + "\n".join(meta)
    connections = format_connections(await graph_for_case(db, row), case_id=row["id"])
    if connections:
        body += "\n\n" + connections
    await message.answer(clip(body), disable_web_page_preview=True)


@router.message(Command("pivot"))
async def cmd_pivot(message: Message, command: CommandObject, db: Database) -> None:
    target = classify((command.args or "").strip())
    if target is None:
        await message.answer(PIVOT_USAGE)
        return

    data = await entities.neighbourhood(db, target.kind, target.value, depth=2)
    if data["root"] is None:
        await message.answer(
            f"🕸 <b>{esc(target.kind)}</b> <code>{esc(target.value)}</code> is not in the "
            "graph yet.\nRun <code>/investigate "
            f"{esc(target.value)}</code> to record it, then pivot again."
        )
        return

    root = data["root"]
    lines = [
        f"🕸 <b>Pivot</b> from {esc(root['label'] or root['value'])} "
        f"({esc(root['kind'])}) — {len(data['nodes']) - 1} linked node(s):"
    ]
    root_id = root["id"]
    seen: set[tuple] = set()
    for edge in data["edges"]:
        if edge["from_id"] == root_id:
            other = (edge["b_kind"], edge["b_value"], edge["b_label"])
        else:
            other = (edge["a_kind"], edge["a_value"], edge["a_label"])
        key = (other[0], other[1])
        if key in seen:
            continue
        seen.add(key)
        icon = entities.KIND_ICONS.get(other[0], "•")
        shown = other[2] or other[1]
        lines.append(
            f"  {icon} <b>{esc(shown)}</b> · {esc(edge['relation'])} "
            f"· {float(edge['confidence']) * 100:.0f}%"
        )
    if len(lines) == 1:
        lines.append("  No links recorded yet — findings from /investigate create them.")
    lines.append(
        "\n<i>Confidence is the evidence weight of the link, not proof of identity.</i>"
    )
    await message.answer(clip("\n".join(lines)), disable_web_page_preview=True)


VIZ_USAGE = (
    "🕸 <b>Usage</b>: /viz &lt;case id | target&gt;\n"
    "Sends a self-contained HTML diagram of a case's investigation links. "
    "Open it on a phone or PC. Group memberships are never drawn."
)


@router.message(Command("viz"))
async def cmd_viz(message: Message, command: CommandObject, db: Database) -> None:
    if message.from_user is None:
        return
    raw = (command.args or "").strip()
    if not raw:
        await message.answer(VIZ_USAGE)
        return

    case_row = None
    target_label = raw
    refusal = None
    if raw.isdigit():
        case_row = await db.investigation_get(int(raw))
        if case_row is None or (
            case_row["actor_id"] != message.from_user.id and not case_row["shared"]
        ):
            await message.answer(f"No case #{raw} of yours.")
            return
        target_label = case_row["target"]
        refusal = await guard.check(message, db, "viz", case_row["target"])
    else:
        target = classify(raw)
        if target is None:
            await message.answer(VIZ_USAGE)
            return
        target_label = target.value
        refusal = await guard.check(message, db, "viz", target.value)
        cases = await db.investigations_for_target(target.value)
        owned = [
            row for row in cases
            if row["actor_id"] == message.from_user.id or row["shared"]
        ]
        if owned:
            case_row = await db.investigation_get(owned[0]["id"])
    if refusal:
        await message.answer(refusal)
        return

    if case_row is None:
        await message.answer(empty_viz_help(target_label))
        return

    data = await graph_for_case(db, case_row)
    if data["root"] is None or len(data.get("edges") or []) == 0:
        await message.answer(empty_viz_help(case_row["target"]))
        return

    html = render_html(
        data,
        title=f"Connections · {case_row['kind']} {case_row['target']}",
        case_id=case_row["id"],
    )
    await message.answer_document(
        BufferedInputFile(html.encode("utf-8"), filename=f"case-{case_row['id']}-viz.html"),
        caption=(
            f"🕸 Case #{case_row['id']} · {esc(case_row['kind'])} "
            f"<code>{esc(case_row['target'])}</code>. Open the HTML file to see the diagram."
        ),
    )
