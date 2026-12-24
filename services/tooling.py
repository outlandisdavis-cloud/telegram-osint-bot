"""Wrappers for external OSINT CLI tools (subprocess-based, isolated venvs).

Sherlock       — sweep ~400 social networks for a username (.venv, pip)
theHarvester   — domain recon: emails / hosts / IPs / people (tools/.venv-h)

Each wrapper parses the tool's stdout into structured data and enforces a
hard timeout so a hung scan can't wedge a handler. Parsers are pure and
offline-testable; only the run_* functions touch subprocesses/network.
"""
from __future__ import annotations

import asyncio
import json
import logging
import os
import re
import tempfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
SHERLOCK_BIN = os.path.join(ROOT, ".venv", "bin", "sherlock")
HARVESTER_BIN = os.path.join(ROOT, "tools", ".venv-h", "bin", "theHarvester")
HOLEHE_BIN = os.path.join(ROOT, "tools", ".venv-holehe", "bin", "holehe")
MAIGRET_BIN = os.path.join(ROOT, "tools", ".venv-maigret", "bin", "maigret")

LOG = logging.getLogger("tooling")

# Keyless theHarvester sources that reliably work without API keys.
HARVESTER_DEFAULT_SOURCES = (
    "crtsh,dnsdumpster,duckduckgo,hackertarget,otx,rapiddns,urlscan"
)

SHERLOCK_LINE = re.compile(r"^\[\+\]\s+(.+?):\s+(https?://\S+)\s*$")
SHERLOCK_DONE = re.compile(r"Search completed with (\d+) results")
HARVESTER_FOUND = re.compile(r"^\[\*\]\s+(.+?)\s+found:\s*(\d+)\s*$")
HARVESTER_NONE = re.compile(r"^\[\*\]\s+No\s+(.+?)\s+found\.?\s*$")
HARVESTER_SEP = re.compile(r"^-{3,}\s*$")


class ToolError(Exception):
    pass


class ToolTimeout(ToolError):
    pass


def sherlock_available() -> bool:
    return os.path.isfile(SHERLOCK_BIN)


def harvester_available() -> bool:
    return os.path.isfile(HARVESTER_BIN)


def holehe_available() -> bool:
    return os.path.isfile(HOLEHE_BIN)


def maigret_available() -> bool:
    return os.path.isfile(MAIGRET_BIN)


async def _run(argv: list[str], timeout: float, cwd: str | None = None) -> tuple[int, str]:
    LOG.info("running: %s", " ".join(argv))
    proc = await asyncio.create_subprocess_exec(
        *argv,
        stdout=asyncio.subprocess.PIPE,
        stderr=asyncio.subprocess.STDOUT,
        cwd=cwd,
    )
    try:
        out, _ = await asyncio.wait_for(proc.communicate(), timeout)
    except TimeoutError:
        proc.kill()
        await proc.wait()
        raise ToolTimeout(f"tool exceeded {timeout:.0f}s and was killed") from None
    return proc.returncode or 0, out.decode(errors="replace")


# --- Sherlock ------------------------------------------------------------------------


def parse_sherlock(stdout: str) -> dict:
    """Extract found profiles + the completion count from sherlock output."""
    found: list[tuple[str, str]] = []
    completed: int | None = None
    for line in stdout.splitlines():
        line = line.strip()
        m = SHERLOCK_LINE.match(line)
        if m:
            found.append((m.group(1), m.group(2)))
            continue
        m = SHERLOCK_DONE.search(line)
        if m:
            completed = int(m.group(1))
    return {"found": found, "reported_count": completed}


async def run_sherlock(
    username: str, sites: list[str] | None = None, timeout: float = 300.0
) -> dict:
    """Sweep social networks for a username. `sites` limits the check."""
    if not sherlock_available():
        raise ToolError("sherlock is not installed (pip install sherlock-project)")
    argv = [SHERLOCK_BIN, username, "--print-found", "--no-color", "--timeout", "10"]
    for site in sites or []:
        argv += ["--site", site.strip()]
    code, out = await _run(argv, timeout)
    result = parse_sherlock(out)
    result["exit"] = code
    result["raw"] = out
    if code != 0 and not result["found"]:
        snippet = " ".join(out.split())[:160] or f"exit {code}"
        raise ToolError(f"sherlock failed ({snippet})")
    if code != 0:
        result["warning"] = f"sherlock exited {code}; partial results shown"
    return result


# --- theHarvester -----------------------------------------------------------------------


def parse_harvester(stdout: str) -> dict:
    """Parse theHarvester's 'X found: N' sections into {section: [items]}."""
    sections: dict[str, list[str]] = {}
    current: str | None = None
    for line in stdout.splitlines():
        line = line.rstrip()
        m = HARVESTER_NONE.match(line.strip())
        if m:
            sections[m.group(1).strip().lower()] = []
            current = None
            continue
        m = HARVESTER_FOUND.match(line.strip())
        if m:
            current = m.group(1).strip().lower()
            sections[current] = []
            continue
        if line.strip().startswith("[*]") or not line.strip():
            current = None if line.strip().startswith("[*]") else current
            continue
        if current is not None:
            item = line.strip()
            if item and not HARVESTER_SEP.match(item):
                sections[current].append(item)
    return sections


async def run_harvester(
    domain: str,
    sources: str | None = None,
    limit: int = 200,
    timeout: float = 300.0,
) -> dict:
    """Gather emails/hosts/IPs/people for a domain from public sources."""
    if not harvester_available():
        raise ToolError("theHarvester is not installed (see tools/ setup in README)")
    argv = [
        HARVESTER_BIN,
        "-d", domain,
        "-b", sources or HARVESTER_DEFAULT_SOURCES,
        "-l", str(limit),
        "-j", "4",  # parallel source workers
    ]
    code, out = await _run(argv, timeout)
    sections = parse_harvester(out)
    total = sum(len(v) for v in sections.values())
    return {"sections": sections, "total": total, "exit": code, "raw": out}


# --- Holehe (email registration checks, no password recovery) ------------------------

HOLEHE_USED = re.compile(r"^\[\+\]\s+(.+?)\s*$")
HOLEHE_COUNT = re.compile(r"(\d+) websites checked")


def parse_holehe(stdout: str) -> dict:
    """Extract positive registration results from holehe --only-used output."""
    sites: list[str] = []
    count: int | None = None
    for line in stdout.splitlines():
        line = line.strip()
        m = HOLEHE_USED.match(line)
        if m and not m.group(1).lower().startswith("email used"):
            site = m.group(1).strip()
            if site not in sites:
                sites.append(site)
        m = HOLEHE_COUNT.search(line)
        if m:
            count = int(m.group(1))
    return {"sites": sites, "checked": count}


async def run_holehe(email: str, timeout: float = 240.0) -> dict:
    """Check an email's public registrations. -NP means no password recovery."""
    if not holehe_available():
        raise ToolError("holehe is not installed (see tools/ setup in README)")
    argv = [
        HOLEHE_BIN,
        email,
        "--no-color",
        "--no-clear",
        "--only-used",
        "-NP",
        "-T",
        "10",
    ]
    code, out = await _run(argv, timeout)
    result = parse_holehe(out)
    result["exit"] = code
    result["raw"] = out
    if code != 0 and not result["sites"]:
        snippet = " ".join(out.split())[:160] or f"exit {code}"
        raise ToolError(f"holehe failed ({snippet})")
    if code != 0:
        result["warning"] = f"holehe exited {code}; partial results shown"
    return result


# --- Maigret (username dossier, bounded sweep) ----------------------------------------


_NAME_KEYS = ("fullname", "name", "full_name")
_LOCATION_KEYS = ("location", "country", "city")
_HANDLE_KEYS = ("username", "twitter_username", "github", "instagram", "uid")
_EMAIL_KEYS = ("email", "mail")


def _id_strings(value) -> list[str]:
    if value is None:
        return []
    if isinstance(value, str):
        text = value.strip()
        return [text] if text else []
    if isinstance(value, (list, tuple)):
        out: list[str] = []
        for item in value:
            out.extend(_id_strings(item))
        return out
    text = str(value).strip()
    return [text] if text else []


def extract_maigret_leads(found: list[dict]) -> dict:
    """Collect names, locations, handles and emails Maigret scraped from profiles."""
    buckets = {"names": [], "locations": [], "handles": [], "emails": []}

    def add(bucket: str, values: list[str]) -> None:
        for value in values:
            if value not in buckets[bucket]:
                buckets[bucket].append(value)

    for item in found:
        ids = item.get("ids") or {}
        if not isinstance(ids, dict):
            continue
        for key in _NAME_KEYS:
            add("names", _id_strings(ids.get(key)))
        for key in _LOCATION_KEYS:
            add("locations", _id_strings(ids.get(key)))
        for key in _HANDLE_KEYS:
            add("handles", _id_strings(ids.get(key)))
        for key in _EMAIL_KEYS:
            add("emails", _id_strings(ids.get(key)))
        for key, value in ids.items():
            lowered = str(key).lower()
            if "mail" in lowered:
                add("emails", _id_strings(value))
            elif lowered.endswith("username") or lowered.endswith("_id"):
                add("handles", _id_strings(value))
    return buckets


def parse_maigret_report(data) -> list[dict]:
    """Read Maigret simple JSON: a dict of sites, keeping Claimed entries only."""
    if not isinstance(data, dict):
        return []
    found = []
    for entry in data.values():
        if not isinstance(entry, dict):
            continue
        status = entry.get("status") or {}
        if status.get("status") != "Claimed":
            continue
        site = status.get("site_name") or entry.get("site", {}).get("name")
        url = status.get("url") or entry.get("url_user")
        ids = status.get("ids") or entry.get("ids_data") or {}
        if site and url:
            found.append({"site": site, "url": url, "ids": ids if isinstance(ids, dict) else {}})
    return found


async def run_maigret(
    username: str, top_sites: int = 100, timeout: float = 300.0
) -> dict:
    """Run a bounded Maigret sweep with profile extraction enabled."""
    if not maigret_available():
        raise ToolError("maigret is not installed (see tools/ setup in README)")
    top_sites = max(1, min(500, int(top_sites)))
    with tempfile.TemporaryDirectory(prefix="maigret-") as tmp:
        argv = [
            MAIGRET_BIN,
            username,
            "--top-sites", str(top_sites),
            "--no-color",
            "--no-progressbar",
            "--no-autoupdate",
            "--timeout", "10",
            "--retries", "0",
            "-n", "30",
            "--json", "simple",
            "--folderoutput", tmp,
        ]
        code, out = await _run(argv, timeout, cwd=tmp)
        report_path = os.path.join(tmp, f"report_{username}_simple.json")
        if not os.path.isfile(report_path):
            snippet = " ".join(out.split())[:160] or f"exit {code}"
            raise ToolError(f"maigret produced no report ({snippet})")
        try:
            with open(report_path, encoding="utf-8") as fh:
                found = parse_maigret_report(json.load(fh))
        except (OSError, ValueError) as e:
            raise ToolError(f"maigret report was unreadable ({e})") from e
        if code != 0 and not found:
            snippet = " ".join(out.split())[:160] or f"exit {code}"
            raise ToolError(f"maigret failed ({snippet})")
    result = {
        "found": found,
        "leads": extract_maigret_leads(found),
        "top_sites": top_sites,
        "exit": code,
        "raw": out,
    }
    if code != 0:
        result["warning"] = f"maigret exited {code}; partial results shown"
    return result
