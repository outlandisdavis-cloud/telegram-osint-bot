"""Public GitHub profile, repositories and activity (unauthenticated API).
Core API is rate limited to 60 requests/hour per IP, so results are cached.
"""
from __future__ import annotations

import urllib.parse

from services import httpc
from services.cache import ttl

API = "https://api.github.com"
HEADERS = {"Accept": "application/vnd.github+json", "User-Agent": "osint-bot"}


def parse_user(data: dict | None) -> dict | None:
    if not isinstance(data, dict) or not data.get("login"):
        return None
    return {
        "login": data["login"],
        "name": data.get("name"),
        "bio": data.get("bio"),
        "company": data.get("company"),
        "location": data.get("location"),
        "blog": data.get("blog"),
        "email": data.get("email"),
        "twitter_username": data.get("twitter_username"),
        "followers": data.get("followers", 0),
        "following": data.get("following", 0),
        "public_repos": data.get("public_repos", 0),
        "public_gists": data.get("public_gists", 0),
        "created_at": data.get("created_at"),
        "url": data.get("html_url") or f"https://github.com/{data['login']}",
        "avatar": data.get("avatar_url"),
    }


def parse_repos(data) -> list[dict]:
    if not isinstance(data, list):
        return []
    repos = []
    for repo in data[:5]:
        if not isinstance(repo, dict) or not repo.get("name"):
            continue
        repos.append(
            {
                "name": repo["name"],
                "full_name": repo.get("full_name") or repo["name"],
                "description": repo.get("description"),
                "language": repo.get("language"),
                "stars": repo.get("stargazers_count", 0),
                "fork": bool(repo.get("fork")),
                "updated_at": repo.get("updated_at"),
                "url": repo.get("html_url"),
            }
        )
    return repos


def parse_events(data) -> list[dict]:
    if not isinstance(data, list):
        return []
    events = []
    for event in data[:5]:
        if not isinstance(event, dict) or not event.get("type"):
            continue
        repo = (event.get("repo") or {}).get("name") or "?"
        kind = event["type"].replace("Event", "")
        if kind == "Push":
            commits = len((event.get("payload") or {}).get("commits") or [])
            action = f"pushed {commits or 'some'} commit(s)"
        elif kind == "Watch":
            action = "starred"
        elif kind == "Fork":
            action = "forked"
        elif kind == "Create":
            action = "created"
        elif kind == "Issues":
            action = (event.get("payload") or {}).get("action") or "updated an issue"
        elif kind == "PullRequest":
            action = (event.get("payload") or {}).get("action") or "updated a PR"
        else:
            action = kind.lower()
        events.append(
            {
                "repo": repo,
                "action": action,
                "created_at": event.get("created_at"),
            }
        )
    return events


async def _get_json(path: str):
    try:
        async with httpc.client(headers=HEADERS, timeout=15) as session:
            async with session.get(API + path) as resp:
                if resp.status != 200:
                    return None
                return await resp.json(content_type=None)
    except Exception:
        return None


@ttl(3600)
async def fetch_user(username: str) -> dict | None:
    return parse_user(await _get_json(f"/users/{urllib.parse.quote(username)}"))


@ttl(1800)
async def fetch_repos(username: str) -> list[dict]:
    path = f"/users/{urllib.parse.quote(username)}/repos?per_page=5&sort=updated"
    return parse_repos(await _get_json(path))


@ttl(900)
async def fetch_events(username: str) -> list[dict]:
    path = f"/users/{urllib.parse.quote(username)}/events/public?per_page=5"
    return parse_events(await _get_json(path))
