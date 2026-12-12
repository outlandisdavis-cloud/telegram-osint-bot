"""Single source of truth for the bot's command menu.

Every command has one entry here. The Telegram menu is generated from this list,
and tests fail if a registered command has no handler or is missing from /help,
so the three places can't drift apart again.
"""
from __future__ import annotations

from aiogram.types import BotCommand

COMMAND_SPECS: tuple[tuple[str, str], ...] = (
    ("start", "What I do & setup"),
    ("help", "All commands"),
    ("id", "Show chat / user IDs"),
    ("whois", "Everything I know about a user"),
    ("chatinfo", "Group / channel analysis"),
    ("groups", "Chats a user was seen in"),
    ("common", "Groups two users share"),
    ("overlap", "Members two chats share"),
    ("similar", "Users with shared membership"),
    ("connectors", "Users bridging most chats"),
    ("search", "Search stored message text"),
    ("active", "Global posting leaderboard"),
    ("digest", "Roll-up of recent activity"),
    ("export", "CSV export (users/chats/messages)"),
    ("graph", "Entity graph: GEXF export or stats"),
    ("timeline", "Chronological dossier for a user"),
    ("pivot", "Pivot across linked identifiers"),
    ("media", "EXIF + photo fingerprint of media"),
    ("posts", "Import a public channel's posts"),
    ("aliases", "Handle variants, checked on Telegram"),
    ("sources", "Provider health & source status"),
    ("forget", "Erase everything stored about a target"),
    ("lookup", "Live lookup: anyone, by name or phone"),
    ("scan", "Import members of a public channel"),
    ("phone", "Phone number intelligence"),
    ("email", "Email intelligence + breach check"),
    ("github", "GitHub profile, repos and activity"),
    ("dns", "Full DNS record lookup"),
    ("ip", "GeoIP + IP reputation"),
    ("domain", "Domain intel: Wayback, urlscan, DNS"),
    ("btc", "Bitcoin address lookup"),
    ("eth", "Ethereum address lookup"),
    ("bin", "Card BIN: issuer bank & country"),
    ("ddg", "DuckDuckGo instant answers"),
    ("sherlock", "Find a username on ~400 sites"),
    ("harvest", "Domain recon: emails, hosts, IPs"),
    ("holehe", "Email registration checks, no resets"),
    ("maigret", "Username dossier across top sites"),
    ("investigate", "Auto-detect target and run checks"),
    ("cases", "Your saved investigations"),
    ("case", "Reopen a saved investigation"),
    ("recheck", "Re-sweep a username, alert on changes"),
    ("jobs", "Your background jobs"),
    ("cancel", "Cancel a background job"),
    ("purpose", "Set the reason for sensitive lookups"),
    ("audit", "Your recent command history"),
    ("dnt", "Do-not-target list"),
    ("keys", "Optional API keys: status + links"),
    ("watch", "Watch a user or chat"),
    ("unwatch", "Stop watching"),
    ("watches", "Your active watches"),
    ("stats", "Collector statistics"),
)


def menu() -> list[BotCommand]:
    return [BotCommand(command=name, description=desc) for name, desc in COMMAND_SPECS]
