"""Argument parsing and user-facing explanations for lookup-style commands."""
from __future__ import annotations

import re

USERNAME_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_]{3,31}$")
LINK_RE = re.compile(
    r"(?:t\.me|telegram\.me)/([A-Za-z0-9_]{4,32})", re.IGNORECASE
)
_NON_PUBLIC_HINTS = ("joinchat", "/c/", "addstickers", "proxy?", "socks?")
_EDGE_JUNK = re.compile(r"^[^A-Za-z0-9_]+|[^A-Za-z0-9_]+$")
_EMAIL_SHAPE = re.compile(r"^[^@\s]+@[^@\s]+\.[A-Za-z]{2,}$")
_NAME_WORDS = re.compile(r"^[A-Za-zÀ-ÿ' -]+$")


def clean_username(value: str) -> str:
    """Make user input a plausible handle: remove @, wrapping quotes/brackets,
    and trailing punctuation such as @durov, or @durov."""
    value = (value or "").strip().lstrip("@").rstrip("/")
    return _EDGE_JUNK.sub("", value)


def parse_lookup_arg(raw: str | None) -> tuple[str, str] | None:
    """Classify a lookup argument.

    Returns ("username", name), ("phone", "+digits") or None.
    Handles: @user, bare usernames, t.me/telegram.me links, phone numbers
    (with or without +, spaces, dashes, parens). Invite links are rejected.
    Punctuation around a handle is tolerated (@durov, etc.).
    """
    if not raw:
        return None
    text = raw.strip()
    if not text:
        return None

    # Whole-string phone shape (spaces are meaningful inside numbers).
    compact = text.replace(" ", "")
    if compact and all(c in "+-()0123456789" for c in compact):
        digits = re.sub(r"\D", "", compact)
        if 7 <= len(digits) <= 15:
            return ("phone", f"+{digits}")
        return None  # digit-shaped but not a plausible number

    lowered = text.lower()
    if any(hint in lowered for hint in _NON_PUBLIC_HINTS):
        return None  # invite links & post-permalink pages are not usernames

    token = text.split()[0]

    m = LINK_RE.search(token)
    if m:
        return ("username", m.group(1))

    if token.startswith("@"):
        username = clean_username(token)
        if USERNAME_RE.match(username):
            return ("username", username)
        return None

    digits = re.sub(r"\D", "", token)
    if any(c.isdigit() for c in token) and 7 <= len(digits) <= 15:
        return ("phone", f"+{digits}")

    username = clean_username(token)
    if USERNAME_RE.match(username):
        return ("username", username)

    return None


def normalize_identifier(raw: str) -> str:
    """Canonical form used for the do-not-target list: usernames lowercase without @,
    phones as +digits, emails and everything else lowercase."""
    text = (raw or "").strip()
    if _EMAIL_SHAPE.match(text):
        return text.lower()
    parsed = parse_lookup_arg(text)
    if parsed is not None:
        kind, value = parsed
        return value.lower() if kind == "username" else value
    return text.lower().lstrip("@").rstrip("/")


def explain_lookup_input(raw: str | None) -> str | None:
    """Explain a lookup input we can't act on, instead of dumping generic usage.

    Returns None when the normal usage text is more appropriate.
    """
    text = (raw or "").strip()
    if not text:
        return None

    # A person's full name is not a Telegram handle. Be explicit rather than
    # silently searching for the first word as if it were a username.
    if " " in text and _NAME_WORDS.match(text) and len(text.split()) >= 2:
        return (
            "👤 <b>Full names aren't searchable on Telegram.</b>\n"
            f"I can't turn <i>{text}</i> into an account just from the name.\n"
            "Try one of these instead:\n"
            "  • <code>/whois @username</code> — a Telegram handle\n"
            "  • <code>/phone +15551234567</code> — a number in international format\n"
            "  • <code>/email name@example.com</code> — an email address\n"
            f"  • <code>/ddg \"{text}\"</code> — a general web search for the name\n"
            "Or forward me a message from that person."
        )

    token = text.split()[0]
    if token.startswith("@"):
        username = clean_username(token)
        if not USERNAME_RE.match(username):
            return (
                f"❗ <b>{token}</b> isn't a valid Telegram username.\n"
                "Handles use 4–32 letters, digits and underscores, e.g. @durov.\n"
                "If you meant a person's full name, see the explanation above."
            )
    if token.lower().startswith(("http://", "https://")) and "t.me/" not in token.lower() and "telegram.me/" not in token.lower():
        return (
            "🔗 I only understand <b>t.me</b> profile links for live lookups.\n"
            "For ordinary websites use <code>/domain &lt;domain&gt;</code>."
        )
    return None
