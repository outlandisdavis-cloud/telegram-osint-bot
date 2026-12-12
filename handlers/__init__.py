"""Router aggregation and command access control.

Access model:
- ACCESS_MODE=public  → everyone can use commands.
- ACCESS_MODE=private → only ADMIN_IDS pass (router-level filter on every
  command router). The unfiltered fallback router gives non-authorized users
  a polite refusal in PM instead of silence.
"""
from __future__ import annotations

from aiogram import F

import config
from .basic import router as basic_router
from .chatinfo import router as chatinfo_router
from .contacts import router as contacts_router
from .fallback import router as fallback_router
from .intel import router as intel_router
from .governance import router as governance_router
from .investigate import router as investigate_router
from .recheck import router as recheck_router
from .lookup import router as lookup_router
from .tools import router as tools_router
from .watch import router as watch_router
from .web_intel import router as webintel_router
from .whois import router as whois_router
from .xref import router as xref_router

# Order matters: command routers first, catch-all fallback LAST.
routers = [
    basic_router,
    whois_router,
    chatinfo_router,
    xref_router,
    intel_router,
    lookup_router,
    contacts_router,
    webintel_router,
    tools_router,
    governance_router,
    investigate_router,
    recheck_router,
    watch_router,
    fallback_router,
]


def apply_access_control() -> None:
    if config.ACCESS_MODE == "private" and config.ADMIN_IDS:
        allowed = F.from_user.id.in_(set(config.ADMIN_IDS))
        for r in routers[:-1]:  # fallback router stays open to explain refusals
            r.message.filter(allowed)
