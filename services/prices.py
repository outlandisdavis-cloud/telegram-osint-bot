"""CoinGecko spot prices for displaying crypto balances in USD."""
from __future__ import annotations

from services import httpc
from services.cache import ttl

PRICE_URL = (
    "https://api.coingecko.com/api/v3/simple/price"
    "?ids=bitcoin,ethereum&vs_currencies=usd"
)


def parse_prices(data: dict | None) -> dict[str, float]:
    if not isinstance(data, dict):
        return {}
    prices = {}
    for asset in ("bitcoin", "ethereum"):
        value = (data.get(asset) or {}).get("usd")
        if isinstance(value, (int, float)):
            prices[asset] = float(value)
    return prices


@ttl(300)
async def fetch_prices() -> dict[str, float]:
    try:
        async with httpc.client(timeout=15) as session:
            async with session.get(PRICE_URL) as resp:
                if resp.status != 200:
                    return {}
                return parse_prices(await resp.json(content_type=None))
    except Exception:
        return {}


def format_usd(amount: float, price: float | None) -> str | None:
    if not price:
        return None
    usd = amount * price
    if usd >= 1000:
        return f"${usd:,.2f}"
    if usd >= 1:
        return f"${usd:.2f}"
    return f"${usd:.4f}"
