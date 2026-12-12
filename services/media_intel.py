"""Media intelligence: perceptual photo fingerprints and EXIF metadata.

Both work offline on bytes the bot already has (a profile photo from MTProto,
or a message attachment downloaded on demand).

Pillow is optional. Without it `available()` is False and the callers degrade
to "not available" instead of failing — the bot keeps working on installs that
never needed image processing.
"""
from __future__ import annotations

import io
import logging

LOG = logging.getLogger("media_intel")

try:  # pragma: no cover - exercised by installs with/without Pillow
    from PIL import ExifTags, Image

    _PIL = True
except Exception:  # Pillow missing
    Image = None  # type: ignore[assignment]
    ExifTags = None  # type: ignore[assignment]
    _PIL = False


def available() -> bool:
    return _PIL


def _gps_ifd():
    try:
        return ExifTags.IFD.GPSInfo
    except Exception:
        return None


# EXIF tags worth surfacing to an investigator.
_EXIF_NAMES: dict[int, str] = {
    0x010F: "make",
    0x0110: "model",
    0x0131: "software",
    0x0132: "modified",
    0x9003: "taken",
    0x829A: "exposure",
    0x829D: "fnumber",
    0x8827: "iso",
    0x920A: "focal_length",
    0xA002: "width",
    0xA003: "height",
    0x9286: "user_comment",
    0x010D: "document",
}


def dhash(data: bytes, size: int = 8) -> str | None:
    """64-bit difference hash as hex, or None if the bytes are not an image.

    dHash is robust to resizing and mild recompression, so the same avatar
    reused across accounts maps to a close hash. Compare with hamming().
    """
    if not _PIL or not data:
        return None
    try:
        with Image.open(io.BytesIO(data)) as im:
            small = im.convert("L").resize((size + 1, size), Image.Resampling.LANCZOS)
            # Pillow 13 renamed getdata(); support both without a hard pin.
            reader = getattr(small, "get_flattened_data", None) or small.getdata
            pixels = list(reader())
    except Exception as e:
        LOG.debug("dhash failed: %s", e)
        return None

    bits = 0
    row_len = size + 1
    for row in range(size):
        base = row * row_len
        for col in range(size):
            bits = (bits << 1) | (1 if pixels[base + col] > pixels[base + col + 1] else 0)
    return f"{bits:016x}"


def hamming(a: str | None, b: str | None) -> int | None:
    """Bit distance between two hex dHashes (0 = identical, ≤10 ≈ same image)."""
    if not a or not b:
        return None
    try:
        return (int(a, 16) ^ int(b, 16)).bit_count()
    except ValueError:
        return None


def _to_degrees(value) -> float | None:
    try:
        d, m, s = (float(part) for part in value)
        return d + m / 60.0 + s / 3600.0
    except Exception:
        return None


def _gps_coords(gps: dict) -> tuple[float, float] | None:
    if not gps:
        return None
    lat, lon = _to_degrees(gps.get(2)), _to_degrees(gps.get(4))
    if lat is None or lon is None:
        return None
    if str(gps.get(1) or "").upper().startswith("S"):
        lat = -lat
    if str(gps.get(3) or "").upper().startswith("W"):
        lon = -lon
    return (round(lat, 6), round(lon, 6))


def exif_summary(data: bytes) -> dict | None:
    """Camera, timestamps, software and GPS from an image's EXIF, if present."""
    if not _PIL or not data:
        return None
    try:
        with Image.open(io.BytesIO(data)) as im:
            exif = im.getexif()
            gps = exif.get_ifd(_gps_ifd()) if _gps_ifd() else {}
    except Exception as e:
        LOG.debug("exif failed: %s", e)
        return None
    if not exif and not gps:
        return None

    out: dict = {}
    for tag, name in _EXIF_NAMES.items():
        value = exif.get(tag)
        if value not in (None, ""):
            out[name] = str(value).strip()[:120]
    coords = _gps_coords(gps)
    if coords:
        out["gps"] = coords
    return out or None


def gps_links(coords: tuple[float, float]) -> str:
    lat, lon = coords
    return f"https://www.openstreetmap.org/?mlat={lat}&mlon={lon}#map=16/{lat}/{lon}"
