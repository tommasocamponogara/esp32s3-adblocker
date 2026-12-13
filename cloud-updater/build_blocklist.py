#!/usr/bin/env python3
"""Cloud Updater AI for ESP32-S3 Universal AdBlocker.

Downloads OISD Small and HaGeZi Light blocklists, removes Italian false positives
using a deterministic allowlist + Gemini API (google-genai) structured review,
hashes domains with 64-bit FNV-1a, sorts them in little-endian binary format
with a 56-byte integrity header, and emits blocklist.bin + manifest.json.
"""

from __future__ import annotations

import argparse
import hashlib
import json
import logging
import os
import re
import struct
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Iterable, Sequence

import requests

LOG = logging.getLogger("cloud_updater")

# Binary format constants (must match firmware/src/blocklist_engine.h)
MAGIC = b"ADBL"
FORMAT_VERSION = 1
HEADER_STRUCT = struct.Struct("<4sHHQII32s")  # 56 bytes, 8-byte aligned payload

# FNV-1a 64-bit constants (must match firmware/src/blocklist_engine.cpp)
FNV1A_64_OFFSET_BASIS = 0xCBF29CE484222325
FNV1A_64_PRIME = 0x100000001B3
UINT64_MASK = 0xFFFFFFFFFFFFFFFF

MAX_DOMAINS_DEFAULT = 250_000

DEFAULT_LIST_URLS = [
    (
        "oisd_small",
        [
            "https://small.oisd.nl/domainswild2",
        ],
    ),
    (
        "hagezi_multi_normal",
        [
            "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/multi-onlydomains.txt",
            "https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/wildcard/multi-onlydomains.txt",
        ],
    ),
    (
        "hagezi_native_winoffice",
        [
            "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/native.winoffice-onlydomains.txt",
            "https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/wildcard/native.winoffice-onlydomains.txt",
        ],
    ),
    (
        "hagezi_native_apple",
        [
            "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/native.apple-onlydomains.txt",
            "https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/wildcard/native.apple-onlydomains.txt",
        ],
    ),
    (
        "hagezi_native_samsung",
        [
            "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/native.samsung-onlydomains.txt",
            "https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/wildcard/native.samsung-onlydomains.txt",
        ],
    ),
    (
        "hagezi_native_xiaomi",
        [
            "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/native.xiaomi-onlydomains.txt",
            "https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/wildcard/native.xiaomi-onlydomains.txt",
        ],
    ),
    (
        "hagezi_native_lgwebos",
        [
            "https://raw.githubusercontent.com/hagezi/dns-blocklists/main/wildcard/native.lgwebos-onlydomains.txt",
            "https://cdn.jsdelivr.net/gh/hagezi/dns-blocklists@latest/wildcard/native.lgwebos-onlydomains.txt",
        ],
    ),
]

# Curated third-party Cookie Consent Banner (CMP) script hosts.
# Safe to block at DNS level without breaking site logins, checkouts, or privacy policy pages.
SAFE_COOKIE_BANNER_DOMAINS = (
    "cdn.cookielaw.org",
    "geolocation.onetrust.com",
    "consent.cookiebot.com",
    "consentcdn.cookiebot.com",
    "cmp.quantcast.com",
    "quantcast.mgr.consensu.org",
    "sdk.privacy-center.org",
    "api.privacy-center.org",
    "app.usercentrics.eu",
    "web.cmp.usercentrics.eu",
    "api.usercentrics.eu",
    "consent.trustarc.com",
    "consent-pref.trustarc.com",
    "cdn.privacy-mgmt.com",
    "wrapper-api.sp-prod.net",
    "consent.cmp.oath.com",
    "fundingchoicesmessages.google.com",
    "cdn.cookieyes.com",
    "log.cookieyes.com",
    "cdn-cookieyes.com",
    "cmp.osano.com",
    "cdn.consentmanager.net",
    "delivery.consentmanager.net",
    "cs.iubenda.com",
    "cc.cdn.civiccomputing.com",
    "cmp.uniconsent.com",
    "cmp.inmobi.com",
)

DOMAIN_RE = re.compile(
    r"^(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$"
)

# Keywords used to select candidate domains for Gemini false-positive review
ITALIAN_SERVICE_KEYWORDS = (
    "rai",
    "raiplay",
    "mediaset",
    "infinity",
    "sky",
    "dazn",
    "tim",
    "vodafone",
    "windtre",
    "iliad",
    "fastweb",
    "poste",
    "intesa",
    "sanpaolo",
    "unicredit",
    "fineco",
    "bper",
    "bpm",
    "mediolanum",
    "nexi",
    "satispay",
    "pagopa",
    "spid",
    "inps",
    "agenziaentrate",
    "brt",
    "gls",
    "sda",
    "inpost",
    "dhl",
    "aruba",
    "italia",
    "italy",
    "whatsapp",
    "telegram",
    "spotify",
    "netflix",
    "disney",
    "samsung",
    "icloud",
    "paypal",
    "revolut",
    "trenitalia",
    "italo",
)


def fnv1a_64(domain: str) -> int:
    """Compute 64-bit FNV-1a hash of a normalized lowercase ASCII domain."""
    h = FNV1A_64_OFFSET_BASIS
    for byte in domain.encode("ascii"):
        h ^= byte
        h = (h * FNV1A_64_PRIME) & UINT64_MASK
    return h


def normalize_domain(raw_line: str) -> str | None:
    """Extract and normalize a domain from hosts, wildcard, or AdBlock-style lines."""
    line = raw_line.strip().lower()
    if not line or line.startswith(("#", "!", "//", "@@")):
        return None

    # Strip inline comments
    if "#" in line:
        line = line.split("#", 1)[0].strip()
    if not line:
        return None

    # Handle hosts format: "0.0.0.0 example.com" or "127.0.0.1 example.com"
    parts = line.split()
    if len(parts) >= 2 and parts[0] in ("0.0.0.0", "127.0.0.1", "::", "::1"):
        candidate = parts[1]
    else:
        candidate = parts[0]

    # Strip AdBlock / wildcard prefixes & suffixes
    if candidate.startswith("||"):
        candidate = candidate[2:]
    if candidate.startswith("*."):
        candidate = candidate[2:]
    if candidate.endswith("^"):
        candidate = candidate[:-1]
    candidate = candidate.strip(".")

    if not candidate or len(candidate) > 253:
        return None
    if candidate in ("localhost", "localhost.localdomain", "broadcasthost"):
        return None
    if not DOMAIN_RE.match(candidate):
        return None
    return candidate


def parse_blocklist_text(text: str) -> set[str]:
    """Parse a blocklist text file into a set of normalized domains."""
    domains: set[str] = set()
    for line in text.splitlines():
        d = normalize_domain(line)
        if d:
            domains.add(d)
    return domains


def load_allowlist(path: Path) -> set[str]:
    """Load deterministic allowlist domains from a file."""
    if not path.exists():
        return set()
    return parse_blocklist_text(path.read_text(encoding="utf-8"))


def domain_matches_allowlist(domain: str, allowlist: set[str]) -> bool:
    """Check whether domain or any of its parent domains is in allowlist."""
    parts = domain.split(".")
    for idx in range(len(parts) - 1):
        candidate = ".".join(parts[idx:])
        if candidate in allowlist:
            return True
    return False


def select_italian_candidates(domains: Iterable[str], max_candidates: int = 800) -> list[str]:
    """Select domains potentially related to Italian services for AI review."""
    candidates: list[str] = []
    for d in sorted(domains):
        is_it_tld = d.endswith(".it") or d.endswith(".gov.it")
        has_kw = any(kw in d for kw in ITALIAN_SERVICE_KEYWORDS)
        if is_it_tld or has_kw:
            candidates.append(d)
            if len(candidates) >= max_candidates:
                break
    return candidates


def review_candidates_with_gemini(
    candidates: Sequence[str],
    api_key: str | None,
    model_name: str = "gemini-2.5-flash",
    batch_size: int = 200,
) -> set[str]:
    """Ask Gemini (google-genai) to identify false positives for Italian services.

    Returns the set of domains that MUST be excluded from the blocklist because
    blocking them would break essential Italian services (streaming, banking,
    couriers, PA, login/auth, CDN video playback).
    """
    if not candidates or not api_key:
        if not api_key:
            LOG.warning("GEMINI_API_KEY not set; skipping AI false-positive review.")
        return set()

    try:
        from google import genai
        from google.genai import types
        from pydantic import BaseModel
    except ImportError as exc:
        LOG.warning("google-genai/pydantic not available (%s); skipping AI review.", exc)
        return set()

    class FalsePositiveReport(BaseModel):
        false_positives: list[str]

    client = genai.Client(api_key=api_key)
    false_positives: set[str] = set()

    for start in range(0, len(candidates), batch_size):
        batch = list(candidates[start : start + batch_size])
        prompt = (
            "You are a DNS adblocking specialist for Italian users.\n"
            "Given the following list of domains extracted from adblock, anti-tracking, "
            "and OS telemetry lists, identify ONLY domains that are FALSE POSITIVES "
            "because blocking them would break core functionality of:\n"
            "1) Italian services: RaiPlay, Mediaset Infinity, Sky/NOW, DAZN, Italian banks "
            "(Intesa, UniCredit, Fineco, Poste, Nexi, Satispay, PayPal, Revolut), couriers "
            "(BRT, GLS, SDA, DHL, InPost), Trenitalia/Italo, or Italian PA (SPID, PagoPA, INPS, Agenzia Entrate).\n"
            "2) Everyday apps & core OS features: WhatsApp, Telegram, Spotify, Netflix, Disney+, "
            "login/OAuth/2FA, push notifications, app stores, and connectivity checks.\n"
            "Keep genuine ad servers, trackers, telemetry, analytics, and third-party cookie "
            "consent banners (CMPs) blocked (do NOT include them in false_positives).\n"
            "Return ONLY exact domains from the input list.\n\n"
            "Domains:\n" + "\n".join(batch)
        )
        try:
            response = client.models.generate_content(
                model=model_name,
                contents=prompt,
                config=types.GenerateContentConfig(
                    response_mime_type="application/json",
                    response_schema=FalsePositiveReport,
                    temperature=0.0,
                ),
            )
            parsed = FalsePositiveReport.model_validate_json(response.text)
            batch_set = set(batch)
            for fp in parsed.false_positives:
                norm = normalize_domain(fp)
                if norm and norm in batch_set:
                    false_positives.add(norm)
        except Exception as exc:
            LOG.warning(
                "Gemini review failed for batch %d..%d (%s); continuing safely.",
                start,
                start + len(batch),
                exc,
            )

    LOG.info("Gemini flagged %d Italian false-positive domains.", len(false_positives))
    return false_positives


def download_lists(
    list_urls: Sequence[tuple[str, Sequence[str] | str]], timeout: int = 45
) -> set[str]:
    """Download and merge all configured blocklists (with mirror fallback)."""
    merged: set[str] = set()
    session = requests.Session()
    session.headers.update({"User-Agent": "ESP32-S3-AdBlocker-CloudUpdater/1.0"})

    for name, urls in list_urls:
        candidates = [urls] if isinstance(urls, str) else list(urls)
        last_err: Exception | None = None
        for url in candidates:
            try:
                LOG.info("Downloading %s from %s ...", name, url)
                resp = session.get(url, timeout=timeout)
                resp.raise_for_status()
                parsed = parse_blocklist_text(resp.text)
                LOG.info("  %s -> %d valid domains", name, len(parsed))
                merged.update(parsed)
                last_err = None
                break
            except Exception as exc:
                LOG.warning("Mirror failed for %s (%s): %s", name, url, exc)
                last_err = exc
        if last_err is not None:
            raise last_err

    LOG.info("Total merged unique domains: %d", len(merged))
    return merged


def build_binary_blocklist(
    domains: Iterable[str],
    output_path: Path,
    max_domains: int = MAX_DOMAINS_DEFAULT,
    timestamp: int | None = None,
) -> dict:
    """Hash, sort, and serialize domains into blocklist.bin with 56-byte header."""
    if timestamp is None:
        timestamp = int(time.time())

    # Deduplicate hashes (also handles rare hash collisions cleanly)
    unique_hashes = sorted({fnv1a_64(d) for d in domains})
    if len(unique_hashes) > max_domains:
        LOG.warning(
            "Trimming hash list from %d to max_domains=%d",
            len(unique_hashes),
            max_domains,
        )
        unique_hashes = unique_hashes[:max_domains]

    payload = b"".join(struct.pack("<Q", h) for h in unique_hashes)
    payload_sha256_bytes = hashlib.sha256(payload).digest()

    header = HEADER_STRUCT.pack(
        MAGIC,
        FORMAT_VERSION,
        0,  # flags
        timestamp,
        len(unique_hashes),
        0,  # reserved (padding for 8-byte alignment)
        payload_sha256_bytes,
    )

    output_path.parent.mkdir(parents=True, exist_ok=True)
    full_blob = header + payload
    output_path.write_bytes(full_blob)

    file_sha256 = hashlib.sha256(full_blob).hexdigest()
    return {
        "version": datetime.fromtimestamp(timestamp, tz=timezone.utc).strftime(
            "%Y.%m.%d-%H%M"
        ),
        "timestamp": timestamp,
        "domain_count": len(unique_hashes),
        "size_bytes": len(full_blob),
        "sha256": file_sha256,
        "payload_sha256": payload_sha256_bytes.hex(),
    }


def write_manifest(
    manifest_path: Path,
    blocklist_meta: dict,
    blocklist_url: str,
    existing_manifest_path: Path | None = None,
    firmware_version: str | None = None,
    firmware_url: str | None = None,
    firmware_sha256: str | None = None,
    firmware_size: int | None = None,
) -> dict:
    """Create or update manifest.json preserving firmware metadata when present."""
    manifest: dict = {}
    if existing_manifest_path and existing_manifest_path.exists():
        try:
            manifest = json.loads(existing_manifest_path.read_text(encoding="utf-8"))
        except Exception as exc:
            LOG.warning("Could not parse existing manifest (%s); starting fresh.", exc)

    manifest["blocklist"] = {
        "version": blocklist_meta["version"],
        "timestamp": blocklist_meta["timestamp"],
        "domain_count": blocklist_meta["domain_count"],
        "size_bytes": blocklist_meta["size_bytes"],
        "sha256": blocklist_meta["sha256"],
        "url": blocklist_url,
    }

    if firmware_version and firmware_url and firmware_sha256:
        manifest["firmware"] = {
            "version": firmware_version,
            "size_bytes": firmware_size or 0,
            "sha256": firmware_sha256,
            "url": firmware_url,
        }
    elif "firmware" not in manifest:
        manifest["firmware"] = {
            "version": "1.0.0",
            "size_bytes": 0,
            "sha256": "",
            "url": "",
        }

    manifest_path.parent.mkdir(parents=True, exist_ok=True)
    manifest_path.write_text(json.dumps(manifest, indent=2) + "\n", encoding="utf-8")
    return manifest


def parse_args(argv: Sequence[str] | None = None) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description="Build ESP32-S3 AdBlocker blocklist.bin")
    parser.add_argument(
        "--output-dir",
        type=Path,
        default=Path("dist"),
        help="Directory where blocklist.bin and manifest.json will be written",
    )
    parser.add_argument(
        "--allowlist",
        type=Path,
        default=Path(__file__).parent / "italian_allowlist.txt",
        help="Path to deterministic Italian allowlist",
    )
    parser.add_argument(
        "--max-domains",
        type=int,
        default=MAX_DOMAINS_DEFAULT,
        help="Maximum number of hashes stored in blocklist.bin",
    )
    parser.add_argument(
        "--blocklist-url",
        type=str,
        default="",
        help="Public HTTPS URL where blocklist.bin will be hosted (for manifest.json)",
    )
    parser.add_argument(
        "--existing-manifest",
        type=Path,
        default=None,
        help="Optional existing manifest.json to preserve firmware section",
    )
    parser.add_argument(
        "--skip-ai",
        action="store_true",
        help="Skip Gemini API review even if GEMINI_API_KEY is set",
    )
    parser.add_argument(
        "--gemini-model",
        type=str,
        default="gemini-2.5-flash",
        help="Gemini model ID for false-positive review",
    )
    return parser.parse_args(argv)


def main(argv: Sequence[str] | None = None) -> int:
    logging.basicConfig(
        level=logging.INFO, format="%(asctime)s [%(levelname)s] %(message)s"
    )
    args = parse_args(argv)

    domains = download_lists(DEFAULT_LIST_URLS)
    domains.update(SAFE_COOKIE_BANNER_DOMAINS)
    LOG.info("Added %d curated third-party cookie banner (CMP) domains.", len(SAFE_COOKIE_BANNER_DOMAINS))
    allowlist = load_allowlist(args.allowlist)

    before_allow = len(domains)
    domains = {d for d in domains if not domain_matches_allowlist(d, allowlist)}
    LOG.info(
        "Deterministic Italian allowlist removed %d domains.",
        before_allow - len(domains),
    )

    if not args.skip_ai:
        candidates = select_italian_candidates(domains)
        LOG.info("Selected %d Italian candidate domains for Gemini review.", len(candidates))
        ai_fps = review_candidates_with_gemini(
            candidates=candidates,
            api_key=os.environ.get("GEMINI_API_KEY"),
            model_name=args.gemini_model,
        )
        if ai_fps:
            domains -= ai_fps
            LOG.info("Removed %d AI-identified false positives.", len(ai_fps))

    bin_path = args.output_dir / "blocklist.bin"
    meta = build_binary_blocklist(
        domains=domains,
        output_path=bin_path,
        max_domains=args.max_domains,
    )
    LOG.info(
        "Built %s: %d hashes, %d bytes, sha256=%s",
        bin_path,
        meta["domain_count"],
        meta["size_bytes"],
        meta["sha256"][:16] + "...",
    )

    manifest_path = args.output_dir / "manifest.json"
    write_manifest(
        manifest_path=manifest_path,
        blocklist_meta=meta,
        blocklist_url=args.blocklist_url,
        existing_manifest_path=args.existing_manifest,
    )
    LOG.info("Wrote %s", manifest_path)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
