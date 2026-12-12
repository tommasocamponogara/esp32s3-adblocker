"""Unit tests for Cloud Updater AI (build_blocklist.py)."""

from __future__ import annotations

import hashlib
import json
import struct
import sys
import tempfile
import unittest
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import build_blocklist as bb


class TestBlocklistBuilder(unittest.TestCase):
    def test_fnv1a_64_known_vectors(self) -> None:
        # Standard FNV-1a 64-bit test vectors
        self.assertEqual(bb.fnv1a_64(""), 0xCBF29CE484222325)
        self.assertEqual(bb.fnv1a_64("a"), 0xAF63DC4C8601EC8C)
        self.assertEqual(bb.fnv1a_64("foobar"), 0x85944171F73967E8)
        # Domain vector (verified against C++ implementation)
        self.assertEqual(bb.fnv1a_64("doubleclick.net"), 0xDC8C04CD127775CD)

    def test_normalize_domain_variants(self) -> None:
        self.assertEqual(bb.normalize_domain("0.0.0.0 Ads.Example.COM"), "ads.example.com")
        self.assertEqual(bb.normalize_domain("||tracker.example.org^"), "tracker.example.org")
        self.assertEqual(bb.normalize_domain("*.ad.test.it"), "ad.test.it")
        self.assertEqual(bb.normalize_domain("sub.domain.net # inline"), "sub.domain.net")
        self.assertIsNone(bb.normalize_domain("# comment"))
        self.assertIsNone(bb.normalize_domain("@@||allowed.com^"))
        self.assertIsNone(bb.normalize_domain("127.0.0.1 localhost"))
        self.assertIsNone(bb.normalize_domain("invalid_domain"))

    def test_italian_allowlist_matching(self) -> None:
        allow = {"raiplay.it", "poste.it"}
        self.assertTrue(bb.domain_matches_allowlist("raiplay.it", allow))
        self.assertTrue(bb.domain_matches_allowlist("api.raiplay.it", allow))
        self.assertTrue(bb.domain_matches_allowlist("cdn.video.raiplay.it", allow))
        self.assertFalse(bb.domain_matches_allowlist("doubleclick.net", allow))
        self.assertFalse(bb.domain_matches_allowlist("notraiplay.it", allow))

    def test_binary_format_header_and_sorting(self) -> None:
        domains = ["z.ads.com", "a.tracker.net", "doubleclick.net", "ads.google.com"]
        with tempfile.TemporaryDirectory() as tmpdir:
            out_bin = Path(tmpdir) / "blocklist.bin"
            meta = bb.build_binary_blocklist(
                domains=domains, output_path=out_bin, timestamp=1797044400
            )
            raw = out_bin.read_bytes()
            self.assertEqual(len(raw), 56 + len(domains) * 8)

            magic, ver, flags, ts, count, reserved, payload_sha = bb.HEADER_STRUCT.unpack(
                raw[:56]
            )
            self.assertEqual(magic, b"ADBL")
            self.assertEqual(ver, 1)
            self.assertEqual(flags, 0)
            self.assertEqual(ts, 1797044400)
            self.assertEqual(count, len(domains))
            self.assertEqual(reserved, 0)

            payload = raw[56:]
            self.assertEqual(hashlib.sha256(payload).digest(), payload_sha)
            hashes = [struct.unpack("<Q", payload[i : i + 8])[0] for i in range(0, len(payload), 8)]
            self.assertEqual(hashes, sorted(hashes))
            self.assertEqual(meta["sha256"], hashlib.sha256(raw).hexdigest())

    def test_manifest_preserves_firmware_section(self) -> None:
        with tempfile.TemporaryDirectory() as tmpdir:
            existing = Path(tmpdir) / "old_manifest.json"
            existing.write_text(
                json.dumps(
                    {
                        "firmware": {
                            "version": "1.2.3",
                            "size_bytes": 999999,
                            "sha256": "deadbeef",
                            "url": "https://example.com/firmware.bin",
                        }
                    }
                ),
                encoding="utf-8",
            )
            out_manifest = Path(tmpdir) / "manifest.json"
            meta = {
                "version": "2026.12.12-0300",
                "timestamp": 1797044400,
                "domain_count": 10,
                "size_bytes": 136,
                "sha256": "abc123",
            }
            result = bb.write_manifest(
                manifest_path=out_manifest,
                blocklist_meta=meta,
                blocklist_url="https://example.com/blocklist.bin",
                existing_manifest_path=existing,
            )
            self.assertEqual(result["firmware"]["version"], "1.2.3")
            self.assertEqual(result["blocklist"]["domain_count"], 10)


if __name__ == "__main__":
    unittest.main()
