from __future__ import annotations

import hashlib
import json
import tempfile
import unittest
from collections import Counter
from html.parser import HTMLParser
from pathlib import Path
from unittest.mock import patch

import build_portable_html as builder


class DocumentInspector(HTMLParser):
    def __init__(self) -> None:
        super().__init__(convert_charrefs=True)
        self.ids: list[str] = []
        self.fragment_links: list[str] = []
        self.matrix_technique_ids: list[str] = []
        self.filter_states: dict[str, str] = {}
        self.has_search_label = False
        self.has_skip_link = False
        self.search_units = 0

    def handle_starttag(self, tag: str, attrs: list[tuple[str, str | None]]) -> None:
        values = dict(attrs)
        if values.get("id"):
            self.ids.append(values["id"] or "")
        href = values.get("href") or ""
        if href.startswith("#") and len(href) > 1:
            self.fragment_links.append(href[1:])
        if tag == "a" and href == "#main-content":
            self.has_skip_link = True
        if tag == "label" and values.get("for") == "search":
            self.has_search_label = True
        if tag == "button" and values.get("data-filter"):
            self.filter_states[values["data-filter"] or ""] = values.get("aria-pressed") or ""
        classes = set((values.get("class") or "").split())
        if "search-unit" in classes:
            self.search_units += 1
        if values.get("data-technique-id"):
            self.matrix_technique_ids.append(values["data-technique-id"] or "")


class BuildTests(unittest.TestCase):
    def test_attack_refresh_flags_fail_closed(self) -> None:
        with self.assertRaisesRegex(ValueError, "cannot be used together"):
            builder.load_attack_bundle(offline=True, refresh=True)
        with patch.object(
            builder.urllib.request,
            "urlopen",
            side_effect=builder.urllib.error.URLError("test network failure"),
        ):
            with self.assertRaisesRegex(RuntimeError, "refresh failed"):
                builder.load_attack_bundle(offline=False, refresh=True)

    def test_pinned_attack_bundle(self) -> None:
        raw = builder.ATTACK_CACHE.read_bytes()
        self.assertEqual(hashlib.sha256(raw).hexdigest(), builder.ATTACK_SHA256)
        bundle = builder.decode_verified_bundle(raw)
        active_patterns = [
            obj
            for obj in bundle["objects"]
            if obj.get("type") == "attack-pattern" and builder.is_active(obj)
        ]
        self.assertEqual(len(active_patterns), 697)
        self.assertEqual(
            sum(not obj.get("x_mitre_is_subtechnique", False) for obj in active_patterns),
            222,
        )
        self.assertEqual(
            sum(bool(obj.get("x_mitre_is_subtechnique", False)) for obj in active_patterns),
            475,
        )

    def test_hunt_schema_and_attack_mappings(self) -> None:
        paths = [builder.ROOT / name for name in builder.DOCUMENT_FILES]
        self.assertFalse([path.name for path in paths if not path.exists()])
        records, schema_errors = builder.parse_hunt_records(paths)
        self.assertEqual(len(records), 291)
        self.assertEqual(len({record.technique_id for record in records}), 288)
        expected_second_expansion = {
            # Reconnaissance and Resource Development
            "T1589.003", "T1592.004", "T1590.006",
            "T1586.002", "T1588.003", "T1608.004",
            # Initial Access, Execution, and Persistence
            "T1078.003", "T1078.001", "T1091", "T1195.002",
            "T1059.004", "T1609", "T1204.002", "T1574.001", "T1053.003",
            "T1098.004", "T1098.005", "T1136.002", "T1556.006", "T1543.002",
            # Privilege Escalation, Stealth, and Defense Impairment
            "T1098.006", "T1546.012", "T1055.012", "T1134.001",
            "T1036.002", "T1070.003", "T1070.008", "T1218.011",
            "T1556.007", "T1556.002", "T1666", "T1553.005",
            # Credential Access and Discovery
            "T1003.002", "T1555.004", "T1187", "T1552.006",
            "T1069.003", "T1518.001", "T1135", "T1201",
            # Lateral Movement, Collection, and Command and Control
            "T1550.001", "T1550.004", "T1021.008",
            "T1213.005", "T1602.001", "T1185", "T1056.001",
            "T1219.001", "T1090.004", "T1071.005", "T1095",
            # Exfiltration and Impact
            "T1011.001", "T1048.002", "T1048.001",
            "T1496.003", "T1498.002", "T1491.001", "T1491.002",
            "T1496.002", "T1499.001",
        }
        self.assertEqual(len(expected_second_expansion), 60)
        self.assertEqual(
            expected_second_expansion - {record.technique_id for record in records},
            set(),
        )
        expected_third_expansion = {
            # Execution
            "T1059.005", "T1059.010", "T1059.013", "T1053.007", "T1648",
            # Persistence
            "T1546.013", "T1547.004", "T1547.010", "T1547.012",
            "T1546.009", "T1546.010", "T1547.014",
            # Privilege Escalation
            "T1546.008", "T1053.006", "T1134.005", "T1547.008",
            # Stealth
            "T1218.001", "T1218.003", "T1218.004", "T1218.007",
            "T1218.008", "T1216.001", "T1220",
            # Defense Impairment
            "T1222.002", "T1553.006", "T1686.002", "T1578.004",
            # Credential Access
            "T1003.004", "T1003.008", "T1552.002", "T1552.003",
            "T1552.004", "T1556.005",
            # Discovery and Lateral Movement
            "T1007", "T1016.001", "T1518.002", "T1654",
            "T1080", "T1021.005",
            # Collection, Command and Control, and Impact
            "T1025", "T1114.001", "T1213.003", "T1008",
            "T1561.001", "T1499.002",
        }
        self.assertEqual(len(expected_third_expansion), 45)
        self.assertEqual(
            expected_third_expansion - {record.technique_id for record in records},
            set(),
        )
        self.assertEqual(
            Counter(record.tactic_id for record in records),
            {
                "TA0043": 15,
                "TA0042": 15,
                "TA0001": 16,
                "TA0002": 22,
                "TA0003": 24,
                "TA0004": 20,
                "TA0005": 25,
                "TA0112": 22,
                "TA0006": 22,
                "TA0007": 20,
                "TA0008": 17,
                "TA0009": 19,
                "TA0011": 18,
                "TA0010": 15,
                "TA0040": 21,
            },
        )
        self.assertEqual(schema_errors, [])
        self.assertEqual(builder.validate_all_kql_blocks(paths), [])
        self.assertEqual(builder.validate_query_contracts(records), [])
        self.assertTrue(
            all(
                "Microsoft Defender portal Advanced Hunting"
                in record.metadata["surfaces"]
                for record in records
            )
        )
        bundle = builder.decode_verified_bundle(builder.ATTACK_CACHE.read_bytes())
        self.assertEqual(builder.validate_attack_mappings(records, bundle), [])
        self.assertEqual(len({record.query_id for record in records}), len(records))

    def test_offline_build_has_valid_internal_navigation(self) -> None:
        with tempfile.TemporaryDirectory() as temp_dir:
            output = Path(temp_dir) / "sentinel-kql.html"
            second_output = Path(temp_dir) / "sentinel-kql-second.html"
            result = builder.build(
                output=output,
                offline=True,
                refresh_attack=False,
                check_only=False,
            )
            self.assertTrue(output.exists())
            self.assertGreater(result["bytes"], 250_000)
            builder.build(
                output=second_output,
                offline=True,
                refresh_attack=False,
                check_only=False,
            )
            document_bytes = output.read_bytes()
            self.assertEqual(document_bytes, second_output.read_bytes())
            self.assertEqual(document_bytes, builder.DEFAULT_OUTPUT.read_bytes())
            document = document_bytes.decode("utf-8")

        self.assertNotIn(str(builder.ROOT), document)
        self.assertNotRegex(document, r"__[A-Z][A-Z0-9_]+__")
        inspector = DocumentInspector()
        inspector.feed(document)
        duplicate_ids = [item for item, count in Counter(inspector.ids).items() if count > 1]
        self.assertEqual(duplicate_ids, [])
        missing_fragments = sorted(set(inspector.fragment_links) - set(inspector.ids))
        self.assertEqual(missing_fragments, [])
        self.assertEqual(inspector.search_units, 362)
        self.assertTrue(inspector.has_search_label)
        self.assertTrue(inspector.has_skip_link)
        self.assertEqual(
            inspector.filter_states,
            {"all": "true", "guide": "false", "tactic": "false"},
        )
        self.assertNotRegex(document, r'<script\b[^>]*\bsrc=["\']')
        self.assertNotRegex(document, r'<link\b[^>]*\brel=["\']stylesheet["\']')
        bundle = builder.decode_verified_bundle(builder.ATTACK_CACHE.read_bytes())
        expected_matrix_ids = {
            builder.attack_external_id(obj)
            for obj in bundle["objects"]
            if obj.get("type") == "attack-pattern" and builder.is_active(obj)
        }
        self.assertEqual(set(inspector.matrix_technique_ids), expected_matrix_ids)

        metadata_start = document.index('<script type="application/json" id="exportMetadata">')
        metadata_start = document.index(">", metadata_start) + 1
        metadata_end = document.index("</script>", metadata_start)
        payload = json.loads(document[metadata_start:metadata_end])
        self.assertEqual(payload["attack_release"], "v19.2")
        self.assertEqual(payload["attack_bundle_sha256"], builder.ATTACK_SHA256)
        self.assertEqual(payload["metrics"]["Mapped techniques"], 288)
        self.assertEqual(payload["metrics"]["Hunt sections"], 291)
        self.assertEqual(payload["metrics"]["KQL examples"], 358)
        self.assertEqual(payload["metrics"]["Full matrix objects"], 697)


if __name__ == "__main__":
    unittest.main()
