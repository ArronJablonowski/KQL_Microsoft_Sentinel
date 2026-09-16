#!/usr/bin/env python3
"""Build the portable Microsoft Sentinel KQL / MITRE ATT&CK cheat sheet.

The Markdown notes in this repository are the source of truth. This builder
renders their small, documented Markdown/Obsidian subset, merges in the official
MITRE Enterprise ATT&CK STIX bundle, and emits one dependency-free HTML file.

Typical use:

    python3 build_portable_html.py
    python3 -m http.server 8765 --bind 127.0.0.1

The generated page works from ``file://`` as well. Network access is optional:
the checked-in ``enterprise-attack.json`` cache is used whenever MITRE's current
bundle cannot be downloaded.
"""

from __future__ import annotations

import argparse
import hashlib
import html
import json
import re
import sys
import urllib.error
import urllib.request
from collections import defaultdict
from dataclasses import dataclass
from pathlib import Path
from typing import Iterable


ROOT = Path(__file__).resolve().parent
ASSET_ROOT = ROOT / "assets"
DEFAULT_OUTPUT = ROOT / "Microsoft_Sentinel_KQL_MITRE_Cheat_Sheet.html"
ATTACK_CACHE = ROOT / "enterprise-attack.json"
ATTACK_URL = (
    "https://github.com/mitre-attack/attack-stix-data/releases/download/"
    "v19.2/enterprise-attack.json"
)
ATTACK_RELEASE = "v19.2"
ATTACK_SHA256 = "e85510f424a4b7c968c966aa3345bf09a3885f910dbdb93718ec999d30189b85"
REVIEW_DATE = "2026-09-16"

# Names removed from, or renamed in, the unified Defender portal Advanced
# Hunting schema. Queries kept outside the portal are not rewritten
# automatically, so fail the build if one reappears in this repository.
RETIRED_DEFENDER_SCHEMA_NAMES: tuple[str, ...] = (
    "AADSignInEventsBeta",
    "AADSpnSignInEventsBeta",
    "AIAgentsInfo",
    "AadDeviceId",
    "SourceProvider",
)


@dataclass(frozen=True)
class Tactic:
    attack_id: str
    name: str
    shortname: str
    filename: str


@dataclass(frozen=True)
class HuntRecord:
    path: Path
    heading: str
    query_id: str
    tactic_id: str
    technique_id: str
    technique_name: str
    metadata: dict[str, str]
    query: str


# ATT&CK v19 Enterprise matrix order. The STIX matrix is authoritative at build
# time; this explicit list also gives stable Markdown and navigation ordering.
TACTICS: tuple[Tactic, ...] = (
    Tactic("TA0043", "Reconnaissance", "reconnaissance", "TA0043_Reconnaissance.md"),
    Tactic("TA0042", "Resource Development", "resource-development", "TA0042_Resource_Development.md"),
    Tactic("TA0001", "Initial Access", "initial-access", "TA0001_Initial_Access.md"),
    Tactic("TA0002", "Execution", "execution", "TA0002_Execution.md"),
    Tactic("TA0003", "Persistence", "persistence", "TA0003_Persistence.md"),
    Tactic("TA0004", "Privilege Escalation", "privilege-escalation", "TA0004_Privilege_Escalation.md"),
    Tactic("TA0005", "Stealth", "stealth", "TA0005_Stealth.md"),
    Tactic("TA0112", "Defense Impairment", "defense-impairment", "TA0112_Defense_Impairment.md"),
    Tactic("TA0006", "Credential Access", "credential-access", "TA0006_Credential_Access.md"),
    Tactic("TA0007", "Discovery", "discovery", "TA0007_Discovery.md"),
    Tactic("TA0008", "Lateral Movement", "lateral-movement", "TA0008_Lateral_Movement.md"),
    Tactic("TA0009", "Collection", "collection", "TA0009_Collection.md"),
    Tactic("TA0011", "Command and Control", "command-and-control", "TA0011_Command_and_Control.md"),
    Tactic("TA0010", "Exfiltration", "exfiltration", "TA0010_Exfiltration.md"),
    Tactic("TA0040", "Impact", "impact", "TA0040_Impact.md"),
)

GUIDE_FILES: tuple[str, ...] = (
    "00_Master_KQL_Index.md",
    "01_KQL_Syntax_Reference.md",
    "02_Sentinel_Data_Sources.md",
    "03_Detection_Engineering.md",
)
DOCUMENT_FILES: tuple[str, ...] = GUIDE_FILES + tuple(t.filename for t in TACTICS)
TACTIC_BY_FILE = {t.filename: t for t in TACTICS}

REQUIRED_HUNT_METADATA = frozenset(
    {
        "query_id",
        "tactic_id",
        "tactic",
        "technique_id",
        "technique_name",
        "query_name",
        "query_kind",
        "surfaces",
        "sentinel_tables",
        "asim_schemas",
        "data_connectors",
        "required_columns",
        "platforms",
        "entity_mapping",
        "lookback",
        "schedule",
        "validation_status",
        "confidence_level",
        "last_reviewed",
        "tags",
    }
)

TECHNIQUE_RE = re.compile(r"\b(T\d{4}(?:\.\d{3})?)\b", re.I)
TACTIC_RE = re.compile(r"\b(TA\d{4})\b", re.I)
HEADING_RE = re.compile(r"^(#{1,6})\s+(.+?)\s*$")
FENCE_RE = re.compile(r"^```\s*([\w.+-]*)\s*$")
TABLE_DIVIDER_RE = re.compile(r"^\s*\|?\s*:?-{3,}:?\s*(?:\|\s*:?-{3,}:?\s*)+\|?\s*$")


def read_text(path: Path) -> str:
    return path.read_text(encoding="utf-8", errors="replace")


def slugify(value: str) -> str:
    value = strip_inline_markup(value).strip().lower()
    value = re.sub(r"[^a-z0-9\s.-]+", "", value)
    value = re.sub(r"[\s_.]+", "-", value)
    value = re.sub(r"-+", "-", value)
    return value.strip("-") or "section"


def strip_inline_markup(value: str) -> str:
    value = re.sub(r"\[\[([^|\]]+)\|([^\]]+)\]\]", r"\2", value)
    value = re.sub(r"\[\[([^\]]+)\]\]", r"\1", value)
    value = re.sub(r"\[([^\]]+)\]\([^)]+\)", r"\1", value)
    return value.replace("`", "").replace("**", "").replace("__", "")


def title_for(path: Path) -> str:
    match = re.search(r"^#\s+(.+)$", read_text(path), re.M)
    return strip_inline_markup(match.group(1)).strip() if match else path.stem


HeadingIds = dict[tuple[str, str, int], str]


def collect_heading_ids(paths: Iterable[Path]) -> HeadingIds:
    ids: HeadingIds = {}
    seen: set[str] = set()
    for path in paths:
        occurrences: dict[str, int] = defaultdict(int)
        for line in read_text(path).splitlines():
            match = HEADING_RE.match(line)
            if not match:
                continue
            visible = strip_inline_markup(match.group(2)).strip()
            occurrence = occurrences[visible]
            occurrences[visible] += 1
            base = slugify(f"{path.stem}-{visible}")
            heading_id = base
            suffix = 2
            while heading_id in seen:
                heading_id = f"{base}-{suffix}"
                suffix += 1
            seen.add(heading_id)
            ids[(path.stem, visible, occurrence)] = heading_id
    return ids


def heading_id_for(
    heading_ids: HeadingIds,
    stem: str,
    visible: str,
    occurrence: int = 0,
) -> str:
    return heading_ids.get((stem, visible, occurrence), slugify(f"{stem}-{visible}"))


def attack_technique_url(technique_id: str) -> str:
    parts = technique_id.upper().split(".", 1)
    suffix = f"/{parts[1]}" if len(parts) == 2 else ""
    return f"https://attack.mitre.org/techniques/{parts[0]}{suffix}/"


def attack_tactic_url(tactic_id: str) -> str:
    return f"https://attack.mitre.org/tactics/{tactic_id.upper()}/"


def wiki_link(
    target: str,
    label: str,
    heading_ids: HeadingIds,
) -> str:
    target = html.unescape(target).strip()
    label = html.unescape(label).strip()
    if TECHNIQUE_RE.fullmatch(target):
        url = attack_technique_url(target)
        return external_link(url, label)
    if TACTIC_RE.fullmatch(target):
        return external_link(attack_tactic_url(target), label)

    if "#" in target:
        note, heading = target.split("#", 1)
        note = note.removesuffix(".md").strip()
        visible = strip_inline_markup(heading).strip()
        anchor = heading_id_for(heading_ids, note, visible)
    else:
        note = target.removesuffix(".md").strip()
        note_path = ROOT / f"{note}.md"
        visible = title_for(note_path) if note_path.exists() else note
        anchor = heading_id_for(heading_ids, note, visible)
    return f'<a href="#{html.escape(anchor, quote=True)}">{html.escape(label)}</a>'


def external_link(url: str, label: str) -> str:
    return (
        f'<a href="{html.escape(url, quote=True)}" target="_blank" '
        f'rel="noopener noreferrer">{html.escape(label)}</a>'
    )


def render_inline(text: str, heading_ids: HeadingIds) -> str:
    """Render the conservative inline subset used by the source notes."""
    placeholders: list[str] = []

    def stash(fragment: str) -> str:
        token = f"@@KQLHTML{len(placeholders)}@@"
        placeholders.append(fragment)
        return token

    text = re.sub(
        r"`([^`]+)`",
        lambda m: stash(f"<code>{html.escape(m.group(1))}</code>"),
        text,
    )

    def replace_wiki(match: re.Match[str]) -> str:
        body = match.group(1)
        target, label = body.split("|", 1) if "|" in body else (body, body)
        return stash(wiki_link(target, label, heading_ids))

    text = re.sub(r"\[\[([^\]]+)\]\]", replace_wiki, text)

    def replace_markdown_link(match: re.Match[str]) -> str:
        label, url = match.group(1), match.group(2)
        if url.startswith(("https://", "http://")):
            return stash(external_link(url, label))
        return stash(
            f'<a href="{html.escape(url, quote=True)}">{html.escape(label)}</a>'
        )

    text = re.sub(r"\[([^\]]+)\]\(([^)]+)\)", replace_markdown_link, text)
    text = html.escape(text)
    text = re.sub(r"\*\*([^*]+)\*\*", r"<strong>\1</strong>", text)
    text = re.sub(r"__([^_]+)__", r"<strong>\1</strong>", text)
    text = re.sub(r"(?<!\*)\*([^*]+)\*(?!\*)", r"<em>\1</em>", text)
    for index, fragment in enumerate(placeholders):
        text = text.replace(f"@@KQLHTML{index}@@", fragment)
    return text


def split_table_row(line: str) -> list[str]:
    line = line.strip()
    if line.startswith("|"):
        line = line[1:]
    if line.endswith("|") and not line.endswith(r"\|"):
        line = line[:-1]

    cells: list[str] = []
    cell: list[str] = []
    wiki_depth = 0
    index = 0
    while index < len(line):
        pair = line[index : index + 2]
        if pair == "[[":
            wiki_depth += 1
            cell.extend(pair)
            index += 2
            continue
        if pair == "]]" and wiki_depth:
            wiki_depth -= 1
            cell.extend(pair)
            index += 2
            continue
        char = line[index]
        if char == "|" and wiki_depth == 0 and (index == 0 or line[index - 1] != "\\"):
            cells.append("".join(cell).strip().replace(r"\|", "|"))
            cell.clear()
        else:
            cell.append(char)
        index += 1
    cells.append("".join(cell).strip().replace(r"\|", "|"))
    return cells


def is_table(lines: list[str], index: int) -> bool:
    return (
        index + 1 < len(lines)
        and "|" in lines[index]
        and TABLE_DIVIDER_RE.match(lines[index + 1]) is not None
    )


def render_table(
    lines: list[str],
    index: int,
    heading_ids: HeadingIds,
) -> tuple[str, int]:
    headers = split_table_row(lines[index])
    index += 2
    rows: list[list[str]] = []
    while index < len(lines) and lines[index].strip() and "|" in lines[index]:
        rows.append(split_table_row(lines[index]))
        index += 1
    header_html = "".join(
        f"<th scope=\"col\">{render_inline(cell, heading_ids)}</th>" for cell in headers
    )
    body_rows = []
    for row in rows:
        padded = row + [""] * (len(headers) - len(row))
        body_rows.append(
            "<tr>"
            + "".join(
                f"<td>{render_inline(cell, heading_ids)}</td>" for cell in padded[: len(headers)]
            )
            + "</tr>"
        )
    return (
        '<div class="table-wrap" tabindex="0"><table><thead><tr>'
        + header_html
        + "</tr></thead><tbody>"
        + "".join(body_rows)
        + "</tbody></table></div>",
        index,
    )


def render_metadata(
    lines: list[str],
    index: int,
    heading_ids: HeadingIds,
) -> tuple[str, int]:
    title = re.sub(r"^>\s*\[!metadata\]\+?\s*", "", lines[index], flags=re.I).strip()
    index += 1
    rows: list[tuple[str, str]] = []
    while index < len(lines) and lines[index].lstrip().startswith(">"):
        body = re.sub(r"^\s*>\s?", "", lines[index]).strip()
        if "::" in body:
            key, value = body.split("::", 1)
            rows.append((key.strip(), value.strip()))
        elif body:
            rows.append(("note", body))
        index += 1
    row_html = "".join(
        '<div class="meta-row">'
        f'<span class="meta-key">{html.escape("hunt cadence / source window" if key == "schedule" else key.replace("_", " "))}</span>'
        f'<span class="meta-value">{render_inline(value, heading_ids)}</span>'
        "</div>"
        for key, value in rows
    )
    return (
        '<aside class="metadata">'
        f'<div class="metadata-title">{html.escape(title or "Detection metadata")}</div>'
        + row_html
        + "</aside>",
        index,
    )


def render_code_block(language: str, code: str) -> str:
    language = language.lower() or "text"
    label = "Copy KQL" if language in {"kql", "kusto"} else "Copy"
    return (
        f'<div class="code-card" data-language="{html.escape(language, quote=True)}">'
        '<div class="code-toolbar">'
        f'<span>{html.escape(language.upper())}</span>'
        f'<button class="copy-button" type="button" aria-label="Copy {html.escape(language)} code">{label}</button>'
        "</div>"
        f'<pre><code class="language-{html.escape(language, quote=True)}">{html.escape(code.rstrip())}</code></pre>'
        "</div>"
    )


def render_markdown(path: Path, heading_ids: HeadingIds) -> str:
    lines = read_text(path).splitlines()
    output: list[str] = []
    paragraph: list[str] = []
    list_kind: str | None = None
    article_open = False
    article_counter = 0
    heading_occurrences: dict[str, int] = defaultdict(int)
    index = 0

    def flush_paragraph() -> None:
        if paragraph:
            output.append(f"<p>{render_inline(' '.join(paragraph), heading_ids)}</p>")
            paragraph.clear()

    def close_list() -> None:
        nonlocal list_kind
        if list_kind:
            output.append(f"</{list_kind}>")
            list_kind = None

    def close_article() -> None:
        nonlocal article_open
        if article_open:
            flush_paragraph()
            close_list()
            output.append("</article>")
            article_open = False

    while index < len(lines):
        line = lines[index]
        stripped = line.strip()

        fence = FENCE_RE.match(stripped)
        if fence:
            flush_paragraph()
            close_list()
            language = fence.group(1)
            index += 1
            code_lines: list[str] = []
            while index < len(lines) and not lines[index].strip().startswith("```"):
                code_lines.append(lines[index])
                index += 1
            if index < len(lines):
                index += 1
            output.append(render_code_block(language, "\n".join(code_lines)))
            continue

        heading = HEADING_RE.match(line)
        if heading:
            flush_paragraph()
            close_list()
            level = len(heading.group(1))
            raw = heading.group(2).strip()
            visible = strip_inline_markup(raw).strip()
            if level <= 3:
                close_article()
            occurrence = heading_occurrences[visible]
            heading_occurrences[visible] += 1
            heading_id = heading_id_for(heading_ids, path.stem, visible, occurrence)
            if level == 3:
                article_counter += 1
                technique = TECHNIQUE_RE.search(visible)
                article_class = "technique-card" if technique else "reference-card"
                tech_attr = (
                    f' data-technique="{technique.group(1).upper()}"' if technique else ""
                )
                output.append(
                    f'<article class="search-unit {article_class}" data-unit-index="{article_counter}"{tech_attr}>'
                )
                article_open = True
            output.append(
                f'<h{level} id="{html.escape(heading_id, quote=True)}">'
                f'{render_inline(raw, heading_ids)}</h{level}>'
            )
            index += 1
            continue

        if is_table(lines, index):
            flush_paragraph()
            close_list()
            table_html, index = render_table(lines, index, heading_ids)
            output.append(table_html)
            continue

        if stripped.lower().startswith("> [!metadata]"):
            flush_paragraph()
            close_list()
            metadata_html, index = render_metadata(lines, index, heading_ids)
            output.append(metadata_html)
            continue

        if stripped.startswith(">"):
            flush_paragraph()
            close_list()
            quote_lines: list[str] = []
            while index < len(lines) and lines[index].lstrip().startswith(">"):
                quote_lines.append(re.sub(r"^\s*>\s?", "", lines[index]).strip())
                index += 1
            output.append(
                f"<blockquote>{render_inline(' '.join(quote_lines), heading_ids)}</blockquote>"
            )
            continue

        if stripped in {"---", "***", "___"}:
            flush_paragraph()
            close_list()
            output.append('<hr class="section-rule">')
            index += 1
            continue

        unordered = re.match(r"^\s*[-*+]\s+(.+)$", line)
        ordered = re.match(r"^\s*\d+[.)]\s+(.+)$", line)
        if unordered or ordered:
            flush_paragraph()
            kind = "ul" if unordered else "ol"
            body = (unordered or ordered).group(1)
            if list_kind != kind:
                close_list()
                output.append(f"<{kind}>")
                list_kind = kind
            task = re.match(r"^\[([ xX])\]\s+(.+)$", body)
            if task:
                checked = " checked" if task.group(1).lower() == "x" else ""
                output.append(
                    '<li class="task"><label><input type="checkbox"'
                    f'{checked}> <span>{render_inline(task.group(2), heading_ids)}</span></label></li>'
                )
            else:
                output.append(f"<li>{render_inline(body, heading_ids)}</li>")
            index += 1
            continue

        if not stripped:
            flush_paragraph()
            close_list()
            index += 1
            continue

        paragraph.append(stripped)
        index += 1

    flush_paragraph()
    close_list()
    close_article()
    return "\n".join(output)


def first_heading_id(path: Path, heading_ids: HeadingIds) -> str:
    title = title_for(path)
    return heading_id_for(heading_ids, path.stem, title)


def attack_external_id(obj: dict) -> str:
    for reference in obj.get("external_references", []):
        external_id = reference.get("external_id", "")
        if re.fullmatch(r"TA?\d{4}(?:\.\d{3})?", external_id):
            return external_id.upper()
    return ""


def is_active(obj: dict) -> bool:
    return not obj.get("revoked", False) and not obj.get("x_mitre_deprecated", False)


def parse_hunt_records(paths: Iterable[Path]) -> tuple[list[HuntRecord], list[str]]:
    records: list[HuntRecord] = []
    errors: list[str] = []
    query_ids: dict[str, str] = {}
    for path in paths:
        tactic = TACTIC_BY_FILE.get(path.name)
        if tactic is None:
            continue
        text = read_text(path)
        headings = list(re.finditer(r"^###\s+(.+)$", text, re.M))
        for index, heading_match in enumerate(headings):
            heading = strip_inline_markup(heading_match.group(1)).strip()
            technique_match = TECHNIQUE_RE.search(heading)
            if not technique_match:
                continue
            end = headings[index + 1].start() if index + 1 < len(headings) else len(text)
            block = text[heading_match.end() : end]
            metadata = {
                match.group(1).strip().lower(): match.group(2).strip()
                for match in re.finditer(r"^>\s*([a-zA-Z0-9_]+)::\s*(.*)$", block, re.M)
            }
            label = f"{path.name}: {heading}"
            missing = sorted(REQUIRED_HUNT_METADATA - metadata.keys())
            if missing:
                errors.append(f"{label}: missing metadata {', '.join(missing)}")
            technique_id = technique_match.group(1).upper()
            if metadata.get("technique_id", "").upper() != technique_id:
                errors.append(
                    f"{label}: heading technique {technique_id} disagrees with metadata "
                    f"{metadata.get('technique_id', '<missing>')}"
                )
            if metadata.get("tactic_id", "").upper() != tactic.attack_id:
                errors.append(
                    f"{label}: tactic_id must be {tactic.attack_id}, found "
                    f"{metadata.get('tactic_id', '<missing>')}"
                )
            if metadata.get("tactic", "").casefold() != tactic.name.casefold():
                errors.append(
                    f"{label}: tactic must be {tactic.name}, found "
                    f"{metadata.get('tactic', '<missing>')}"
                )
            query_id = metadata.get("query_id", "")
            if not re.fullmatch(r"[a-z0-9][a-z0-9-]{5,}", query_id):
                errors.append(f"{label}: query_id must be a stable lowercase kebab-case identifier")
            elif query_id in query_ids:
                errors.append(f"{label}: duplicate query_id also used by {query_ids[query_id]}")
            else:
                query_ids[query_id] = label
            query_matches = list(
                re.finditer(r"^```(?:kql|kusto)\s*$\n(.*?)^```\s*$", block, re.M | re.I | re.S)
            )
            if len(query_matches) != 1:
                errors.append(f"{label}: expected exactly one KQL fence, found {len(query_matches)}")
                query = ""
            else:
                query = query_matches[0].group(1).strip()
                if re.search(r"\b(?:TODO|CHANGEME|PLACEHOLDER)\b", query, re.I):
                    errors.append(f"{label}: KQL contains an unresolved placeholder")
            if metadata.get("last_reviewed") != REVIEW_DATE:
                errors.append(f"{label}: last_reviewed must be {REVIEW_DATE}")
            if "tenant validation required" not in metadata.get("validation_status", "").casefold():
                errors.append(f"{label}: validation_status must state tenant validation required")
            if "hunting starter" not in metadata.get("query_kind", "").casefold():
                errors.append(f"{label}: query_kind must identify this as a Hunting starter")
            expected_attack_url = attack_technique_url(technique_id)
            if expected_attack_url not in block:
                errors.append(
                    f"{label}: missing exact official ATT&CK source {expected_attack_url}"
                )
            if "https://learn.microsoft.com/" not in block:
                errors.append(f"{label}: missing official Microsoft source")
            records.append(
                HuntRecord(
                    path=path,
                    heading=heading,
                    query_id=query_id,
                    tactic_id=tactic.attack_id,
                    technique_id=technique_id,
                    technique_name=metadata.get("technique_name", ""),
                    metadata=metadata,
                    query=query,
                )
            )
    return records, errors


def validate_attack_mappings(records: Iterable[HuntRecord], bundle: dict) -> list[str]:
    errors: list[str] = []
    active_patterns = {
        attack_external_id(obj): obj
        for obj in bundle.get("objects", [])
        if obj.get("type") == "attack-pattern" and is_active(obj) and attack_external_id(obj)
    }
    tactic_shortnames = {tactic.attack_id: tactic.shortname for tactic in TACTICS}
    for record in records:
        obj = active_patterns.get(record.technique_id)
        label = f"{record.path.name}: {record.query_id or record.heading}"
        if obj is None:
            errors.append(f"{label}: {record.technique_id} is not active in {ATTACK_RELEASE}")
            continue
        official_name = str(obj.get("name", ""))
        if record.technique_name.casefold() != official_name.casefold():
            errors.append(
                f"{label}: technique_name must match ATT&CK ({official_name}), "
                f"found {record.technique_name or '<missing>'}"
            )
        expected_phase = tactic_shortnames[record.tactic_id]
        if expected_phase not in technique_tactics(obj):
            phases = ", ".join(sorted(technique_tactics(obj))) or "none"
            errors.append(
                f"{label}: {record.technique_id} is not placed in {record.tactic_id} "
                f"for {ATTACK_RELEASE} (phases: {phases})"
            )
    return errors


def balanced_kql_delimiters(query: str) -> bool:
    pairs = {")": "(", "]": "[", "}": "{"}
    stack: list[str] = []
    quote: str | None = None
    verbatim = False
    escaped = False
    index = 0
    while index < len(query):
        char = query[index]
        if quote:
            if verbatim and char == quote:
                if index + 1 < len(query) and query[index + 1] == quote:
                    index += 1
                else:
                    quote = None
                    verbatim = False
            elif escaped:
                escaped = False
            elif char == "\\":
                escaped = True
            elif char == quote:
                if index + 1 < len(query) and query[index + 1] == quote:
                    index += 1
                else:
                    quote = None
            index += 1
            continue
        if char in {'"', "'"}:
            quote = char
            verbatim = index > 0 and query[index - 1] == "@"
        elif char == "/" and index + 1 < len(query) and query[index + 1] == "/":
            newline = query.find("\n", index + 2)
            index = len(query) if newline == -1 else newline
            continue
        elif char in "([{":
            stack.append(char)
        elif char in ")]}":
            if not stack or stack.pop() != pairs[char]:
                return False
        index += 1
    return quote is None and not stack


def maximum_duration_days(value: str) -> float:
    code: list[str] = []
    quote: str | None = None
    verbatim = False
    escaped = False
    index = 0
    while index < len(value):
        char = value[index]
        if quote:
            if verbatim and char == quote:
                if index + 1 < len(value) and value[index + 1] == quote:
                    code.extend((" ", " "))
                    index += 2
                    continue
                quote = None
                verbatim = False
            elif escaped:
                escaped = False
            elif char == "\\":
                escaped = True
            elif char == quote:
                quote = None
            code.append("\n" if char == "\n" else " ")
            index += 1
            continue
        if char in {'"', "'"}:
            quote = char
            verbatim = index > 0 and value[index - 1] == "@"
            code.append(" ")
        elif char == "/" and index + 1 < len(value) and value[index + 1] == "/":
            newline = value.find("\n", index + 2)
            if newline == -1:
                code.extend(" " for _ in value[index:])
                break
            code.extend(" " for _ in value[index:newline])
            code.append("\n")
            index = newline + 1
            continue
        else:
            code.append(char)
        index += 1

    unit_days = {
        "ms": 1 / 86_400_000,
        "millisecond": 1 / 86_400_000,
        "milliseconds": 1 / 86_400_000,
        "s": 1 / 86_400,
        "second": 1 / 86_400,
        "seconds": 1 / 86_400,
        "m": 1 / 1_440,
        "minute": 1 / 1_440,
        "minutes": 1 / 1_440,
        "h": 1 / 24,
        "hour": 1 / 24,
        "hours": 1 / 24,
        "d": 1,
        "day": 1,
        "days": 1,
    }
    durations = [
        float(match.group(1)) * unit_days[match.group(2).casefold()]
        for match in re.finditer(
            r"(?<![A-Za-z0-9_.])(\d+(?:\.\d+)?)\s*"
            r"(milliseconds?|ms|seconds?|s|minutes?|m|hours?|h|days?|d)\b",
            "".join(code),
            re.I,
        )
    ]
    return max(durations, default=0.0)


def validate_query_contracts(records: Iterable[HuntRecord]) -> list[str]:
    errors: list[str] = []
    for record in records:
        label = f"{record.path.name}: {record.query_id or record.heading}"
        surface = record.metadata.get("surfaces", "").casefold()
        query = record.query
        if not balanced_kql_delimiters(query):
            errors.append(f"{label}: KQL has unbalanced delimiters or quotes")
        if "microsoft defender portal advanced hunting" not in surface:
            errors.append(f"{label}: surface must name Microsoft Defender portal Advanced Hunting")
        defender_data = "defender xdr data" in surface
        workspace_data = "sentinel workspace data" in surface
        if defender_data and not re.search(r"\bTimestamp\b", query):
            errors.append(f"{label}: Defender XDR query must use/return Timestamp")
        if workspace_data and not re.search(r"\bTimeGenerated\b", query):
            errors.append(f"{label}: Sentinel workspace query must use/return TimeGenerated")
        if re.search(r"\b(?:search|union)\s+\*", query, re.I):
            errors.append(f"{label}: Defender portal query cannot use unscoped search * or union *")
        for retired_name in RETIRED_DEFENDER_SCHEMA_NAMES:
            if re.search(rf"\b{re.escape(retired_name)}\b", query):
                errors.append(
                    f"{label}: query uses retired Defender schema name {retired_name}"
                )
        if "scheduled" in surface:
            if re.search(r"\b(?:search|union)\s+\*", query, re.I):
                errors.append(f"{label}: scheduled-rule query cannot use search * or union *")
            if maximum_duration_days(query) > 14:
                errors.append(f"{label}: scheduled-rule query cannot use a window over 14 days")
            if maximum_duration_days(record.metadata.get("lookback", "")) > 14:
                errors.append(f"{label}: scheduled-rule lookback metadata cannot exceed 14 days")
        if not re.search(r"\b(?:ago|between)\s*\(", query, re.I):
            errors.append(f"{label}: query has no explicit bounded time predicate")
        if not re.search(r"^\s*(?:let\b|[A-Za-z_][A-Za-z0-9_]*(?:\s*\(|\s*\n|\s*\|))", query):
            errors.append(f"{label}: query does not start with a recognizable tabular expression")
    return errors


def validate_bundle(bundle: dict) -> None:
    objects = bundle.get("objects")
    if not isinstance(objects, list) or len(objects) < 500:
        raise ValueError("MITRE bundle is missing or unexpectedly small")
    if not any(obj.get("type") == "x-mitre-matrix" for obj in objects):
        raise ValueError("MITRE bundle has no matrix object")
    collection_versions = {
        str(obj.get("x_mitre_version", ""))
        for obj in objects
        if obj.get("type") == "x-mitre-collection"
    }
    if ATTACK_RELEASE.removeprefix("v") not in collection_versions:
        raise ValueError(
            f"MITRE cache is not the pinned {ATTACK_RELEASE} collection "
            f"(found: {', '.join(sorted(collection_versions)) or 'unknown'})"
        )


def decode_verified_bundle(raw: bytes) -> dict:
    digest = hashlib.sha256(raw).hexdigest()
    if digest != ATTACK_SHA256:
        raise ValueError(
            f"MITRE bundle checksum mismatch: expected {ATTACK_SHA256}, received {digest}"
        )
    bundle = json.loads(raw)
    validate_bundle(bundle)
    return bundle


def load_attack_bundle(*, offline: bool, refresh: bool) -> tuple[dict, str]:
    if offline and refresh:
        raise ValueError("--offline and --refresh-attack cannot be used together")
    if not offline and (refresh or not ATTACK_CACHE.exists()):
        request = urllib.request.Request(
            ATTACK_URL,
            headers={"User-Agent": "Sentinel-KQL-MITRE-cheat-sheet-builder/1.0"},
        )
        try:
            with urllib.request.urlopen(request, timeout=20) as response:
                raw = response.read()
            bundle = decode_verified_bundle(raw)
            ATTACK_CACHE.write_bytes(raw)
            return bundle, "downloaded official MITRE STIX"
        except (OSError, ValueError, json.JSONDecodeError, urllib.error.URLError) as error:
            if refresh:
                raise RuntimeError(
                    f"MITRE refresh failed; cached bundle was not replaced: {error}"
                ) from error
            if not ATTACK_CACHE.exists():
                raise RuntimeError(f"MITRE download failed and no cache exists: {error}") from error

    if not ATTACK_CACHE.exists():
        raise FileNotFoundError(
            "enterprise-attack.json is required for offline builds; run once with network access"
        )
    bundle = decode_verified_bundle(ATTACK_CACHE.read_bytes())
    return bundle, "checked-in MITRE STIX cache"


def technique_heading_links(
    paths: Iterable[Path],
    heading_ids: HeadingIds,
) -> tuple[dict[tuple[str, str], str], set[str]]:
    links: dict[tuple[str, str], str] = {}
    covered: set[str] = set()
    for path in paths:
        tactic = TACTIC_BY_FILE.get(path.name)
        if tactic is None:
            continue
        occurrences: dict[str, int] = defaultdict(int)
        for line in read_text(path).splitlines():
            heading = re.match(r"^###\s+(.+)$", line)
            if not heading:
                continue
            visible = strip_inline_markup(heading.group(1)).strip()
            occurrence = occurrences[visible]
            occurrences[visible] += 1
            technique_match = TECHNIQUE_RE.search(visible)
            if not technique_match:
                continue
            technique_id = technique_match.group(1).upper()
            covered.add(technique_id)
            heading_id = heading_ids.get((path.stem, visible, occurrence))
            if heading_id:
                links.setdefault((tactic.attack_id, technique_id), heading_id)
                links.setdefault(("", technique_id), heading_id)
    return links, covered


def technique_tactics(technique: dict) -> set[str]:
    return {
        phase.get("phase_name", "")
        for phase in technique.get("kill_chain_phases", [])
        if phase.get("kill_chain_name") == "mitre-attack"
    }


def build_attack_matrix(
    bundle: dict,
    local_links: dict[tuple[str, str], str],
    covered_ids: set[str],
) -> tuple[str, dict[str, int | str]]:
    objects = [obj for obj in bundle["objects"] if is_active(obj)]
    by_stix_id = {obj.get("id", ""): obj for obj in objects}
    techniques = [obj for obj in objects if obj.get("type") == "attack-pattern"]
    technique_by_stix = {obj["id"]: obj for obj in techniques}
    top_level_by_attack_id = {
        attack_external_id(obj): obj
        for obj in techniques
        if not obj.get("x_mitre_is_subtechnique", False) and attack_external_id(obj)
    }

    subtechniques_by_parent: dict[str, list[dict]] = defaultdict(list)
    assigned_subtechniques: set[str] = set()
    for relationship in objects:
        if relationship.get("type") != "relationship":
            continue
        if relationship.get("relationship_type") != "subtechnique-of":
            continue
        child = technique_by_stix.get(relationship.get("source_ref", ""))
        parent = technique_by_stix.get(relationship.get("target_ref", ""))
        if child and parent and child["id"] not in assigned_subtechniques:
            subtechniques_by_parent[parent["id"]].append(child)
            assigned_subtechniques.add(child["id"])

    # ATT&CK sub-technique external IDs encode their parent (for example,
    # T1003.001 belongs to T1003). Some versioned bundles contain an active
    # sub-technique while its relationship object is absent or inactive. Keep
    # those objects in the complete matrix by using the ID hierarchy as a
    # validated fallback instead of silently dropping them.
    for child in techniques:
        if not child.get("x_mitre_is_subtechnique", False):
            continue
        if child["id"] in assigned_subtechniques:
            continue
        child_attack_id = attack_external_id(child)
        parent_attack_id = child_attack_id.split(".", 1)[0]
        parent = top_level_by_attack_id.get(parent_attack_id)
        if parent is None:
            raise ValueError(
                f"Active sub-technique {child_attack_id} has no active parent object"
            )
        subtechniques_by_parent[parent["id"]].append(child)
        assigned_subtechniques.add(child["id"])

    matrix = next(
        (
            obj
            for obj in objects
            if obj.get("type") == "x-mitre-matrix" and obj.get("name") == "Enterprise ATT&CK"
        ),
        None,
    )
    if matrix is None:
        raise ValueError("Enterprise ATT&CK matrix is absent from STIX bundle")

    stix_tactics: list[dict] = [
        by_stix_id[reference]
        for reference in matrix.get("tactic_refs", [])
        if reference in by_stix_id
    ]
    configured_by_shortname = {tactic.shortname: tactic for tactic in TACTICS}
    ordered_tactics: list[tuple[Tactic, dict]] = []
    for stix_tactic in stix_tactics:
        configured = configured_by_shortname.get(stix_tactic.get("x_mitre_shortname", ""))
        if configured:
            ordered_tactics.append((configured, stix_tactic))

    rendered_technique_ids: set[str] = set()

    def link_for(technique: dict, tactic_id: str, *, subtechnique: bool = False) -> str:
        technique_id = attack_external_id(technique)
        rendered_technique_ids.add(technique_id)
        name = technique.get("name", technique_id)
        local = local_links.get((tactic_id, technique_id)) or local_links.get(("", technique_id))
        covered_class = " covered" if technique_id in covered_ids else ""
        label = "Mapped KQL" if technique_id in covered_ids else "ATT&CK reference"
        if local:
            href = f"#{local}"
            target = ""
        else:
            href = attack_technique_url(technique_id)
            target = ' target="_blank" rel="noopener noreferrer"'
        css_class = f'matrix-subtech{covered_class}' if subtechnique else ""
        class_attr = f' class="{css_class}"' if css_class else ""
        return (
            f'<a{class_attr} href="{html.escape(href, quote=True)}"{target} '
            f'data-technique-id="{html.escape(technique_id, quote=True)}" '
            f'aria-label="{html.escape(technique_id + " " + name + ": " + label, quote=True)}">'
            f'<span>{html.escape(name)}</span><small>{html.escape(technique_id)}</small>'
            + ('<b class="matrix-covered-label">KQL</b>' if technique_id in covered_ids else "")
            + "</a>"
        )

    columns: list[str] = []
    for configured, stix_tactic in ordered_tactics:
        top_level = [
            technique
            for technique in techniques
            if not technique.get("x_mitre_is_subtechnique", False)
            and configured.shortname in technique_tactics(technique)
        ]
        top_level.sort(key=lambda obj: (obj.get("name", "").casefold(), attack_external_id(obj)))
        technique_cards: list[str] = []
        for technique in top_level:
            technique_id = attack_external_id(technique)
            children = sorted(
                subtechniques_by_parent.get(technique["id"], []),
                key=lambda obj: (obj.get("name", "").casefold(), attack_external_id(obj)),
            )
            parent_is_covered = technique_id in covered_ids
            child_is_covered = any(attack_external_id(child) in covered_ids for child in children)
            covered_class = " covered" if parent_is_covered else (" child-covered" if child_is_covered else "")
            child_html = ""
            if children:
                child_html = (
                    '<details class="matrix-subtech-list"><summary>'
                    f'{len(children)} sub-technique{"s" if len(children) != 1 else ""}</summary>'
                    + "".join(link_for(child, configured.attack_id, subtechnique=True) for child in children)
                    + "</details>"
                )
            technique_cards.append(
                f'<div class="matrix-technique{covered_class}">'
                + link_for(technique, configured.attack_id)
                + child_html
                + "</div>"
            )
        tactic_id = attack_external_id(stix_tactic) or configured.attack_id
        columns.append(
            '<section class="matrix-column">'
            f'<a class="matrix-tactic" href="{attack_tactic_url(tactic_id)}" target="_blank" rel="noopener noreferrer">'
            f'<strong>{html.escape(stix_tactic.get("name", configured.name))}</strong>'
            f'<span>{html.escape(tactic_id)} · {len(top_level)} techniques</span></a>'
            f'<div class="matrix-techniques">{"".join(technique_cards)}</div>'
            "</section>"
        )

    top_level_count = sum(
        1 for technique in techniques if not technique.get("x_mitre_is_subtechnique", False)
    )
    subtechnique_count = sum(
        1 for technique in techniques if technique.get("x_mitre_is_subtechnique", False)
    )
    expected_technique_ids = {attack_external_id(technique) for technique in techniques}
    if rendered_technique_ids != expected_technique_ids:
        missing = sorted(expected_technique_ids - rendered_technique_ids)
        extra = sorted(rendered_technique_ids - expected_technique_ids)
        raise ValueError(
            "Enterprise matrix render is incomplete "
            f"(missing: {', '.join(missing) or 'none'}; extra: {', '.join(extra) or 'none'})"
        )
    modified = str(matrix.get("modified", ""))[:10]
    metrics: dict[str, int | str] = {
        "matrix_tactics": len(ordered_tactics),
        "active_top_level": top_level_count,
        "active_subtechniques": subtechnique_count,
        "active_total": len(techniques),
        "matrix_modified": modified,
    }
    matrix_html = (
        '<details class="attack-matrix" id="enterprise-matrix">'
        '<summary><span>MITRE ATT&amp;CK Enterprise matrix</span>'
        f'<small>{ATTACK_RELEASE} · {top_level_count} techniques · {subtechnique_count} sub-techniques</small></summary>'
        '<div class="matrix-legend">'
        '<span><i class="legend-mapped"></i>Mapped to a local KQL hunt</span>'
        '<span><i class="legend-reference"></i>ATT&amp;CK reference only</span>'
        '<span>Open a parent card to inspect sub-techniques</span></div>'
        '<div class="matrix-scroll" tabindex="0"><div class="matrix-grid">'
        + "".join(columns)
        + "</div></div></details>"
    )
    return matrix_html, metrics


def count_query_blocks(paths: Iterable[Path]) -> int:
    return sum(len(re.findall(r"^```(?:kql|kusto)\s*$", read_text(path), re.M | re.I)) for path in paths)


def validate_all_kql_blocks(paths: Iterable[Path]) -> list[str]:
    """Apply Defender portal compatibility guards to hunts and guide examples."""
    errors: list[str] = []
    fence_pattern = re.compile(
        r"^```(?:kql|kusto)\s*$\n(.*?)^```\s*$", re.M | re.I | re.S
    )
    for path in paths:
        for index, match in enumerate(fence_pattern.finditer(read_text(path)), start=1):
            query = match.group(1)
            label = f"{path.name}: KQL block {index}"
            if not balanced_kql_delimiters(query):
                errors.append(f"{label}: KQL has unbalanced delimiters or quotes")
            if re.search(r"\b(?:search|union)\s+\*", query, re.I):
                errors.append(f"{label}: Defender portal query cannot use unscoped search * or union *")
            for retired_name in RETIRED_DEFENDER_SCHEMA_NAMES:
                if re.search(rf"\b{re.escape(retired_name)}\b", query):
                    errors.append(
                        f"{label}: query uses retired Defender schema name {retired_name}"
                    )
    return errors


def count_mapped_sections(paths: Iterable[Path]) -> int:
    return sum(
        len(re.findall(r"^###\s+.*?\bT\d{4}(?:\.\d{3})?\b", read_text(path), re.M | re.I))
        for path in paths
        if path.name in TACTIC_BY_FILE
    )


def document_section(
    path: Path,
    rendered: str,
    heading_ids: HeadingIds,
) -> str:
    category = "tactic" if path.name in TACTIC_BY_FILE else "guide"
    extra = " master-section" if path.name == GUIDE_FILES[0] else ""
    section_id = first_heading_id(path, heading_ids)
    return (
        f'<section class="doc-section {category}-section{extra}" id="doc-{html.escape(path.stem, quote=True)}" '
        f'data-document="{html.escape(path.name, quote=True)}" data-category="{category}">'
        f'<span class="section-anchor" id="{html.escape(section_id, quote=True)}-section"></span>'
        + rendered
        + "</section>"
    )


def navigation(paths: Iterable[Path], heading_ids: HeadingIds) -> str:
    guides: list[str] = []
    tactics: list[str] = []
    for path in paths:
        title = title_for(path)
        anchor = first_heading_id(path, heading_ids)
        tactic = TACTIC_BY_FILE.get(path.name)
        if tactic:
            count = len(re.findall(r"^###\s+.*?\bT\d{4}(?:\.\d{3})?\b", read_text(path), re.M | re.I))
            tactics.append(
                f'<a class="nav-card tactic-card" href="#{html.escape(anchor, quote=True)}">'
                f'<span>{html.escape(tactic.name)}</span><small>{tactic.attack_id} · {count} mapped hunts</small></a>'
            )
        else:
            guides.append(
                f'<a class="nav-card guide-card" href="#{html.escape(anchor, quote=True)}">'
                f'<span>{html.escape(title)}</span></a>'
            )
    return (
        '<div class="nav-group"><div class="nav-label">Field guides</div>'
        + "".join(guides)
        + '</div><div class="nav-group"><div class="nav-label">ATT&amp;CK tactics</div>'
        + "".join(tactics)
        + "</div>"
    )


def load_asset(name: str) -> str:
    path = ASSET_ROOT / name
    if not path.exists():
        raise FileNotFoundError(f"Required build asset is missing: {path}")
    return read_text(path)


def validate_sources(paths: list[Path]) -> list[str]:
    errors: list[str] = []
    for path in paths:
        text = read_text(path)
        if not re.search(r"^#\s+", text, re.M):
            errors.append(f"{path.name}: missing H1")
        if text.count("```") % 2:
            errors.append(f"{path.name}: unclosed fenced code block")
    for tactic in TACTICS:
        path = ROOT / tactic.filename
        if path.exists() and tactic.attack_id not in read_text(path).splitlines()[0]:
            errors.append(f"{path.name}: H1 does not contain {tactic.attack_id}")
    return errors


def build(*, output: Path, offline: bool, refresh_attack: bool, check_only: bool) -> dict:
    missing = [name for name in DOCUMENT_FILES if not (ROOT / name).exists()]
    if missing:
        raise FileNotFoundError("Missing Markdown source files: " + ", ".join(missing))
    paths = [ROOT / name for name in DOCUMENT_FILES]
    source_errors = validate_sources(paths)
    source_errors.extend(validate_all_kql_blocks(paths))
    hunt_records, hunt_errors = parse_hunt_records(paths)
    source_errors.extend(hunt_errors)
    source_errors.extend(validate_query_contracts(hunt_records))
    if source_errors:
        raise ValueError("Source validation failed:\n- " + "\n- ".join(source_errors))

    heading_ids = collect_heading_ids(paths)
    local_links, covered_ids = technique_heading_links(paths, heading_ids)
    bundle, bundle_source = load_attack_bundle(offline=offline, refresh=refresh_attack)
    attack_errors = validate_attack_mappings(hunt_records, bundle)
    if attack_errors:
        raise ValueError("ATT&CK mapping validation failed:\n- " + "\n- ".join(attack_errors))
    matrix_html, attack_metrics = build_attack_matrix(bundle, local_links, covered_ids)
    rendered_sections = [
        document_section(path, render_markdown(path, heading_ids), heading_ids) for path in paths
    ]

    query_count = count_query_blocks(paths)
    mapped_sections = len(hunt_records)
    metrics = {
        "ATT&CK tactics": len(TACTICS),
        "Mapped techniques": len(covered_ids),
        "Hunt sections": mapped_sections,
        "KQL examples": query_count,
        "Full matrix objects": attack_metrics["active_total"],
        "Reference guides": len(GUIDE_FILES),
    }
    metric_cards = "".join(
        '<div class="metric-card">'
        f'<span>{html.escape(label)}</span><strong>{html.escape(str(value))}</strong></div>'
        for label, value in metrics.items()
    )
    source_hashes = {
        path.name: hashlib.sha256(path.read_bytes()).hexdigest()
        for path in paths
    }
    build_input_paths = [ROOT / "build_portable_html.py"] + [
        ASSET_ROOT / name for name in ("template.html", "style.css", "app.js")
    ]
    build_input_hashes = {
        str(path.relative_to(ROOT)): hashlib.sha256(path.read_bytes()).hexdigest()
        for path in build_input_paths
    }
    manifest_material = json.dumps(
        {
            "attack": ATTACK_SHA256,
            "sources": source_hashes,
            "builder": build_input_hashes,
        },
        sort_keys=True,
        separators=(",", ":"),
    ).encode("utf-8")
    manifest_sha256 = hashlib.sha256(manifest_material).hexdigest()
    generated_at = f"{REVIEW_DATE}T00:00:00Z"
    payload = {
        "artifact": "Microsoft Sentinel KQL mapped to MITRE ATT&CK Enterprise",
        "attack_release": ATTACK_RELEASE,
        "attack_bundle_sha256": ATTACK_SHA256,
        "attack_matrix_modified": attack_metrics["matrix_modified"],
        "reviewed": REVIEW_DATE,
        "source_snapshot": generated_at,
        "build_manifest_sha256": manifest_sha256,
        "metrics": metrics,
        "source_documents": [path.name for path in paths],
        "source_sha256": source_hashes,
        "build_input_sha256": build_input_hashes,
        "mapped_technique_ids": sorted(covered_ids),
    }
    payload_json = json.dumps(payload, ensure_ascii=False, separators=(",", ":")).replace("</", "<\\/")

    template = load_asset("template.html")
    replacements = {
        "__STYLE__": load_asset("style.css"),
        "__SCRIPT__": load_asset("app.js"),
        "__NAVIGATION__": navigation(paths, heading_ids),
        "__METRIC_CARDS__": metric_cards,
        "__ATTACK_MATRIX__": matrix_html,
        "__CONTENT__": "\n".join(rendered_sections),
        "__PAYLOAD__": payload_json,
        "__ATTACK_RELEASE__": ATTACK_RELEASE,
        "__REVIEW_DATE__": REVIEW_DATE,
        "__GENERATED_AT__": generated_at,
        "__SYNTAX_ANCHOR__": first_heading_id(ROOT / "01_KQL_Syntax_Reference.md", heading_ids),
    }
    html_doc = template
    for placeholder, value in replacements.items():
        html_doc = html_doc.replace(placeholder, value)
    unresolved = sorted(set(re.findall(r"__[A-Z][A-Z0-9_]+__", html_doc)))
    if unresolved:
        raise ValueError("Unresolved template placeholders: " + ", ".join(unresolved))
    if "<html" not in html_doc or "</html>" not in html_doc:
        raise ValueError("Generated output is not a complete HTML document")

    if not check_only:
        output.write_text(html_doc, encoding="utf-8")

    return {
        "output": str(output),
        "bytes": len(html_doc.encode("utf-8")),
        "bundle_source": bundle_source,
        "metrics": metrics,
        "check_only": check_only,
    }


def parse_args(argv: list[str]) -> argparse.Namespace:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--output", type=Path, default=DEFAULT_OUTPUT, help="generated HTML path")
    parser.add_argument("--offline", action="store_true", help="never download MITRE STIX data")
    parser.add_argument(
        "--refresh-attack",
        action="store_true",
        help="download and replace the cached Enterprise ATT&CK STIX bundle",
    )
    parser.add_argument("--check", action="store_true", help="validate and render without writing output")
    return parser.parse_args(argv)


def main(argv: list[str] | None = None) -> int:
    args = parse_args(argv or sys.argv[1:])
    try:
        result = build(
            output=args.output.resolve(),
            offline=args.offline,
            refresh_attack=args.refresh_attack,
            check_only=args.check,
        )
    except (FileNotFoundError, RuntimeError, ValueError, json.JSONDecodeError) as error:
        print(f"Build failed: {error}", file=sys.stderr)
        return 1
    action = "Validated" if result["check_only"] else "Built"
    print(f"{action}: {result['output']}")
    print(f"HTML size: {result['bytes']:,} bytes")
    print(f"ATT&CK data: {result['bundle_source']}")
    print("Metrics: " + ", ".join(f"{key}={value}" for key, value in result["metrics"].items()))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
