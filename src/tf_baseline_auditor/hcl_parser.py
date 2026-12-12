"""Lightweight brace-aware HCL parser for auditing Terraform files."""

from __future__ import annotations

import re
from dataclasses import dataclass, field
from pathlib import Path


@dataclass
class ResourceBlock:
    """Represents a parsed Terraform `resource` block."""

    resource_type: str
    resource_name: str
    file_path: str
    line_number: int
    body: str
    attributes: dict[str, str] = field(default_factory=dict)


@dataclass
class ParsedTerraform:
    """Collection of Terraform resource blocks and raw file texts."""

    resources: list[ResourceBlock]
    files: dict[str, str]


_RESOURCE_RE = re.compile(r'resource\s+"([^"]+)"\s+"([^"]+)"\s*\{')
_ATTR_RE = re.compile(r"^\s*([a-zA-Z0-9_]+)\s*=\s*(.+?)\s*$")


def _strip_comments(text: str) -> str:
    """Remove single-line (# and //) and /* ... */ HCL comments while keeping line count."""
    text = re.sub(r"/\*.*?\*/", lambda m: "\n" * m.group(0).count("\n"), text, flags=re.DOTALL)
    lines: list[str] = []
    for line in text.splitlines():
        in_str = False
        escaped = False
        cut_idx = len(line)
        for i, ch in enumerate(line):
            if escaped:
                escaped = False
                continue
            if ch == "\\" and in_str:
                escaped = True
                continue
            if ch == '"':
                in_str = not in_str
            elif not in_str and (ch == "#" or line[i : i + 2] == "//"):
                cut_idx = i
                break
        lines.append(line[:cut_idx])
    return "\n".join(lines)


def _extract_block_body(text: str, open_brace_idx: int) -> tuple[str, int]:
    """Extract body between matching `{ ... }` starting at `open_brace_idx`."""
    depth = 0
    in_str = False
    escaped = False
    start = open_brace_idx + 1
    for idx in range(open_brace_idx, len(text)):
        ch = text[idx]
        if escaped:
            escaped = False
            continue
        if ch == "\\" and in_str:
            escaped = True
            continue
        if ch == '"':
            in_str = not in_str
        elif not in_str:
            if ch == "{":
                depth += 1
            elif ch == "}":
                depth -= 1
                if depth == 0:
                    return text[start:idx], idx + 1
    return text[start:], len(text)


def parse_terraform_text(content: str, file_path: str = "main.tf") -> list[ResourceBlock]:
    """Parse all `resource` blocks inside a single Terraform file."""
    cleaned = _strip_comments(content)
    blocks: list[ResourceBlock] = []
    pos = 0
    while True:
        m = _RESOURCE_RE.search(cleaned, pos)
        if not m:
            break
        res_type = m.group(1)
        res_name = m.group(2)
        brace_idx = m.end() - 1
        line_number = cleaned[: m.start()].count("\n") + 1
        body, next_pos = _extract_block_body(cleaned, brace_idx)

        attrs: dict[str, str] = {}
        for line in body.splitlines():
            am = _ATTR_RE.match(line)
            if am:
                attrs[am.group(1)] = am.group(2).strip()

        blocks.append(
            ResourceBlock(
                resource_type=res_type,
                resource_name=res_name,
                file_path=file_path,
                line_number=line_number,
                body=body,
                attributes=attrs,
            )
        )
        pos = next_pos
    return blocks


def parse_terraform_dir(target: Path) -> ParsedTerraform:
    """Recursively parse all `.tf` files under a file or directory path."""
    tf_files: list[Path]
    if target.is_file():
        tf_files = [target]
    elif target.is_dir():
        tf_files = sorted(
            p for p in target.rglob("*.tf") if ".terraform" not in p.parts
        )
    else:
        raise FileNotFoundError(f"Terraform target path does not exist: {target}")

    resources: list[ResourceBlock] = []
    files: dict[str, str] = {}
    for tf_file in tf_files:
        text = tf_file.read_text(encoding="utf-8")
        rel = str(tf_file)
        files[rel] = text
        resources.extend(parse_terraform_text(text, file_path=rel))

    return ParsedTerraform(resources=resources, files=files)
