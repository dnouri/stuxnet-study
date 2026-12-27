#!/usr/bin/env python3
"""Check project Markdown without network access."""

from pathlib import Path
import re
import sys

ROOT = Path(__file__).resolve().parent.parent
LINK = re.compile(r"(?<!!)\[[^\]]+\]\(([^)]+)\)")
HISTORICAL_URL = re.compile(
    r"(?:https?://)?(?:www\.)?(?:mypremierfutbol|todaysfutbol)\.com",
    re.IGNORECASE,
)
SCHEME = re.compile(r"^[A-Za-z][A-Za-z0-9+.-]*:")


def prose_lines(text):
    lines = []
    fence_character = None
    fence_length = 0

    for line_number, line in enumerate(text.splitlines(), 1):
        stripped = line.lstrip()
        marker_length = 0
        if stripped and stripped[0] in "`~":
            marker = stripped[0]
            while marker_length < len(stripped) and stripped[marker_length] == marker:
                marker_length += 1
        else:
            marker = None

        if fence_character is not None:
            if (
                marker == fence_character
                and marker_length >= fence_length
                and not stripped[marker_length:].strip()
            ):
                fence_character = None
                fence_length = 0
            continue

        if marker is not None and marker_length >= 3:
            fence_character = marker
            fence_length = marker_length
            continue

        lines.append((line_number, line))

    return lines, fence_character is not None


def main() -> int:
    errors = []
    documents = [ROOT / "README.md", *sorted((ROOT / "docs").glob("*.md"))]

    for document in documents:
        text = document.read_text(encoding="utf-8")
        relative = document.relative_to(ROOT)

        for match in HISTORICAL_URL.finditer(text):
            line = text.count("\n", 0, match.start()) + 1
            errors.append(f"{relative}:{line}: defang the historical server URL")

        lines, unclosed_fence = prose_lines(text)
        if unclosed_fence:
            errors.append(f"{relative}: unclosed code fence")
        for line_number, line in lines:
            for match in LINK.finditer(line):
                target = match.group(1).strip().split("#", 1)[0]
                if not target or SCHEME.match(target):
                    continue
                linked = (document.parent / target).resolve()
                if not linked.is_file():
                    errors.append(
                        f"{relative}:{line_number}: missing local link {target}"
                    )

    if errors:
        print("\n".join(errors), file=sys.stderr)
        return 1

    print("documentation checks passed")
    return 0


if __name__ == "__main__":
    sys.exit(main())
