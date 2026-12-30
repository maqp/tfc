#!/usr/bin/env python3
# -*- coding: utf-8 -*-

"""
TFC - Onion-routed, endpoint secure messaging system
Copyright (C) 2013-2027  Markus Ottela

This file is part of TFC.

TFC is free software: you can redistribute it and/or modify it under the terms
of the GNU General Public License as published by the Free Software Foundation,
either version 3 of the License, or (at your option) any later version.

TFC is distributed in the hope that it will be useful, but WITHOUT ANY WARRANTY;
without even the implied warranty of MERCHANTABILITY or FITNESS FOR A PARTICULAR
PURPOSE. See the GNU General Public License for more details.

You should have received a copy of the GNU General Public License
along with TFC. If not, see <https://www.gnu.org/licenses/>.
"""

import sys

from collections.abc import Iterator
from pathlib import Path
from typing import Optional as O
from urllib.parse import unquote

from markdown_it.helpers import parseLinkDestination
from markdown_it.main import MarkdownIt


def skip_spaces(text: str, offset: int) -> int:
    """Return the first character after the whitespace at this offset."""
    while offset < len(text) and text[offset].isspace():
        offset += 1
    return offset


def skip_code_span(text: str, start: int) -> int:
    """Skip a code span closed by a backtick run of the same length."""
    offset = start
    while offset < len(text) and text[offset] == '`':
        offset += 1
    opener = text[start:offset]

    start = text.find('`', offset)
    while start != -1:
        end = start + 1
        while end < len(text) and text[end] == '`':
            end += 1
        if text[start:end] == opener:
            return end
        start = text.find('`', end)

    return offset


def markdown_destination(text: str, offset: int) -> O[tuple[int, int]]:
    """Find the bounds of a Markdown destination, excluding angle brackets."""
    start       = skip_spaces(text, offset)
    destination = parseLinkDestination(text, start, len(text))
    if not destination.ok:
        return None
    if text[start] == '<':
        return start + 1, destination.pos - 1
    return start, destination.pos


def html_anchor_destination(text: str, offset: int) -> tuple[int, O[tuple[int, int]]]:
    """Read an HTML anchor's attributes and return the span of its href value."""
    href = None
    while offset < len(text):
        offset = skip_spaces(text, offset)
        if text.startswith(('>', '/>'), offset):
            return text.index('>', offset) + 1, href

        start = offset
        while offset < len(text) and not (text[offset].isspace() or text[offset] in '=/>'):
            offset += 1
        if offset == start:
            return offset + 1, None
        name = text[start:offset].lower()

        offset = skip_spaces(text, offset)
        if not text.startswith('=', offset):
            continue
        start = skip_spaces(text, offset + 1)
        if text[start:start + 1] in ('"', "'"):
            start += 1
            offset = text.find(text[start - 1], start)
            if offset == -1:
                return len(text), None
            end = offset
            offset += 1
        else:
            offset = start
            while offset < len(text) and not (text[offset].isspace() or text[offset] == '>'):
                offset += 1
            end = offset

        if name == 'href' and href is None:
            href = start, end

    return offset, None


def link_destinations(text: str) -> Iterator[tuple[int, int]]:
    """Locate inline links, reference definitions and HTML anchor destinations."""
    offset = 0
    brackets: list[int] = []
    while offset < len(text):
        char = text[offset]
        if char == '\\':
            offset += 2
            continue
        if char == '`':
            offset = skip_code_span(text, offset)
            continue
        if text.startswith('<!--', offset):
            end    = text.find('-->', offset + 4)
            offset = len(text) if end == -1 else end + 3
            continue
        if text[offset:offset + 2].lower() == '<a' and text[offset + 2:offset + 3].isspace():
            offset, destination = html_anchor_destination(text, offset + 2)
            if destination is not None:
                yield destination
            continue

        if char == '[':
            brackets.append(offset)
        elif char == ']' and brackets:
            opener    = brackets.pop()
            indent    = text[text.rfind('\n', 0, opener) + 1:opener]
            inline    = text.startswith('(', offset + 1)
            reference = text.startswith(':', offset + 1) and len(indent) <= 3 and not indent.strip(' ')
            if inline or reference:
                destination = markdown_destination(text, offset + 2)
                if destination is not None:
                    yield destination
                    offset = destination[1]
                    continue
        offset += 1


def rewrite_link_destinations(text          : str,
                              page_names    : set[str],
                              *,
                              add_extension : bool,
                              ) -> str:
    """Rewrite only destinations that match available pages."""
    parts: list[str] = []
    previous_end     = 0
    for start, end in link_destinations(text):
        address = text[start:end]
        path    = address.split('#', 1)[0].split('?', 1)[0]
        name    = unquote(path).removeprefix('./')

        replacement = path
        if add_extension and name in page_names:
            replacement = path + '.md'
        elif not add_extension and path.endswith('.md') and name[:-3] in page_names:
            replacement = path[:-3]

        parts.extend((text[previous_end:start], replacement, address[len(path):]))
        previous_end = end

    parts.append(text[previous_end:])
    return ''.join(parts)


def rewrite_article_links(markdown      : MarkdownIt,
                          text          : str,
                          page_names    : set[str],
                          *,
                          add_extension : bool,
                          ) -> str:
    """Change destinations that name a wiki article, preserving surrounding Markdown."""
    lines            = text.splitlines(keepends=True)
    parts: list[str] = []
    end              = 0

    # Process the ranges between code blocks without reformatting the article.
    for token in markdown.parse(text):
        if token.type in ('fence', 'code_block') and token.map is not None:
            start, stop      = token.map
            text_before_code = ''.join(lines[end:start])
            parts.append(rewrite_link_destinations(text_before_code, page_names, add_extension=add_extension))
            parts.extend(lines[start:stop])
            end = stop

    remaining_text = ''.join(lines[end:])
    parts.append(rewrite_link_destinations(remaining_text, page_names, add_extension=add_extension))
    return ''.join(parts)


def rewrite_wiki_links(root: Path, *, add_extension: bool) -> None:
    """Update page links for one destination wiki in its staging directory."""
    markdown   = MarkdownIt('gfm-like2', {'linkify': False})
    articles   = sorted(root.glob('*.md'))
    page_names = {article.stem for article in articles}

    for article in articles:
        original = article.read_bytes().decode()
        updated  = rewrite_article_links(markdown, original, page_names, add_extension=add_extension)
        if updated != original:
            article.write_bytes(updated.encode())


if __name__ == '__main__':
    rewrite_wiki_links(Path(sys.argv[1]), add_extension=False)
