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

import runpy
import sys
import unittest

from inspect import getfile
from pathlib import Path
from tempfile import TemporaryDirectory
from unittest.mock import patch

from src.gui.transmitter.help.wiki_markdown import rewrite_link_destinations, rewrite_wiki_links


class TestWikiMarkdown(unittest.TestCase):
    """Check link rewriting for the GitHub wiki and Transmitter Help."""

    def setUp(self) -> None:
        """Create an isolated wiki directory for each test."""
        directory = TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name).resolve()

    def test_github_wiki_links_round_trip_without_changing_examples_or_assets(self) -> None:
        """Change article destinations while preserving anchors and source formatting."""
        page = self.root / 'Home.md'
        (self.root / 'Setup Guide.md').touch()
        markdown = (
            '[Setup](<./Setup%20Guide.md#intro> "Setup")\n'
            '[Reference][setup]\n\n'
            '[setup]: Setup%20Guide.md?mode=demo#intro\n\n'
            '<a class="link" href="Setup%20Guide.md#intro">Setup</a>\n\n'
            '[External](https://example.org/Setup%20Guide.md#intro)\n'
            '![Image](images/setup.png) and [Section](#intro)\n'
            '[Missing file](missing.md)\n'
            '`[Inline example](Setup%20Guide.md)`\n\n'
            '<!-- [Comment](Setup%20Guide.md) -->\n\n'
            '    [Indented example](Setup%20Guide.md)\n\n'
            '> ```markdown\n'
            '> [Fenced example](Setup%20Guide.md)\n'
            '> ```\n'
        )
        page.write_text(markdown, encoding='utf-8')

        script = getfile(rewrite_wiki_links)
        with patch.object(sys, 'argv', [script, str(self.root)]):
            runpy.run_path(script, run_name='__main__')
        github = (markdown.replace('<./Setup%20Guide.md#intro>', '<./Setup%20Guide#intro>')
                          .replace('[setup]: Setup%20Guide.md?', '[setup]: Setup%20Guide?')
                          .replace('href="Setup%20Guide.md#intro"', 'href="Setup%20Guide#intro"'))
        self.assertEqual(page.read_text(encoding='utf-8'), github)

        rewrite_wiki_links(self.root, add_extension=True)
        self.assertEqual(page.read_text(encoding='utf-8'), markdown)

    def test_links_keep_markdown_code_escapes_and_unclosed_markup_intact(self) -> None:
        """Only change destinations outside code, comments, and malformed markup."""
        cases = {
            '`` [code](Guide.md) ` `` [link](Guide.md)': '`` [code](Guide.md) ` `` [link](Guide)',
            '` [link](Guide.md)': '` [link](Guide)',
            r'\[escaped](Guide.md)': r'\[escaped](Guide.md)',
            '[ref](<Guide.md)': '[ref](<Guide.md)',
            '<!-- [comment](Guide.md)': '<!-- [comment](Guide.md)',
            '<a href="Guide.md': '<a href="Guide.md',
            '<a href="Guide.md"': '<a href="Guide.md"',
            '<a =bad>': '<a =bad>',
        }
        for authored, expected in cases.items():
            with self.subTest(authored=authored):
                self.assertEqual(rewrite_link_destinations(authored, {'Guide'}, add_extension=False), expected)

    def test_html_anchor_updates_first_href_and_preserves_other_attributes(self) -> None:
        """Handle quoted and unquoted href values without changing other attributes."""
        cases = {
            '<A HREF=Guide.md>Link</A>': '<A HREF=Guide>Link</A>',
            '<a hidden href=Guide.md id=entry>Link</a>': '<a hidden href=Guide id=entry>Link</a>',
            '<a id="entry">Bookmark</a>': '<a id="entry">Bookmark</a>',
            '<a href="Guide.md" href="Guide.md">Link</a>': '<a href="Guide" href="Guide.md">Link</a>',
            '<a href=\'Guide with spaces.md#section\' />': '<a href=\'Guide with spaces#section\' />',
        }
        for authored, expected in cases.items():
            with self.subTest(authored=authored):
                self.assertEqual(rewrite_link_destinations(authored, {'Guide', 'Guide with spaces'}, add_extension=False),
                                 expected)
