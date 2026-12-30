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

from html import unescape
from inspect import getfile
from pathlib import Path
from re import DOTALL, findall
from tempfile import TemporaryDirectory
from unittest.mock import patch

from src.gui.transmitter.help.help_files import TFC_LICENSE_PATH, TRANSMITTER_HELP_WIKI_LICENSE_PAGE, WIKI_SLIDER_IMAGES
from src.gui.transmitter.help.render_wiki import WikiLinks, render_wiki


class TestRenderWiki(unittest.TestCase):
    """Build a styled, offline wiki from a flat bundle of Markdown articles."""

    def setUp(self) -> None:
        """Create an isolated wiki directory for each build."""
        directory = TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name).resolve()

    def test_bundle_resolves_legacy_links_and_generates_unique_heading_ids(self) -> None:
        """Resolve old destinations to bundled articles and preserve heading links."""
        home = self.root / 'Home.md'
        home.write_text(
            '# Guide `basics` & setup!\n\n'
            '[FAQ](faq.md#questions)\n\n'
            '[Local key](../key_exchanges/local_key_setup.md)\n\n'
            '[Design chapter](3_protocol.md)\n\n'
            '[Plain](PLAIN_NOTES.html)\n\n'
            '## Guide basics & setup!\n\n'
            '## !!!\n',
            encoding='utf-8',
        )
        articles = {
            '16_other_1_faq': '# Frequently asked questions\n',
            '2_local_key_1_setup': '# Local key setup\n',
            '13_security_design_4_protocol': '# Protocol\n',
            '13_security_design_overview': '# Design overview\n',
            'plain_notes': 'A page without a heading.\n',
        }
        for name, markdown in articles.items():
            (self.root / f'{name}.md').write_text(markdown, encoding='utf-8')

        render_wiki(self.root)

        html = home.with_suffix('.html').read_text(encoding='utf-8')
        self.assertIn('<title>Guide basics &amp; setup!</title>', html)
        self.assertIn('<h1 id="guide-basics--setup">Guide <code>basics</code> &amp; setup!</h1>', html)
        self.assertIn('<h2 id="guide-basics--setup-1">Guide basics &amp; setup!</h2>', html)
        self.assertIn('<h2>!!!</h2>', html)
        self.assertIn('href="16_other_1_faq.html#questions"', html)
        self.assertIn('href="2_local_key_1_setup.html"', html)
        self.assertIn('href="13_security_design_4_protocol.html"', html)
        self.assertIn('href="plain_notes.html"', html)

        self.assertIn('<title>FAQ</title>', (self.root / '16_other_1_faq.html').read_text(encoding='utf-8'))
        self.assertIn('<title>Plain notes</title>', (self.root / 'plain_notes.html').read_text(encoding='utf-8'))
        self.assertIn('href="help.css"', html)
        self.assertIn('Content-Security-Policy', html)
        stylesheet = Path(getfile(render_wiki)).with_name('help.css')
        self.assertEqual((self.root / 'help.css').read_bytes(), stylesheet.read_bytes())

    def test_bundle_requires_a_home_article_before_writing_output(self) -> None:
        """Reject an incomplete bundle before creating its stylesheet."""
        (self.root / 'guide.md').write_text('# Guide\n', encoding='utf-8')
        with self.assertRaisesRegex(ValueError, r'missing Home\.md'):
            render_wiki(self.root)
        self.assertCountEqual(self.root.iterdir(), [self.root / 'guide.md'])

    def test_wiki_home_links_to_renumbered_security_design_and_update_log(self) -> None:
        """Resolve the old Home links and the design article's chapter-only anchor."""
        articles = {
            'Home': ('[Security Design](13_security_design_1_security_design.md)\n\n'
                     '[Cryptographic design](13_security_design_4_cryptographic_design.md)\n\n'
                     '[File transmission](13_security_design_13_file_transmissions.md)\n\n'
                     '[Update Log](17_other_3_update_log.md)\n\n'
                     '[Release notes](18_other_3_update_log.md#releases)'),
            '15_security_design_1_security_design': ('# Security Design\n\n'
                                                     '[Split TCB architecture]'
                                                     '(1_the_issue_of_endpoint_security.md#split-tcb-architecture)\n\n'
                                                     '[File transmission](12_file_transmissions.md)'),
            '15_security_design_2_the_issue_of_endpoint_security': '## Split TCB architecture',
            '15_security_design_4_cryptographic_design': '# Cryptographic design',
            '15_security_design_15_file_transmissions': '# File transmission',
            '18_other_4_update_log': '# Releases',
        }
        for name, markdown in articles.items():
            (self.root / f'{name}.md').write_text(markdown, encoding='utf-8')

        render_wiki(self.root)

        home = (self.root / 'Home.html').read_text(encoding='utf-8')
        for name in ('15_security_design_1_security_design', '15_security_design_4_cryptographic_design',
                     '15_security_design_15_file_transmissions', '18_other_4_update_log'):
            self.assertIn(f'href="{name}.html"', home)
        self.assertIn('href="18_other_4_update_log.html#releases"', home)
        design = (self.root / '15_security_design_1_security_design.html').read_text(encoding='utf-8')
        self.assertIn('href="15_security_design_2_the_issue_of_endpoint_security.html#split-tcb-architecture"', design)
        self.assertIn('href="15_security_design_15_file_transmissions.html"', design)
        self.assertIn('<title>Update Log</title>', (self.root / '18_other_4_update_log.html').read_text(encoding='utf-8'))

    def test_declassification_links_follow_the_installed_wiki_article(self) -> None:
        """Keep the overview link working with every supported article filename."""
        article_names = ('10_data_passthrough_2_declassify',
                         '10_data_transport_2_declassify',
                         '12_data_transport_1_declassify')
        for article_name in article_names:
            with self.subTest(article=article_name):
                root = self.root / article_name
                root.mkdir()
                home = root / 'Home.md'
                home.write_text(
                    '[Declassify feature](usage/declassifying_files.md#how-to-use)\n\n'
                    '[Old article link](10_data_passthrough_2_declassify.md#how-to-use)\n\n'
                    '[Previous article link](10_data_transport_2_declassify.md#how-to-use)\n\n'
                    '[Current article link](12_data_transport_1_declassify.md#how-to-use)',
                    encoding='utf-8',
                )
                (root / f'{article_name}.md').write_text('# Declassifying files\n\n## How to use\n', encoding='utf-8')

                render_wiki(root)

                html = home.with_suffix('.html').read_text(encoding='utf-8')
                self.assertEqual(html.count(f'href="{article_name}.html#how-to-use"'), 4)

    def test_command_line_renders_the_requested_bundle(self) -> None:
        """Use the command-line directory when building the wiki."""
        (self.root / 'Home.md').write_text('# Command line guide\n', encoding='utf-8')
        script = getfile(render_wiki)
        with patch.object(sys, 'argv', [script, str(self.root)]):
            runpy.run_path(script, run_name='__main__')
        self.assertIn('<h1 id="command-line-guide">', (self.root / 'Home.html').read_text(encoding='utf-8'))
        self.assertFalse((self.root / 'LICENSE.html').exists())

    def test_command_line_renders_legal_help_without_wiki_sources(self) -> None:
        """Build the Legal section from the installed project files alone."""
        script = getfile(render_wiki)
        with patch.object(sys, 'argv', [script, str(self.root), '--legal-only']):
            runpy.run_path(script, run_name='__main__')

        wiki_license_html = (self.root / TRANSMITTER_HELP_WIKI_LICENSE_PAGE).with_suffix('.html')
        self.assertCountEqual((path.name for path in self.root.iterdir()),
                              ('help.css', 'legal.html', 'LICENSE.html', 'LICENSE-3RD-PARTY.html', wiki_license_html.name))
        wiki_license = wiki_license_html.read_text(encoding='utf-8')
        self.assertIn('<title>Wiki License</title>', wiki_license)
        self.assertIn('GNU Free Documentation License', wiki_license)
        self.assertIn('ADDENDUM: How to use this License for your documents', wiki_license)
        license_html = (self.root / 'LICENSE.html').read_text(encoding='utf-8')
        license_text = TFC_LICENSE_PATH.read_text(encoding='utf-8').removeprefix('```plaintext\n').removesuffix('```')
        code_blocks  = findall(r'<pre><code[^>]*>(?P<code>.*?)</code></pre>', license_html, flags=DOTALL)
        self.assertEqual([unescape(block) for block in code_blocks], [license_text])

        notices = (self.root / 'LICENSE-3RD-PARTY.html').read_text(encoding='utf-8')
        anchors = findall(r'href="#(?P<anchor>[^"]+)"', notices)
        self.assertTrue(anchors)
        for anchor in anchors:
            with self.subTest(anchor=anchor):
                self.assertIn(f'id="{anchor}"', notices)

    def test_transmitter_renders_links_and_keeps_only_html_articles(self) -> None:
        """Render the Transmitter manual from GitHub and discard its Markdown sources."""
        (self.root / 'Home.md').write_text('# Wiki home\n', encoding='utf-8')
        (self.root / 'Help.md').write_text('[Setup](setup#connect)\n', encoding='utf-8')
        (self.root / 'setup.md').write_text('## Connect\n', encoding='utf-8')
        wiki_license = self.root / TRANSMITTER_HELP_WIKI_LICENSE_PAGE
        wiki_license.write_text('# License from the wiki snapshot\n', encoding='utf-8')
        (self.root / 'images').mkdir()
        (self.root / 'images' / 'unused.md').touch()
        (self.root / 'files').mkdir()
        attachment = self.root / 'files' / 'notes.md'
        attachment.write_text('Downloadable notes\n', encoding='utf-8')
        (self.root / 'images' / 'format.md').mkdir()

        render_wiki(self.root, transmitter=True)

        self.assertCountEqual((path for path in self.root.rglob('*.md') if path.is_file()), [attachment])
        self.assertFalse((self.root / 'Home.html').exists())
        self.assertIn('Tor is a trademark of The Tor Project', (self.root / 'legal.html').read_text(encoding='utf-8'))
        self.assertIn('<title>TFC License</title>', (self.root / 'LICENSE.html').read_text(encoding='utf-8'))
        self.assertIn('<title>Third-Party Licenses</title>',
                      (self.root / 'LICENSE-3RD-PARTY.html').read_text(encoding='utf-8'))
        self.assertIn('License from the wiki snapshot', wiki_license.with_suffix('.html').read_text(encoding='utf-8'))
        self.assertIn('href="setup.html#connect"', (self.root / 'Help.html').read_text(encoding='utf-8'))
        self.assertIn('id="connect"', (self.root / 'setup.html').read_text(encoding='utf-8'))

    def test_transmitter_keeps_the_license_from_a_renumbered_wiki_snapshot(self) -> None:
        """Render the license from an older wiki bundle under its original filename."""
        (self.root / 'Help.md').write_text(f'[Wiki license]({TRANSMITTER_HELP_WIKI_LICENSE_PAGE})\n', encoding='utf-8')
        wiki_license = self.root / '18_other_5_license_wiki.md'
        wiki_license.write_text('# License from the older snapshot\n', encoding='utf-8')

        render_wiki(self.root, transmitter=True)

        self.assertCountEqual(self.root.glob('*_license_wiki.html'), [wiki_license.with_suffix('.html')])
        html = wiki_license.with_suffix('.html').read_text(encoding='utf-8')
        self.assertIn('<title>Wiki License</title>', html)
        self.assertIn('License from the older snapshot', html)
        self.assertIn('href="18_other_5_license_wiki.html"', (self.root / 'Help.html').read_text(encoding='utf-8'))

    def test_transmitter_rejects_missing_manual_before_removing_wiki_home(self) -> None:
        """Keep the original snapshot when it lacks a Transmitter manual."""
        home = self.root / 'Home.md'
        home.write_text('# Wiki home\n', encoding='utf-8')

        with self.assertRaisesRegex(ValueError, r'missing Help\.md'):
            render_wiki(self.root, transmitter=True)
        self.assertCountEqual(self.root.iterdir(), [home])

    def test_transmitter_keeps_source_articles_if_rendering_fails(self) -> None:
        """Discard article sources only after every HTML page is ready."""
        (self.root / 'Help.md').write_text('# Manual\n', encoding='utf-8')
        (self.root / 'setup.md').write_text('# Setup\n', encoding='utf-8')
        (self.root / 'setup.html').touch()

        with self.assertRaises(FileExistsError):
            render_wiki(self.root, transmitter=True)

        self.assertTrue((self.root / 'Help.html').is_file())
        self.assertCountEqual(self.root.glob('*.md'), [self.root / 'Help.md', self.root / 'setup.md'])

    def test_transmitter_accepts_legacy_manual(self) -> None:
        """Render an older signed bundle that still uses use_guide.md."""
        (self.root / 'use_guide.md').write_text('# Legacy manual\n', encoding='utf-8')

        render_wiki(self.root, transmitter=True)

        self.assertTrue((self.root / 'Help.html').is_file())
        wiki_license_html = (self.root / TRANSMITTER_HELP_WIKI_LICENSE_PAGE).with_suffix('.html')
        self.assertIn('GNU Free Documentation License', wiki_license_html.read_text(encoding='utf-8'))


class TestWikiLinks(unittest.TestCase):
    """Adapt authored HTML links, images, and sliders for offline viewing."""

    def setUp(self) -> None:
        """Create a wiki with separate image and download directories."""
        directory = TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.root = Path(directory.name).resolve() / 'wiki'
        (self.root / 'images').mkdir(parents=True)
        (self.root / 'files').mkdir()

    def rewrite(self, markup: str) -> str:
        """Return the authored markup after applying the wiki link rules."""
        links = WikiLinks(self.root, {'home': 'Home', 'setup guide': 'Setup Guide'})
        links.feed(markup)
        links.close()
        return ''.join(links.parts)

    def test_anchors_resolve_bundled_pages_and_preserve_explicit_external_links(self) -> None:
        """Rewrite known wiki links and keep supported web, mail, and fragment links."""
        cases = (
            ('https://github.com/maqp/tfc/wiki/#start', 'Home.html#start'),
            ('https://GitHub.com/maqp/tfc/wiki/Setup%20Guide.md#keys', 'Setup%20Guide.html#keys'),
            ('../SETUP%20GUIDE.html?old=1#keys', 'Setup%20Guide.html#keys'),
            ('https://github.com/maqp/tfc/wiki/missing', 'https://github.com/maqp/tfc/wiki/missing'),
            ('https://example.com/?a=1&amp;b=2', 'https://example.com/?a=1&amp;b=2'),
            ('mailto:help@example.com', 'mailto:help@example.com'),
            ('#current', '#current'),
        )
        for address, destination in cases:
            with self.subTest(address=address):
                self.assertEqual(self.rewrite(f'<a download href="{address}">Guide</a>'),
                                 f'<a href="{destination}">Guide</a>')

    def test_unresolvable_anchors_keep_the_link_text(self) -> None:
        """Omit unsupported, malformed, and unresolved destinations."""
        for address in ('file:///guide.md', '//example.com/guide', 'https://[invalid', 'missing.md', ''):
            with self.subTest(address=address):
                self.assertEqual(self.rewrite(f'<a href="{address}">Guide</a>'), '<a>Guide</a>')

    def test_bundled_images_and_downloads_keep_their_relative_paths(self) -> None:
        """Keep sizing attributes and find uniquely renamed image assets."""
        images = self.root / 'images'
        (images / 'new').mkdir()
        (images / 'new' / '15_alice_marks_addresses.png').touch()
        (images / 'diagram one.png').touch()
        (self.root / 'files' / 'build notes.txt').touch()

        self.assertEqual(self.rewrite('<img height="40" src=".././images/diagram%20one.png" '
                                      'alt="A &amp; B" width="80" title="Diagram" class="unused" />'),
                         '<img src="images/diagram%20one.png" alt="A &amp; B" title="Diagram" width="80" height="40">')
        self.assertEqual(self.rewrite('<img src="images/old/15_alice_marks_addresss.png">'),
                         '<img src="images/new/15_alice_marks_addresses.png">')
        self.assertEqual(self.rewrite('<a href="/files/build%20notes.txt">Notes</a>'),
                         '<a href="files/build%20notes.txt">Notes</a>')

    def test_unavailable_images_render_escaped_alt_text(self) -> None:
        """Keep readable alternatives for remote, missing, ambiguous, and outside images."""
        images  = self.root / 'images'
        outside = self.root.parent / 'outside.png'
        outside.touch()
        (images / 'outside.png').symlink_to(outside)
        for folder in ('first', 'second'):
            (images / folder).mkdir()
            (images / folder / 'duplicate.png').touch()

        for address in ('https://example.com/diagram.png', 'images/missing.png', 'images/outside.png',
                        'images/old/duplicate.png', '#local'):
            with self.subTest(address=address):
                self.assertEqual(self.rewrite(f'<img src="{address}" alt="A &lt; B">'), 'A &lt; B')
        self.assertEqual(self.rewrite('<img>'), '')

    def test_ordinary_markup_and_character_references_survive_the_rewrite(self) -> None:
        """Preserve surrounding markup and the renderer's spelling of entities."""
        markup = '<p class="notes">A &amp; B &#65; &#x42; <input type="text"></p>'
        self.assertEqual(self.rewrite(markup), markup)

    def test_start_tag_callback_with_no_source_text_adds_no_markup(self) -> None:
        """Leave the document untouched if the parser has no start-tag text."""
        links = WikiLinks(self.root, {})
        links.handle_starttag('p', [])
        self.assertEqual(links.parts, [])

    def test_range_inputs_generate_and_reuse_positioned_slider_images(self) -> None:
        """Use midpoint defaults, clamp outlying values, and share existing images."""
        cases = (
            ('<input type="range">',                            '80.00',  '50'),
            ('<input type="RANGE" min="-10" max="10" value="5">', '116.00', '5'),
            ('<input type="range" min="1" max="3" value="-9">',   '8.00',   '1'),
            ('<input type="range" min="1" max="3" value="9">',    '152.00', '3'),
        )
        for markup, thumb_x, value in cases:
            with self.subTest(markup=markup):
                relative_path = f'{WIKI_SLIDER_IMAGES}/{thumb_x}.svg'
                expected      = f'<img src="{relative_path}" alt="{value}" style="vertical-align:middle">'
                self.assertEqual(self.rewrite(markup), expected)
                self.assertIn(f'<circle cx="{thumb_x}"', (self.root / relative_path).read_text(encoding='utf-8'))
                self.assertEqual(self.rewrite(markup), expected)

    def test_invalid_ranges_keep_the_original_input_without_writing_images(self) -> None:
        """Preserve ranges with invalid bounds or a nonfinite value."""
        for attributes in ('min="invalid"', 'min="10" max="10"', 'max="inf"', 'value="nan"'):
            with self.subTest(attributes=attributes):
                markup = f'<input type="range" {attributes}>'
                self.assertEqual(self.rewrite(markup), markup)
        self.assertFalse((self.root / WIKI_SLIDER_IMAGES).exists())

    def test_slider_generation_stays_inside_the_wiki(self) -> None:
        """Leave the range unchanged if its image directory points outside the bundle."""
        outside = self.root.parent / 'sliders'
        outside.mkdir()
        (self.root / WIKI_SLIDER_IMAGES).symlink_to(outside, target_is_directory=True)
        markup = '<input type="range">'
        self.assertEqual(self.rewrite(markup), markup)
        self.assertEqual(list(outside.iterdir()), [])
