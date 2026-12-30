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

import re

from argparse import ArgumentParser
from glob import escape as escape_glob
from html import escape
from html.parser import HTMLParser
from math import isfinite
from pathlib import Path
from typing import Optional as O
from urllib.parse import quote, unquote, urlsplit, urlunsplit

from markdown_it.main import MarkdownIt
from markdown_it.utils import EnvType

from src.gui.common.theme.colors import ACCENT, CONTROL_BORDER
from src.gui.transmitter.help.help_files import (
    TFC_LICENSE_PATH,
    TFC_THIRD_PARTY_LICENSES_PATH,
    TRANSMITTER_HELP_ARTICLES_ROOT,
    TRANSMITTER_HELP_LEGAL_PAGE,
    TRANSMITTER_HELP_WIKI_LICENSE_PAGE,
    WIKI_ARTICLES,
    WIKI_REDIRECTS,
    WIKI_SLIDER_IMAGES,
    wiki_page_filenames,
)
from src.gui.transmitter.help.wiki_markdown import rewrite_wiki_links


# Names used by older GitHub and in-app links in the wiki articles.
WIKI_LINK_ALIASES = {
    'faq'                                      : ('18_other_1_faq',
                                                  '17_other_1_faq',
                                                  '16_other_1_faq'),
    'installation'                             : ('16_installation_1_hw_isolated',
                                                  '15_installation_1_hw_isolated'),
    'installation_hw'                          : ('16_installation_1_hw_isolated',
                                                  '15_installation_1_hw_isolated'),
    'master-password'                          : ('1_master_password_1_create',),
    'local-key-setup'                          : ('2_local_key_1_setup',),
    'local_key_setup'                          : ('2_local_key_1_setup',),
    'onion-service-setup'                      : ('3_relay_setup',),
    'x448'                                     : ('6_public_key_0_exchange',
                                                  '6_public_key_1_exchange'),
    'psk'                                      : ('7_psk_1_overview',),
    'ttl-data-diode-(breadboard)'              : ('15_data_diode_building_1_breadboard',
                                                  '14_data_diode_building_1_breadboard'),
    'ttl-data-diode-(perfboard)'               : ('15_data_diode_building_2_perfboard',
                                                  '14_data_diode_building_2_perfboard'),
    'ttl-data-diode-(pcb)'                     : ('15_data_diode_building_3_pcb',
                                                  '14_data_diode_building_3_pcb'),
    'tfc_settings'                             : ('14_tfc_settings_1_transmitter_settings',
                                                  '12_tfc_settings_1_transmitter_settings'),
    'changing_contact_accoung'                 : ('11_profile_migration_2_change_address',
                                                  '8_profile_migration_2_change_address'),
    'confirmation-code'                        : ('15_security_design_14_data_diode_reliability',
                                                  '13_security_design_14_data_diode_reliability'),
    'declassifying_files'                      : ('12_data_transport_1_declassify',
                                                  '10_data_transport_2_declassify',
                                                  '10_data_passthrough_2_declassify'),
    '13_security_design_13_file_transmissions' : ('15_security_design_15_file_transmissions',),
    '12_file_transmissions'                    : ('15_security_design_15_file_transmissions',
                                                  '13_security_design_13_file_transmissions'),
    'update_log': tuple(Path(page).stem for page in wiki_page_filenames(WIKI_ARTICLES['Other']['Update log'])),
}

GITHUB_WIKI_PATH = '/maqp/tfc/wiki'

WIKI_TITLES = dict.fromkeys(WIKI_LINK_ALIASES['faq'], 'FAQ')
WIKI_TITLES.update(dict.fromkeys(WIKI_LINK_ALIASES['update_log'], 'Update Log'))
for legal_title, legal_filename in WIKI_ARTICLES['Legal'].items():
    WIKI_TITLES.update(dict.fromkeys((Path(page).stem for page in wiki_page_filenames(legal_filename)), legal_title))

PROJECT_LEGAL_ARTICLES = (TRANSMITTER_HELP_ARTICLES_ROOT / TRANSMITTER_HELP_LEGAL_PAGE,
                          TFC_LICENSE_PATH,
                          TFC_THIRD_PARTY_LICENSES_PATH)
WIKI_LICENSE_ARTICLE = TRANSMITTER_HELP_ARTICLES_ROOT / TRANSMITTER_HELP_WIKI_LICENSE_PAGE


class WikiLinks(HTMLParser):
    """Rewrite document links and confine embedded images to the offline wiki."""

    def __init__(self, root: Path, pages: dict[str, str]) -> None:
        """Use the article names and assets available in this bundle."""
        super().__init__(convert_charrefs=False)
        self._root            = root
        self._pages           = pages
        self.parts: list[str] = []

    def _wiki_url(self, address: str, *, image: bool) -> str:
        """Resolve a wiki URL against the flat article directory and bundled assets."""
        try:
            url = urlsplit(address)
        except ValueError:
            return ''

        path = unquote(url.path)
        if url.netloc.lower() == 'github.com' and path.rstrip('/') == GITHUB_WIKI_PATH:
            path = 'Home'
        elif url.netloc.lower() == 'github.com' and path.startswith(GITHUB_WIKI_PATH + '/'):
            path = path.removeprefix(GITHUB_WIKI_PATH + '/')
        elif url.scheme or url.netloc:
            if not image and url.scheme in ('http', 'https', 'mailto'):
                return address
            return ''

        page = Path(path.rstrip('/'))
        name = page.stem.lower()
        if not image and page.suffix.lower() in ('', '.md', '.html') and name in self._pages:
            html_path = quote(self._pages[name] + '.html')
            return urlunsplit(('', '', html_path, '', url.fragment))

        # The wiki is flat, but several source links still use parent-relative paths
        # from the old article directories.
        if not path:
            return address if not image else ''

        asset = path.lstrip('/')
        while asset.startswith(('../', './')):
            asset = asset.partition('/')[2]

        if asset.startswith(('images/', 'files/')):
            local_path = (self._root / asset).resolve()
            if local_path.is_relative_to(self._root) and local_path.is_file():
                return quote(asset)

        if image and asset.startswith('images/'):
            # Some existing links predate the renaming of the wiki image directories.
            name    = Path(asset).name.replace('15_alice_marks_addresss.png', '15_alice_marks_addresses.png')
            matches = list((self._root / 'images').rglob(escape_glob(name)))
            if len(matches) == 1 and matches[0].is_file() and matches[0].resolve().is_relative_to(self._root):
                return quote(matches[0].relative_to(self._root).as_posix())

        # Preserve explicitly followed web links to upstream pages missing locally.
        if not image and url.scheme in ('http', 'https'):
            return address
        return ''

    def _slider_image(self, attributes: dict[str, O[str]]) -> O[str]:
        """Draw a range input's value as a static slider for the rich-text viewer."""
        try:
            minimum = float(attributes.get('min') or '0')
            maximum = float(attributes.get('max') or '100')
            span    = maximum - minimum
            if not isfinite(span) or span <= 0:
                return None

            value_text = attributes.get('value')
            value      = float(value_text) if value_text else minimum + span / 2
        except ValueError:
            return None

        if not isfinite(value):
            return None

        value    = min(maximum, max(minimum, value))
        position = (value - minimum) / span
        thumb_x  = f'{8 + 144 * position:.2f}'

        relative_path = f'{WIKI_SLIDER_IMAGES}/{thumb_x}.svg'
        image         = self._root / relative_path
        if not image.resolve().is_relative_to(self._root.resolve()):
            return None

        if not image.is_file():
            image.parent.mkdir(parents=True, exist_ok=True)
            svg = (
                '<svg xmlns="http://www.w3.org/2000/svg" width="160" height="16" viewBox="0 0 160 16">'
                f'<path d="M8 8H152" stroke="{CONTROL_BORDER}" stroke-width="4" stroke-linecap="round"/>'
                f'<path d="M8 8H{thumb_x}" stroke="{ACCENT}" stroke-width="4" stroke-linecap="round"/>'
                f'<circle cx="{thumb_x}" cy="8" r="5" fill="{ACCENT}"/>'
                '</svg>'
            )
            with image.open('x', encoding='utf-8') as output:
                output.write(svg)

        return f'<img src="{relative_path}" alt="{value:g}" style="vertical-align:middle">'

    def handle_starttag(self,
                        tag   : str,
                        attrs : list[tuple[str, O[str]]],
                        ) -> None:
        """Preserve authored markup with links, images and sliders adapted for Help."""
        if tag == 'input':
            attributes = dict(attrs)
            if (attributes.get('type') or '').lower() == 'range':
                slider = self._slider_image(attributes)
                if slider is not None:
                    self.parts.append(slider)
                    return

        if tag not in ('a', 'img'):
            start = self.get_starttag_text()
            if start is not None:
                self.parts.append(start)
            return

        attributes = dict(attrs)
        url_attr   = 'src' if tag == 'img' else 'href'
        address    = attributes.pop(url_attr, None)
        if address:
            url = self._wiki_url(address, image=tag == 'img')
            if url:
                attributes[url_attr] = url

        if tag == 'img':
            # Keep image sizing and alt text. A missing or remote image has a text fallback.
            attributes = {key: attributes[key] for key in ('src', 'alt', 'title', 'width', 'height')
                          if key in attributes}
            if 'src' not in attributes:
                self.parts.append(escape(attributes.get('alt') or ''))
                return

        rendered_attrs = ''.join(f' {key}="{escape(value)}"' for key, value in attributes.items()
                                 if value is not None)
        self.parts.append(f'<{tag}{rendered_attrs}>')

    def handle_startendtag(self,
                           tag   : str,
                           attrs : list[tuple[str, O[str]]],
                           ) -> None:
        """Rewrite links and images even if the HTML uses XML-style closing."""
        self.handle_starttag(tag, attrs)

    def handle_endtag(self, tag: str) -> None:
        """Keep markup around the rewritten URLs."""
        self.parts.append(f'</{tag}>')

    def handle_data(self, data: str) -> None:
        """Keep text emitted by the Markdown renderer."""
        self.parts.append(data)

    def handle_entityref(self, name: str) -> None:
        """Keep named character entities emitted by the Markdown renderer."""
        self.parts.append(f'&{name};')

    def handle_charref(self, name: str) -> None:
        """Keep numeric character references emitted by the Markdown renderer."""
        self.parts.append(f'&#{name};')


def render_article(root     : Path,
                   markdown : MarkdownIt,
                   source   : Path,
                   pages    : dict[str, str],
                   ) -> None:
    """Write a styled HTML article with heading IDs and rewritten offline links."""
    env    : EnvType = {}
    tokens           = markdown.parse(source.read_text(encoding='utf-8'), env)

    anchors : set[str] = set()
    title              = ''
    for index, token in enumerate(tokens):
        if token.type != 'heading_open':
            continue

        heading = tokens[index + 1]
        label   = ''.join(part.content for part in heading.children or [] if part.type in ('text', 'code_inline'))
        if not title:
            title = label

        slug = re.sub(r'[^\w -]', '', label.lower()).replace(' ', '-')
        if slug:
            anchor = slug
            suffix = 1
            while anchor in anchors:
                anchor = f'{slug}-{suffix}'
                suffix += 1
            anchors.add(anchor)
            token.attrSet('id', anchor)

    links = WikiLinks(root, pages)
    links.feed(markdown.renderer.render(tokens, markdown.options, env))
    links.close()

    title = escape(WIKI_TITLES.get(source.stem, title or source.stem.replace('_', ' ').capitalize()))
    body  = ''.join(links.parts)
    html  = ('<!doctype html>\n<html lang="en">\n<head>\n<meta charset="utf-8">\n'
             f'<title>{title}</title>\n'
             '<meta name="viewport" content="width=device-width, initial-scale=1">\n'
             '<meta http-equiv="Content-Security-Policy" content="default-src \'none\'; '
             'style-src \'self\' \'unsafe-inline\'; img-src \'self\'; base-uri \'none\'; form-action \'none\'">\n'
             '<link rel="stylesheet" href="help.css">\n'
             '</head>\n<body><main>\n'
             f'{body}</main></body>\n</html>\n')
    with (root / source.with_suffix('.html').name).open('x', encoding='utf-8') as output:
        output.write(html)


def render_articles(root    : Path,
                    sources : list[Path],
                    pages   : dict[str, str],
                    ) -> None:
    """Write the article stylesheet and render the supplied Markdown sources in the bundle."""
    markdown = MarkdownIt('gfm-like2', {'linkify': False})
    with (root / 'help.css').open('xb') as css:
        css.write(Path(__file__).with_name('help.css').read_bytes())
    for source in sources:
        render_article(root, markdown, source, pages)


def render_legal_articles(root: Path) -> None:
    """Build the Legal pages for installations that ship without a wiki bundle."""
    sources = [*PROJECT_LEGAL_ARTICLES, WIKI_LICENSE_ARTICLE]
    pages   = {source.stem.lower(): source.stem for source in sources}
    render_articles(root, sources, pages)


def render_wiki(root: Path, *, transmitter: bool = False) -> None:
    """Build offline HTML and discard the source articles for Transmitter Help."""
    if transmitter:
        overview   = root / 'Help.md'
        legacy     = root / 'use_guide.md'
        use_legacy = not overview.is_file()
        if use_legacy and not legacy.is_file():
            raise ValueError('The wiki bundle is missing Help.md.')

        (root / 'Home.md').unlink(missing_ok=True)
        rewrite_wiki_links(root, add_extension=True)
        if use_legacy:
            legacy.rename(overview)

    sources = sorted(root.glob('*.md'))
    if transmitter:
        sources.extend(PROJECT_LEGAL_ARTICLES)
        license_filenames = wiki_page_filenames(WIKI_LICENSE_ARTICLE.name)
        if not any((root / filename).is_file() for filename in license_filenames):
            sources.append(WIKI_LICENSE_ARTICLE)

    names = {source.stem.lower(): source.stem for source in sources}
    if not transmitter and 'home' not in names:
        raise ValueError('The wiki bundle is missing Home.md.')

    aliases: dict[str, str] = {}
    for alias, candidates in WIKI_LINK_ALIASES.items():
        target = next((name for name in candidates if name in names), None)
        if target is not None:
            aliases[alias] = target
            aliases.update(dict.fromkeys(candidates, target))

    for page in dict.fromkeys(WIKI_REDIRECTS.values()):
        candidates = tuple(Path(filename).stem.lower() for filename in wiki_page_filenames(page))
        target     = next((name for name in candidates if name in names), None)
        if target is not None:
            aliases[Path(page).stem.lower()] = target
            aliases.update(dict.fromkeys(candidates, target))

    # Keep links from the old section number and the earlier chapter-only filenames.
    for source in sources:
        parts = source.stem.split('_', 3)
        if len(parts) == 4 and parts[0] in ('13', '15') and parts[1:3] == ['security', 'design']:
            chapter, _, heading = parts[3].partition('_')
            if chapter.isdecimal() and heading:
                aliases[f'13_security_design_{parts[3]}'] = source.stem
                aliases[f'{int(chapter) - 1}_{heading}']  = source.stem

    pages = {alias: names[target.lower()] for alias, target in aliases.items() if target.lower() in names}
    pages.update(names)

    render_articles(root, sources, pages)

    if transmitter:
        # Preserve downloadable attachments, including any Markdown in files/.
        for source in root.rglob('*.md'):
            if source.is_file() and not source.is_relative_to(root / 'files'):
                source.unlink()


if __name__ == '__main__':
    arguments = ArgumentParser(description='Render Markdown as offline wiki HTML.')
    arguments.add_argument('wiki', type=Path)
    mode = arguments.add_mutually_exclusive_group()
    mode.add_argument('--transmitter', action='store_true', help='Prepare the wiki and license pages for Transmitter Help.')
    mode.add_argument('--legal-only', action='store_true', help='Render the project legal articles into the given directory.')
    options = arguments.parse_args()
    if options.legal_only:
        render_legal_articles(options.wiki.resolve())
    else:
        render_wiki(options.wiki.resolve(), transmitter=options.transmitter)
