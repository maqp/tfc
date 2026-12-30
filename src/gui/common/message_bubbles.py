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

import html

from datetime import datetime
from typing import Optional as O
from urllib.parse import quote, unquote

from src.gui.common.theme.colors import CARD_INPUT, TEXT_MUTED


CHAT_BUBBLE_LANE_WIDTH = 82
CHAT_BUBBLE_RADIUS     = 14

CHAT_BUBBLE_HORIZONTAL_PADDING = 10
CHAT_BUBBLE_VERTICAL_PADDING   = 8

WHISPER_BUBBLE_BORDER_WIDTH = 2
WHISPER_BUBBLE_DASH_LENGTH  = 9
WHISPER_BUBBLE_DASH_GAP     = 3

TIMESTAMP_TOOLTIP_LINK_PREFIX = 'tfc-timestamp:'
MESSAGE_MENU_ANCHOR_PREFIX    = 'tfc-message-menu:'
MESSAGE_FORWARD_ANCHOR_PREFIX = 'tfc-message-forward:'
MESSAGE_REVISIONS_LINK_PREFIX = 'tfc-message-revisions:'
MESSAGE_EXPIRY_LINK_PREFIX    = 'tfc-message-expiry:'


# ┌───────────────────────────────────────────────────────────────────────────┐
# │                           Styling / presentation                          │
# └───────────────────────────────────────────────────────────────────────────┘

def timestamp_tooltip_html(display_html : str,
                           timestamp    : datetime,
                           text_color   : str,
                           ) -> str:
    """Link a compact timestamp to its full date and time."""
    full_timestamp    = timestamp.strftime('%Y-%m-%d %H:%M:%S')
    encoded_timestamp = quote(full_timestamp, safe='')
    tooltip_href      = f'{TIMESTAMP_TOOLTIP_LINK_PREFIX}{encoded_timestamp}'

    return (
        f'<a href="{tooltip_href}" '
        f'style="color:{text_color}; text-decoration:none;">'
        f'{display_html}'
        '</a>'
    )


def timestamp_tooltip_text(anchor: str) -> str:
    """Read the full timestamp from an internal tooltip link."""
    if not anchor.startswith(TIMESTAMP_TOOLTIP_LINK_PREFIX):
        return ''

    return unquote(anchor[len(TIMESTAMP_TOOLTIP_LINK_PREFIX):])


# ┌───────────────────────────────────────────────────────────────────────────┐
# │                             Bubble Components                             │
# └───────────────────────────────────────────────────────────────────────────┘

def progress_line_html(percent      : float,
                       accent_color : str,
                       track_color  : str = CARD_INPUT,
                       ) -> str:
    """Create a compact progress bar for a file transfer."""
    # Bound the progress bar to its complete range.
    filled_percent = max(0, min(100, round(percent * 100)))
    empty_percent  = 100 - filled_percent

    # Create the filled and empty sections of the progress track.
    cells = ''
    if filled_percent:
        cells += (f'<td width="{filled_percent}%" height="5" '
                  f'bgcolor="{accent_color}"></td>')
    if empty_percent:
        cells += (f'<td width="{empty_percent}%" height="5" '
                  f'bgcolor="{track_color}"></td>')

    return (
        f'<table width="100%" cellspacing="0" cellpadding="0" '
        f'bgcolor="{track_color}" '
        'style="margin-top:7px;"><tr>'
        f'{cells}'
        '</tr></table>'
    )


def file_bubble_content_html(*,
                             file_name      : str,
                             file_size      : str,
                             text_color     : str,
                             metadata_color : str = TEXT_MUTED,
                             link_href      : str = '',
                             footer_html    : str = '',
                             ) -> str:
    """Create file metadata with an optional footer."""
    # Escape file metadata before inserting it into the rich-text document.
    file_name_html = html.escape(file_name)
    file_size_html = html.escape(file_size)

    # Link the icon and filename when the transcript can open the file.
    file_icon_html = '📄'
    if link_href:
        file_icon_html = _file_link_html(file_icon_html, link_href, text_color)
        file_name_html = _file_link_html(file_name_html, link_href, text_color)

    file_size_metadata = ''
    if file_size_html:
        file_size_metadata = (
            f'<div style="color:{metadata_color}; margin-top:2px;">'
            f'{file_size_html}</div>'
        )

    table_width = ''
    footer_row  = ''
    if footer_html:
        # Span both columns so the footer follows the width of the file metadata.
        table_width = ' width="100%"'
        footer_row  = f'<tr><td colspan="2">{footer_html}</td></tr>'

    return (
        f'<table{table_width} cellspacing="0" cellpadding="0"><tr>'
        f'<td valign="middle" style="font-size:24pt; '
        f'padding-right:10px;">{file_icon_html}</td>'
        '<td valign="middle">'
        f'<div style="font-weight:700;">{file_name_html}</div>'
        f'{file_size_metadata}'
        f'</td></tr>{footer_row}</table>'
    )


def _file_link_html(content_html : str,
                    link_href    : str,
                    text_color   : str,
                    ) -> str:
    """Wrap rendered file content in a link with an escaped target."""
    escaped_href = html.escape(link_href)
    link_style   = f'color:{text_color}; text-decoration:none;'

    return (
        f'<a href="{escaped_href}" style="{link_style}">'
        f'{content_html}</a>'
    )


# ┌───────────────────────────────────────────────────────────────────────────┐
# │                              Message Bubbles                              │
# └───────────────────────────────────────────────────────────────────────────┘

def message_revisions_link(message_id : bytes,
                           timestamp  : datetime,
                           sender     : str,
                           outgoing   : bool,
                           ) -> str:
    """Identify one displayed author's message when opening its revisions."""
    return (f'{MESSAGE_REVISIONS_LINK_PREFIX}{message_id.hex()}:{int(outgoing)}:'
            f'{timestamp.isoformat()}:{quote(sender, safe="")}')


def message_bubble_html(*,
                        content_html    : str,
                        timestamp_html  : str,
                        outgoing        : bool,
                        background      : str,
                        text_color      : str,
                        header_html     : str    = '',
                        header_color    : str    = TEXT_MUTED,
                        trailing_html   : str    = '',
                        timestamp_color : str    = TEXT_MUTED,
                        timestamp_align : str    = 'right',
                        whisper         : bool   = False,
                        delete_at       : int    = 0,
                        sent_actions    : bool   = False,
                        message_id      : bytes  = b'',
                        revisions_link  : str    = '',
                        forward_text    : O[str] = None,
                        ) -> str:
    """
    Create one left- or right-aligned transcript bubble.

    Values ending in `_html` contain escaped text or intentional markup. This
    keeps untrusted message text from changing the transcript structure.
    """
    # The zero-width dashed border carries the custom painter's outline color.
    whisper_border = f' border:0 dashed {text_color};' if whisper else ''
    header = ''
    if header_html:
        header = (f'<div style="color:{header_color}; font-weight:700; '
                  f'margin-bottom:3px;">{header_html}</div>')

    if revisions_link:
        edited_link = (f'<a href="{html.escape(revisions_link)}" '
                       f'style="color:{timestamp_color}; text-decoration:none;">Edited</a>')
        timestamp_html = f'{edited_link} &middot; {timestamp_html}'

    # Keep menu metadata inside its own bubble, separate from escaped message text.
    if delete_at or sent_actions:
        menu_anchor  = f'{MESSAGE_MENU_ANCHOR_PREFIX}{delete_at}:{int(sent_actions)}:{message_id.hex()}'
        content_html = f'<a name="{menu_anchor}"></a>{content_html}'
    if sent_actions and forward_text is not None:
        forward_anchor = MESSAGE_FORWARD_ANCHOR_PREFIX + quote(forward_text, safe='')
        content_html   = f'<a name="{forward_anchor}"></a>{content_html}'

    bubble = _message_bubble_table_html(background, text_color, timestamp_color, timestamp_align,
                                        whisper_border, header, content_html, timestamp_html)
    spacer_width = 100 - CHAT_BUBBLE_LANE_WIDTH
    if outgoing:
        bubble = _bubble_with_control_html(bubble, trailing_html)
        row    = (f'<td width="{spacer_width}%"></td>'
                  f'<td width="{CHAT_BUBBLE_LANE_WIDTH}%" align="right">{bubble}</td>')
    else:
        row = (f'<td width="{CHAT_BUBBLE_LANE_WIDTH}%" align="left">{bubble}</td>'
               f'<td width="{spacer_width}%"></td>')

    return ('<table width="100%" cellspacing="0" cellpadding="0" '
            f'style="margin:3px 0;"><tr>{row}</tr></table>')


def _message_bubble_table_html(background      : str,
                               text_color      : str,
                               timestamp_color : str,
                               timestamp_align : str,
                               whisper_border  : str,
                               header_html     : str,
                               content_html    : str,
                               timestamp_html  : str,
                               ) -> str:
    """Create the rich-text table that paints a message bubble."""
    timestamp_row = ''
    if timestamp_html:
        timestamp_row = (f'<div align="{timestamp_align}" style="color:{timestamp_color}; '
                         f'font-size:8pt; margin-top:4px;">{timestamp_html}</div>')

    return (
        '<table cellspacing="0" cellpadding="0" '
        f'style="background-color:{background};{whisper_border} '
        f'border-radius:{CHAT_BUBBLE_RADIUS}px;">'
        '<tr><td '
        f'bgcolor="{background}" '
        f'style="padding:{CHAT_BUBBLE_VERTICAL_PADDING}px '
        f'{CHAT_BUBBLE_HORIZONTAL_PADDING}px; color:{text_color}; '
        f'border-radius:{CHAT_BUBBLE_RADIUS}px;">'
        '<table cellspacing="0" cellpadding="0"><tr><td>'
        f'{header_html}'
        f'<div style="color:{text_color};">{content_html}</div>'
        f'{timestamp_row}'
        '</td>'
        '</tr></table>'
        '</td></tr></table>'
    )


def _bubble_with_control_html(bubble_html: str, trailing_html: str) -> str:
    """Place an outgoing-message control beside its bubble."""
    if not trailing_html:
        return bubble_html

    return (
        '<table cellspacing="0" cellpadding="0"><tr>'
        f'<td valign="middle">{bubble_html}</td>'
        '<td valign="middle" '
        'style="padding:6px 0 6px 8px; background:transparent;">'
        f'{trailing_html}'
        '</td>'
        '</tr></table>'
    )
