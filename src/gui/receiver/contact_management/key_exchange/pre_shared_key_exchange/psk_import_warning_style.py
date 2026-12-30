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

from src.gui.common.theme.colors import ACCENT_HIGHLIGHT, BG_INSET, TEXT_CAUTION, TEXT_HEADER, TEXT_NORMAL, WHITE
from src.gui.common.theme.fonts import ATKINSON_MONO_HTML


# ┌───────────────────────────────────────────────────────────────────────────┐
# │                           Styling / presentation                          │
# └───────────────────────────────────────────────────────────────────────────┘

def psk_import_warning_document_style() -> str:
    """Return the QTextDocument CSS for the contact PSK import warning."""
    return f'''
        body {{
            color: {TEXT_NORMAL};
            font-family: "Inter", "Noto Sans", "DejaVu Sans", sans-serif;
            font-size: 14px;
            line-height: 1.35;
        }}
        h1 {{
            color: {TEXT_CAUTION};
            font-size: 24px;
            font-weight: 800;
            margin-bottom: 8px;
        }}
        h2 {{
            color: {ACCENT_HIGHLIGHT};
            font-size: 18px;
            font-weight: 750;
            margin-top: 18px;
            margin-bottom: 8px;
        }}
        p {{
            margin-top: 8px;
            margin-bottom: 16px;
        }}
        strong {{
            color: {WHITE};
            font-weight: 800;
        }}
        em {{
            color: {TEXT_HEADER};
        }}
        blockquote {{
            color: {TEXT_CAUTION};
            margin-left: 0;
            padding-left: 12px;
            border-left: 4px solid {TEXT_CAUTION};
        }}
        code {{
            background: {BG_INSET};
            color: {WHITE};
            font-family: {ATKINSON_MONO_HTML};
            padding: 2px 4px;
        }}
        ul, ol {{
            margin-top: 6px;
            margin-bottom: 16px;
        }}
        li {{
            margin-bottom: 4px;
        }}
    '''
