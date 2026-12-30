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
import time

from datetime import datetime

from src.common.statics import ASCIIArt, ProgramLiterals, VT100


LOGO_COLOR = '\033[35m'
LOGO_BLOCK = '█'


def clear_screen(delay: float = 0.0) -> None:
    """Clear the terminal window."""
    time.sleep(delay)
    sys.stdout.write(  VT100.CLEAR_ENTIRE_SCREEN
                     + VT100.CURSOR_LEFT_UP_CORNER)
    sys.stdout.flush()


def print_terminal_banner() -> None:
    """Print the TFC terminal startup banner with the current copyright year."""
    clear_screen()

    logo_lines          = ASCIIArt.LOGO.strip('\n').splitlines()
    rendered_logo_lines = [f'{LOGO_COLOR}{line.replace("*", LOGO_BLOCK)}{VT100.NORMAL_TEXT}' if '*' in line else line
                           for line in logo_lines]

    info_lines = [ProgramLiterals.FULL_NAME,
                  f'v{ProgramLiterals.VERSION}',
                  f'Copyright © {ProgramLiterals.START_YEAR}-{datetime.now().year} {ProgramLiterals.AUTHOR}']

    content_width = max(len(line) for line in logo_lines + info_lines)
    separator     = '-' * content_width
    banner_lines  = ['']
    banner_lines += rendered_logo_lines
    banner_lines += ['', separator]
    banner_lines += [line.center(content_width) for line in info_lines]
    banner_lines += [separator, '']

    print('\n'.join(banner_lines))
