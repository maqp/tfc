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

import unittest

from datetime import datetime
from io import StringIO
from unittest.mock import patch

from src.common.statics import ASCIIArt, ProgramLiterals, VT100
from src.gui.cli import clear_screen, print_terminal_banner


class TestTerminalPresentation(unittest.TestCase):
    """Verify terminal output while isolating delays."""

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                         Terminal presentation                            │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_banner_preserves_logo_layout_and_current_program_identity(self) -> None:
        """Clear once and print the actual program name, version and copyright below the logo."""
        output = StringIO()
        with patch('src.gui.cli.sys.stdout', output), patch('src.gui.cli.time.sleep') as sleep, \
                patch('src.gui.cli.datetime') as clock:
            clock.now.return_value = datetime(2031, 1, 2)
            print_terminal_banner()
        sleep.assert_called_once_with(0.0)
        text = output.getvalue()
        self.assertTrue(text.startswith(VT100.CLEAR_ENTIRE_SCREEN + VT100.CURSOR_LEFT_UP_CORNER))
        plain_text = text.replace('\033[35m', '').replace(VT100.NORMAL_TEXT, '')
        self.assertIn(ASCIIArt.LOGO.strip('\n').replace('*', '█'), plain_text)
        lines = plain_text.splitlines()
        name = ProgramLiterals.FULL_NAME
        version = f'v{ProgramLiterals.VERSION}'
        copyright_line = f'Copyright © {ProgramLiterals.START_YEAR}-2031 {ProgramLiterals.AUTHOR}'
        self.assertEqual([line.strip() for line in lines if name in line or version in line or copyright_line in line],
                         [name, version, copyright_line])
        width = max(len(line) for line in ASCIIArt.LOGO.strip('\n').splitlines() + [name, version, copyright_line])
        self.assertEqual(text.count('-' * width), 2)
        self.assertIn(name.center(width), text)
        self.assertIn(version.center(width), text)
        self.assertTrue(text.endswith('\n\n'))

    def test_clear_screen_waits_then_writes_and_flushes_exact_control_sequence(self) -> None:
        """Honor the requested delay and immediately flush the screen/cursor reset."""
        with patch('src.gui.cli.time.sleep') as sleep, patch('src.gui.cli.sys.stdout') as output:
            clear_screen(0.25)
        sleep.assert_called_once_with(0.25)
        output.write.assert_called_once_with(VT100.CLEAR_ENTIRE_SCREEN + VT100.CURSOR_LEFT_UP_CORNER)
        output.flush.assert_called_once_with()


if __name__ == '__main__':
    unittest.main()
