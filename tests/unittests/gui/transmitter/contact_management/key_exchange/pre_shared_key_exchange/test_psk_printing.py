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

import os
import subprocess
import tempfile
import unittest

from collections.abc import Callable
from pathlib import Path
from shutil import which
from typing import cast
from unittest.mock import Mock, patch

os.environ.setdefault('QT_QPA_PLATFORM', 'offscreen')

from PySide6.QtCore import QCoreApplication
from PySide6.QtGui import QPainter, QTextDocument
from PySide6.QtWidgets import QApplication

from src.gui.transmitter.contact_management.key_exchange.pre_shared_key_exchange import psk_printing


class TestPSKPrinting(unittest.TestCase):
    """Check printable identity bindings, real PDF rendering and temporary-file cleanup."""

    @classmethod
    def setUpClass(cls) -> None:
        """Retain the GUI application required by real text/PDF rendering."""
        cls.app = QApplication.instance() or QApplication([])

    def setUp(self) -> None:
        """Prepare a private destination for temporary PDF tests."""
        self.directory = tempfile.TemporaryDirectory()
        self.addCleanup(self.directory.cleanup)
        self.path = Path(self.directory.name)

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                           Styling / presentation                          │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_sheet_retains_group_order_and_escapes_both_identity_labels(self) -> None:
        """The printable key groups and directional account caption must not be swapped or interpreted as HTML."""
        rendered = psk_printing.psk_print_html('ABCDE12345FGHIJ', ' <a>&x source address', ' >b<&y contact address')
        self.assertIn('PSK from &lt;a&gt;&amp;x to &gt;b&lt;&amp;y', rendered)
        self.assertIn('<div class="psk-label">AA</div><div class="psk-group">ABCDE</div>', rendered)
        self.assertIn('<div class="psk-label">AB</div><div class="psk-group">12345</div>', rendered)
        self.assertIn('<div class="psk-label">AC</div><div class="psk-group">FGHIJ</div>', rendered)
        self.assertEqual(rendered.count('class="psk-cell empty-cell"'), 2)
        self.assertIn('Recipient must destroy this printout immediately after PSK import.', rendered)
        self.assertIn('Do not carry the password with you', rendered)
        escaped = psk_printing.psk_print_html('<&>"x', 'Alice', 'Bob')
        self.assertIn('&lt;&amp;&gt;&quot;x', escaped)

    def test_four_row_reading_groups_have_no_trailing_gap_or_dropped_tail(self) -> None:
        """A gap separates four-row blocks only when another row follows, with five columns even for a short final group."""
        for count, gaps, empty in ((0, 0, 0), (100, 0, 0), (103, 1, 4), (125, 1, 0)):
            with self.subTest(characters=count):
                rendered = psk_printing.psk_print_html('A' * count, 'Alice', 'Bob')
                self.assertEqual(rendered.count('class="psk-row-gap"'), gaps)
                self.assertEqual(rendered.count('class="psk-cell empty-cell"'), empty)
                if count == 103:
                    self.assertIn('<div class="psk-label">AU</div><div class="psk-group">AAA</div>', rendered)
                elif count == 125:
                    self.assertIn('<div class="psk-label">AY</div><div class="psk-group">AAAAA</div>', rendered)

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                            Backend connection                             │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_real_pdf_contains_key_groups_and_correct_directional_addresses(self) -> None:
        """Actual A4 PDF output contains the encrypted key and its source/recipient caption before cleanup registration."""
        application = Mock(spec=QCoreApplication)
        printed_text: list[str] = []
        draw_contents = cast(Callable[[QTextDocument, QPainter], None], QTextDocument.drawContents)

        def record_printed_text(document: QTextDocument, painter: QPainter) -> None:
            """Record the actual document contents while drawing the real PDF."""
            printed_text.append(document.toPlainText())
            draw_contents(document, painter)

        with patch.object(psk_printing, '_temporary_pdf_dir', return_value=str(self.path)), \
                patch.object(psk_printing.QCoreApplication, 'instance', return_value=application), \
                patch.object(QTextDocument, 'drawContents', new=record_printed_text):
            result = psk_printing.write_temporary_psk_pdf('ABCDE12345FGHIJ', 'Alice full address', 'Bobby full address')
        pdf_path = Path(result)
        self.assertEqual(pdf_path.parent, self.path)
        self.assertTrue(pdf_path.read_bytes().startswith(b'%PDF-'))
        self.assertEqual(len(printed_text), 1)
        text = printed_text[0]
        self.assertIn('ABCDE', text)
        self.assertIn('12345', text)
        self.assertIn('FGHIJ', text)
        self.assertIn('PSK from Alice to Bobby', text)
        self.assertNotIn('PSK from Bobby to Alice', text)
        extractor = which('pdftotext')
        if extractor is not None:
            extracted = subprocess.run([extractor, result, '-'], check=True, capture_output=True, text=True).stdout
            self.assertIn('PSK from Alice to Bobby', extracted)
            self.assertIn('ABCDE', extracted)
        application.aboutToQuit.connect.assert_called_once()
        application.aboutToQuit.connect.call_args.args[0]()
        self.assertFalse(pdf_path.exists())

    def test_render_failure_removes_temporary_file_and_preserves_error(self) -> None:
        """A failed render leaves neither a sensitive temporary artifact nor an exit-cleanup callback for fake output."""
        for error in (OSError('fixture disk failed'), RuntimeError('fixture renderer failed')):
            with self.subTest(error=error):
                with patch.object(psk_printing, '_temporary_pdf_dir', return_value=str(self.path)), \
                        patch.object(psk_printing, '_render_psk_pdf', side_effect=error), \
                        patch.object(psk_printing, '_register_temporary_pdf_cleanup') as register:
                    with self.assertRaises(type(error)) as raised:
                        psk_printing.write_temporary_psk_pdf('ABCDE', 'Alice', 'Bob')
                self.assertIs(raised.exception, error)
                self.assertEqual(list(self.path.iterdir()), [])
                register.assert_not_called()

    def test_document_draw_failure_ends_painter_and_reaches_export_cleanup(self) -> None:
        """Even an interrupted real painter must end before its temporary output is deleted."""
        with patch.object(psk_printing, '_temporary_pdf_dir', return_value=str(self.path)), \
                patch.object(psk_printing.QTextDocument, 'drawContents', side_effect=RuntimeError('fixture drawing failed')):
            with self.assertRaisesRegex(RuntimeError, 'fixture drawing failed'):
                psk_printing.write_temporary_psk_pdf('ABCDE', 'Alice', 'Bob')
        self.assertEqual(list(self.path.iterdir()), [])

    def test_ram_directory_prefers_shm_then_runtime_and_refuses_disk_fallback(self) -> None:
        """Unavailable or unwritable RAM candidates cannot silently send printable key material to ordinary disk."""
        for runtime, available, expected in ((str(self.path), '/dev/shm', '/dev/shm'),
                                              (str(self.path), str(self.path), str(self.path)),
                                              ('', None, None), (str(self.path), None, None)):
            with self.subTest(runtime=runtime, available=available):
                with patch.dict(os.environ, {'XDG_RUNTIME_DIR': runtime}), \
                        patch.object(psk_printing.Path, 'is_dir', return_value=True), \
                        patch.object(psk_printing.os, 'access', side_effect=lambda candidate, _mode: str(candidate) == available):
                    if expected is None:
                        with self.assertRaisesRegex(RuntimeError, 'No writable ram-disk'):
                            psk_printing._temporary_pdf_dir()
                    else:
                        self.assertEqual(psk_printing._temporary_pdf_dir(), expected)
        with patch.dict(os.environ, {'XDG_RUNTIME_DIR': ''}), \
                patch.object(psk_printing.Path, 'is_dir', return_value=False):
            with self.assertRaisesRegex(RuntimeError, 'No writable ram-disk'):
                psk_printing._temporary_pdf_dir()

    def test_removal_is_best_effort_for_already_missing_or_inaccessible_file(self) -> None:
        """Cleanup tolerates prior deletion and operating-system removal failure without inventing another output file."""
        psk_printing._remove_temporary_pdf(str(self.path / 'missing.pdf'))
        with patch.object(psk_printing.Path, 'unlink', side_effect=OSError('fixture removal denied')):
            psk_printing._remove_temporary_pdf(str(self.path / 'fixture.pdf'))
        self.assertEqual(list(self.path.iterdir()), [])
