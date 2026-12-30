"""Test fingerprint sheets and their real PDF output.

Copyright (C) 2013-2027  Markus Ottela
Licensed under the GNU GPL v3 or later.
"""

import html
import os
import re
import tempfile
import unittest

from pathlib import Path
from typing import cast, ClassVar
from unittest.mock import patch

os.environ.setdefault('QT_QPA_PLATFORM', 'offscreen')

from PySide6.QtCore import QMarginsF
from PySide6.QtGui import QPageLayout, QPageSize, QPdfWriter, QTextDocument
from PySide6.QtWidgets import QApplication

from src.gui.common.fp_paper_printing import fingerprint_print_html, FingerprintPrintEntry, write_temporary_fingerprint_pdf


class TestFingerprintPaperPrinting(unittest.TestCase):
    """Check participant association before and after Qt renders the printable sheet."""

    app: ClassVar[QApplication]

    @classmethod
    def setUpClass(cls) -> None:
        """Keep the application alive for Qt fonts and PDF documents."""
        cls.app = cast(QApplication, QApplication.instance() or QApplication([]))

    def setUp(self) -> None:
        """Use three distinct identities and keep generated files in an owned directory."""
        self.entries = [FingerprintPrintEntry('Alice role', 'alice-address', '11111 11111\nAAAAA AAAAA'),
                        FingerprintPrintEntry('Bob role', 'bobby-address', '22222 22222\nBBBBB BBBBB'),
                        FingerprintPrintEntry('Charlie role', 'chaz-address', '33333 33333\nCCCCC CCCCC')]
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.directory = directory.name

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                           Styling / presentation                          │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_rows_keep_each_role_address_and_fingerprint_together(self) -> None:
        """A later participant must never inherit an earlier participant's printed identity."""
        rendered = fingerprint_print_html(self.entries)
        rows = [(match.group('fold'), match.group('body')) for match in
                re.finditer(r'<td class="fingerprintcell(?P<fold>[^"]*)"[^>]*>(?P<body>.*?)</td>',
                            rendered, re.DOTALL)]
        self.assertEqual(len(rows), 3)
        self.assertEqual([fold for fold, _ in rows], ['', ' foldcell', ' foldcell'])
        for index, (_, row) in enumerate(rows):
            with self.subTest(participant=index):
                entry = self.entries[index]
                self.assertIn(f'<p class="address">{entry.address[:5]}</p>', row)
                self.assertIn(f'<p class="role">{entry.role}</p>', row)
                self.assertIn(entry.fingerprint.replace('\n', '<br>'), row)
                for other in self.entries:
                    if other != entry:
                        self.assertNotIn(other.role, row)
                        self.assertNotIn(other.fingerprint.split('\n')[0], row)
        self.assertIn('Cut along the outer line, then fold along the dashed line.', rendered)
        self.assertIn('border-top: 1px dashed', rendered)

    def test_untrusted_values_are_escaped_and_truncation_precedes_escaping(self) -> None:
        """The five-character account limit counts raw characters, while fingerprint line breaks remain visible."""
        entry = FingerprintPrintEntry('<b>role & "identity"</b>', '<&"xy-more', '<script>key & "value"</script>\nsecond')
        rendered = fingerprint_print_html([entry])
        self.assertIn(f'<p class="address">{html.escape(entry.address[:5])}</p>', rendered)
        self.assertIn(f'<p class="role">{html.escape(entry.role)}</p>', rendered)
        self.assertIn(html.escape(entry.fingerprint).replace('\n', '<br>'), rendered)
        self.assertNotIn('<script>', rendered)
        self.assertNotIn('<b>', rendered)
        document = QTextDocument()
        document.setHtml(rendered)
        text = document.toPlainText()
        self.assertIn(entry.address[:5], text)
        self.assertIn(entry.role, text)
        self.assertIn(entry.fingerprint, text)

    def test_full_and_blank_addresses_are_preserved_when_truncation_is_disabled(self) -> None:
        """Relay sheets can print complete account text or leave handwriting space blank."""
        entries = [self.entries[0], FingerprintPrintEntry('Relay', '', 'DDDDD DDDDD')]
        rendered = fingerprint_print_html(entries, truncate_addresses=False)
        self.assertIn('<p class="address">alice-address</p>', rendered)
        self.assertIn('<p class="address"></p><p class="role">Relay</p>', rendered)

    def test_empty_sheet_has_instructions_without_inventing_a_participant(self) -> None:
        """No entries produce no participant rows or placeholder identity."""
        rendered = fingerprint_print_html([])
        self.assertIn('Cut along the outer line', rendered)
        self.assertNotIn('<td class="fingerprintcell', rendered)

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                             Backend connection                            │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_real_pdf_keeps_participant_order_and_a4_margins(self) -> None:
        """Print the real document and inspect its text, output file, and writer configuration."""
        for truncate in (True, False):
            with self.subTest(truncate=truncate):
                writers = []
                document = QTextDocument()
                original_reserve = tempfile.NamedTemporaryFile

                def create_writer(pdf_path: str) -> QPdfWriter:
                    """Retain the real writer long enough to check page configuration."""
                    writer = QPdfWriter(pdf_path)
                    writers.append(writer)
                    return writer

                with patch('src.gui.common.fp_paper_printing.tempfile.NamedTemporaryFile',
                           side_effect=original_reserve) as reserve, \
                        patch('src.gui.common.fp_paper_printing.QPdfWriter', side_effect=create_writer) as factory, \
                        patch('src.gui.common.fp_paper_printing.QTextDocument', return_value=document):
                    path = write_temporary_fingerprint_pdf(self.entries,
                                                           directory=self.directory,
                                                           truncate_addresses=truncate)
                reserve.assert_called_once_with(prefix='tfc-fingerprints-', suffix='.pdf', dir=self.directory, delete=False)
                factory.assert_called_once_with(path)
                self.assertEqual(Path(path).parent, Path(self.directory))
                layout = writers[0].pageLayout()
                self.assertEqual(layout.pageSize().id(), QPageSize.PageSizeId.A4)
                self.assertEqual(layout.margins(QPageLayout.Unit.Millimeter), QMarginsF(18, 18, 18, 18))
                pdf = Path(path).read_bytes()
                self.assertTrue(pdf.startswith(b'%PDF-'))
                self.assertTrue(pdf.rstrip().endswith(b'%%EOF'))
                text = document.toPlainText()
                self.assertLess(text.index('Alice role'), text.index('Bob role'))
                self.assertLess(text.index('Bob role'), text.index('Charlie role'))
                for index, entry in enumerate(self.entries):
                    address = entry.address[:5] if truncate else entry.address
                    end = text.index(self.entries[index + 1].address[:5] if truncate else
                                     self.entries[index + 1].address) if index < 2 else len(text)
                    row = text[text.index(address):end]
                    self.assertIn(entry.role, row)
                    self.assertIn(entry.fingerprint.split('\n')[0], row)
                    self.assertIn(entry.fingerprint.split('\n')[1], row)
                    for other in self.entries:
                        if other != entry:
                            self.assertNotIn(other.role, row)
                if truncate:
                    self.assertNotIn('alice-address', text)

    def test_file_creation_error_reaches_the_callers_warning_handler(self) -> None:
        """An unavailable temporary directory cannot be reported as a successfully written PDF."""
        with patch('src.gui.common.fp_paper_printing.tempfile.NamedTemporaryFile',
                   side_effect=OSError('no space')):
            with self.assertRaisesRegex(OSError, 'no space'):
                write_temporary_fingerprint_pdf(self.entries)

    def test_rendering_failure_removes_incomplete_pdf(self) -> None:
        """Remove the reserved PDF and raise any error that occurs after file creation."""
        with patch('src.gui.common.fp_paper_printing.QTextDocument', side_effect=RuntimeError('render failed')):
            with self.assertRaisesRegex(RuntimeError, 'render failed'):
                write_temporary_fingerprint_pdf(self.entries, directory=self.directory)
        self.assertEqual(list(Path(self.directory).iterdir()), [])


if __name__ == '__main__':
    unittest.main()
