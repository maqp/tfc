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

---

Build printable fingerprint sheets and write them to temporary A4 PDF files.
"""

import html
import tempfile

from dataclasses import dataclass
from pathlib import Path
from typing import Optional as O

from PySide6.QtCore import QMarginsF
from PySide6.QtGui import QPageLayout, QPageSize, QPdfWriter, QTextDocument

from src.gui.common.theme.colors import PRINT_TEXT


PDF_MARGIN_MM = 18

PRINTED_ACCOUNT_LENGTH = 5


# ┌───────────────────────────────────────────────────────────────────────────┐
# │                           Styling / presentation                          │
# └───────────────────────────────────────────────────────────────────────────┘

@dataclass(frozen=True, slots=True)
class FingerprintPrintEntry:
    """Text printed for one participant on the folded fingerprint sheet."""
    role        : str
    address     : str
    fingerprint : str


def fingerprint_print_html(entries            : list[FingerprintPrintEntry],
                           *,
                           truncate_addresses : bool = True,
                           ) -> str:
    """Build the printable fingerprint sheet HTML."""
    # Create one table row for each side of the folded fingerprint sheet.
    fingerprint_rows = []
    for index, entry in enumerate(entries):
        fingerprint_rows.append(
            _fingerprint_row_html(entry,
                                  fold_line        = index > 0,
                                  truncate_address = truncate_addresses))

    rows_html = '\n'.join(fingerprint_rows)

    return f"""<!doctype html>
<html>
<head>
<meta charset="utf-8">
<style>
body {{ font-family: sans-serif; color: {PRINT_TEXT}; }}
.instructions {{
    font-size: 12pt;
    font-weight: 700;
    margin: 0 0 16pt 0;
    text-align: center;
}}
.cutbox {{
    border: 1px solid {PRINT_TEXT};
    border-collapse: collapse;
    page-break-inside: avoid;
    width: 439pt;
}}
.fingerprintcell {{
    border: 0;
    height: 176pt;
    padding: 17pt 23pt;
    text-align: center;
    vertical-align: middle;
    width: 439pt;
}}
.foldcell {{ border-top: 1px dashed {PRINT_TEXT}; }}
.address {{ font-family: monospace; font-size: 12pt; margin: 0 0 10pt 0; }}
.role {{ font-size: 15pt; font-weight: 700; margin: 0 0 14pt 0; }}
.fingerprint {{ font-family: monospace; font-size: 13pt; line-height: 1.45; margin: 0; }}
</style>
</head>
<body>
<p align="center" class="instructions">Cut along the outer line, then fold along the dashed line.<br><br></p>
<table border="0" cellpadding="0" cellspacing="0" width="100%">
<tr>
<td align="center">
<table cellpadding="0" cellspacing="0" class="cutbox" width="439">
{rows_html}
</table>
</td>
</tr>
</table>
</body>
</html>"""


def _fingerprint_row_html(entry            : FingerprintPrintEntry,
                          *,
                          fold_line        : bool,
                          truncate_address : bool,
                          ) -> str:
    """Build one participant row for the folded fingerprint sheet."""
    address    = (entry.address[:PRINTED_ACCOUNT_LENGTH] if truncate_address else entry.address)
    fold_class = ' foldcell' if fold_line else ''

    # Escape the address and role before inserting them into the HTML template.
    address_html = html.escape(address)
    role_html    = html.escape(entry.role)

    # Escape the fingerprint while preserving its printed row breaks.
    fingerprint_html = html.escape(entry.fingerprint).replace('\n', '<br>')

    return (
        '<tr>'
        f'<td class="fingerprintcell{fold_class}" height="176" width="439">'
        f'<p class="address">{address_html}</p>'
        f'<p class="role">{role_html}</p>'
        f'<p class="fingerprint">{fingerprint_html}</p>'
        '</td>'
        '</tr>'
    )


# ┌───────────────────────────────────────────────────────────────────────────┐
# │                             Backend connection                            │
# └───────────────────────────────────────────────────────────────────────────┘

def write_temporary_fingerprint_pdf(entries            : list[FingerprintPrintEntry],
                                    *,
                                    directory          : O[str] = None,
                                    truncate_addresses : bool   = True,
                                    ) -> str:
    """Write a temporary A4 PDF, removing incomplete output on failure.

    The caller owns the returned file and must remove it after use. An explicit
    directory is used without falling back to the system temporary directory.
    """
    # Reserve a file that remains available to the system PDF viewer.
    with tempfile.NamedTemporaryFile(prefix = 'tfc-fingerprints-',
                                     suffix = '.pdf',
                                     dir    = directory,
                                     delete = False) as pdf_file:
        pdf_path = pdf_file.name

    completed = False
    try:
        # Configure an A4 page with equal margins on all four sides.
        page_margins = QMarginsF(PDF_MARGIN_MM, PDF_MARGIN_MM,
                                 PDF_MARGIN_MM, PDF_MARGIN_MM)
        writer = QPdfWriter(pdf_path)
        writer.setPageSize(QPageSize(QPageSize.PageSizeId.A4))
        writer.setPageMargins(page_margins, QPageLayout.Unit.Millimeter)

        # Fill the PDF with the printable fingerprint sheet.
        document = QTextDocument()
        document.setHtml(fingerprint_print_html(entries, truncate_addresses=truncate_addresses))
        document.print_(writer)
        completed = True
    finally:
        if not completed:
            Path(pdf_path).unlink(missing_ok=True)

    return pdf_path
