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
import os
import tempfile

from functools import partial
from pathlib import Path
from typing import cast

from PySide6.QtCore import QCoreApplication, QMarginsF, QSizeF
from PySide6.QtGui import QPageLayout, QPageSize, QPainter, QPdfWriter, QTextDocument

from src.common.crypto.psk_printable import printable_psk_groups
from src.gui.common.theme.colors import PRINT_TEXT, PRINT_TEXT_MUTED
from src.gui.common.theme.fonts import ATKINSON_MONO_HTML


PRINTABLE_PSK_COLUMNS        = 5
PRINTABLE_PSK_FONT_SIZE      = 15.6
PRINTABLE_PSK_COLUMN_SPACING = 8
PRINTABLE_PSK_ROW_GROUP_SIZE = 4
PRINTABLE_PSK_ROW_GROUP_GAP  = 15

# ┌───────────────────────────────────────────────────────────────────────────┐
# │                          Temporary PDF export                             │
# └───────────────────────────────────────────────────────────────────────────┘


def write_temporary_psk_pdf(encoded_psk     : str,
                            user_address    : str,
                            contact_address : str,
                            ) -> str:
    """Render a printable encrypted PSK PDF to a temporary ram-disk path when available."""
    with tempfile.NamedTemporaryFile(prefix = 'tfc-psk-',
                                     suffix = '.pdf',
                                     dir    = _temporary_pdf_dir(),
                                     delete = False) as pdf_file:
        pdf_path = pdf_file.name

    try:
        _render_psk_pdf(pdf_path, encoded_psk, user_address, contact_address)
    except (OSError, RuntimeError):
        _remove_temporary_pdf(pdf_path)
        raise

    _register_temporary_pdf_cleanup(pdf_path)
    return pdf_path


def _render_psk_pdf(pdf_path        : str,
                    encoded_psk     : str,
                    user_address    : str,
                    contact_address : str,
                    ) -> None:
    """Render one encrypted PSK sheet into an existing temporary file."""
    writer = QPdfWriter(pdf_path)
    writer.setResolution(72)
    writer.setPageSize(QPageSize(QPageSize.PageSizeId.A4))
    writer.setPageMargins(QMarginsF(12, 12, 12, 12), QPageLayout.Unit.Millimeter)

    document = QTextDocument()
    document.setDocumentMargin(0)
    document.setPageSize(QSizeF(writer.width(), writer.height()))
    document.setHtml(psk_print_html(encoded_psk, user_address, contact_address))

    painter = QPainter(writer)
    try:
        document.drawContents(painter)
    finally:
        painter.end()


# ┌───────────────────────────────────────────────────────────────────────────┐
# │                           Printable key sheet                             │
# └───────────────────────────────────────────────────────────────────────────┘

def psk_print_html(encoded_psk     : str,
                   user_address    : str,
                   contact_address : str,
                   ) -> str:
    """Return printable HTML for a 5-column encrypted PSK sheet."""
    rows_html = _psk_rows_html(encoded_psk)
    truncated_user_address = _truncated_tfc_address(user_address)
    truncated_contact_address = _truncated_tfc_address(contact_address)

    return _psk_document_html(rows_html, truncated_user_address, truncated_contact_address)


def _psk_rows_html(encoded_psk: str) -> str:
    """Build the printable PSK table rows and grouped row gaps."""

    # Split the encoded key into labeled groups that can be checked while typing.
    rows: list[str] = []
    groups = printable_psk_groups(encoded_psk)

    for row_index, row_start in enumerate(range(0, len(groups), PRINTABLE_PSK_COLUMNS)):
        # Render one fixed-width row of labeled PSK groups.
        cells: list[str] = []
        for label, group in groups[row_start:row_start + PRINTABLE_PSK_COLUMNS]:
            cells.append(
                '<td class="psk-cell" align="center" valign="top" width="20%">'
                f'<div class="psk-label">{html.escape(label)}</div>'
                f'<div class="psk-group">{html.escape(group)}</div>'
                '</td>'
            )

        # Preserve the five-column grid on the final partial row.
        while len(cells) < PRINTABLE_PSK_COLUMNS:
            cells.append('<td class="psk-cell empty-cell"></td>')

        rows.append('<tr>' + ''.join(cells) + '</tr>')

        # Add a larger visual break after each four-row reading group.
        next_row_start = row_start + PRINTABLE_PSK_COLUMNS
        if ((row_index + 1) % PRINTABLE_PSK_ROW_GROUP_SIZE == 0
                and next_row_start < len(groups)):
            rows.append(
                f'<tr><td class="psk-row-gap" colspan="{PRINTABLE_PSK_COLUMNS}" '
                f'height="{PRINTABLE_PSK_ROW_GROUP_GAP}">&nbsp;</td></tr>'
            )

    return '\n'.join(rows)


def _psk_document_html(rows_html                 : str,
                       truncated_user_address    : str,
                       truncated_contact_address : str,
                       ) -> str:
    """Wrap printable PSK rows in the fixed document layout and handling guidance."""
    return f"""<!doctype html>
<html>
<head>
<meta charset="utf-8">
<style>
body {{
    color: {PRINT_TEXT};
    font-family: sans-serif;
}}
.psk-table {{
    border-collapse: separate;
    border-spacing: {PRINTABLE_PSK_COLUMN_SPACING}pt 3pt;
    margin: 0 auto 18pt auto;
    width: 100%;
}}
.psk-cell {{
    text-align: center;
    vertical-align: top;
    width: 20%;
}}
.psk-row-gap {{
    font-size: 1pt;
    height: {PRINTABLE_PSK_ROW_GROUP_GAP}pt;
    line-height: {PRINTABLE_PSK_ROW_GROUP_GAP}pt;
}}
.empty-cell {{
    color: transparent;
}}
.psk-label {{
    color: {PRINT_TEXT_MUTED};
    font-family: {ATKINSON_MONO_HTML};
    font-size: 9pt;
    font-weight: 700;
    line-height: 1.0;
    margin: 0 0 1pt 0;
}}
.psk-group {{
    color: {PRINT_TEXT};
    font-family: {ATKINSON_MONO_HTML};
    font-size: {PRINTABLE_PSK_FONT_SIZE}pt;
    font-weight: 700;
    line-height: 1.0;
    margin: 0;
}}
.instructions {{
    font-size: 9pt;
    line-height: 1.08;
    margin: 0 auto;
    width: 100%;
}}
.recipient {{
    font-size: 13pt;
    font-weight: 700;
    margin: 0 0 6pt 0;
    text-align: center;
}}
.recipient-spacer {{
    font-size: 1pt;
    height: 8pt;
    line-height: 8pt;
    margin: 0;
}}
.warning {{
    font-weight: 700;
}}
</style>
</head>
<body>
<table class="psk-table" width="100%" cellpadding="0" cellspacing="{PRINTABLE_PSK_COLUMN_SPACING}">
{rows_html}
</table>
<div class="instructions">
<div class="recipient-spacer">&nbsp;</div>
<p class="recipient">PSK from {html.escape(truncated_user_address)} to {html.escape(truncated_contact_address)}</p>
<p>This PSK is encrypted, but only protected by the password. Do not carry the password with you as you deliver this
PSK. Only deliver the password to contact if PSK exchange went smoothly.</p>
<p>Handle this printout as sensitive key material. Do not let anyone other than the contact see it. Fold this paper and
have the contact open it only just before entering it.</p>
<p class="warning">Recipient must destroy this printout immediately after PSK import.</p>
</div>
</body>
</html>"""


def _truncated_tfc_address(address: str) -> str:
    """Return the short address identifier printed on PSK sheets."""
    return ''.join(address.split())[:5]


# ┌───────────────────────────────────────────────────────────────────────────┐
# │                          Temporary File Handling                          │
# └───────────────────────────────────────────────────────────────────────────┘

def _temporary_pdf_dir() -> str:
    """Return a tmpfs directory for temporary printable PSK PDFs."""
    candidates  = [Path('/dev/shm')]
    runtime_dir = os.environ.get('XDG_RUNTIME_DIR')
    if runtime_dir:
        candidates.append(Path(runtime_dir))

    for candidate in candidates:
        if candidate.is_dir() and os.access(candidate, os.W_OK):
            return str(candidate)

    raise RuntimeError('No writable ram-disk directory is available for printable PSK PDF export.')


def _register_temporary_pdf_cleanup(pdf_path: str) -> None:
    """Delete the temporary PDF when the GUI process exits."""
    # PDF rendering belongs to the running GUI application.
    application = cast(QCoreApplication, QCoreApplication.instance())
    application.aboutToQuit.connect(partial(_remove_temporary_pdf, pdf_path))


def _remove_temporary_pdf(pdf_path: str) -> None:
    """Best-effort removal for temporary printable PSK PDFs."""
    try:
        Path(pdf_path).unlink()
    except OSError:
        pass
