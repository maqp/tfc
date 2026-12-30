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

from typing import Optional as O

from PySide6.QtCore import QSignalBlocker, Qt, Signal
from PySide6.QtWidgets import QAbstractItemView, QTreeWidget, QTreeWidgetItem

from src.gui.transmitter.help.help_files import HelpEntry, HelpFiles, HelpPage


class ToCPane(QTreeWidget):
    """Help topic table of contents."""

    page_selected = Signal(str)

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                           Styling / presentation                          │
    # └───────────────────────────────────────────────────────────────────────────┘

    def __init__(self, help_files: type[HelpFiles] = HelpFiles) -> None:
        """Create and populate the transmitter help table of contents."""
        super().__init__()
        self._help_files: type[HelpFiles] = help_files

        self._items_by_path       : dict[str, QTreeWidgetItem] = {}
        self._page_titles_by_path : dict[str, str]             = {}

        # Configure the tree for compact keyboard and pointer navigation.
        self.setObjectName('transmitterHelpToc')
        self.setHeaderHidden(True)
        self.setAnimated(True)
        self.setIndentation(16)
        self.setHorizontalScrollBarPolicy(Qt.ScrollBarPolicy.ScrollBarAlwaysOff)
        self.itemClicked.connect(self._item_selected)
        self.itemActivated.connect(self._item_selected)

        self._populate()

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                  GUI interaction / state transitions                      │
    # └───────────────────────────────────────────────────────────────────────────┘

    def page_title(self, relative_path: str) -> str:
        """Return the display title for a page."""
        page = self._help_files.relative_page_path(relative_path)
        return self._page_titles_by_path.get(page, 'Help')

    def select_page(self, relative_path: str) -> None:
        """Select the ToC entry for the visible page."""
        page = self._help_files.relative_page_path(relative_path)
        item = self._items_by_path.get(page)
        if item is None:
            self.clearSelection()
            return

        # Reflect programmatic navigation without reopening the selected page.
        with QSignalBlocker(self):
            self.setCurrentItem(item)
            self.scrollToItem(item, QAbstractItemView.ScrollHint.PositionAtCenter)

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                            Backend connection                             │
    # └───────────────────────────────────────────────────────────────────────────┘

    def _populate(self) -> None:
        """Build the left-hand table of contents from validated entries."""
        # Convert declarative ToC data before constructing Qt tree items.
        for entry in self._help_files.toc_entries():
            self._add_entry(entry)

        self.expandAll()

    def _add_entry(self, entry: HelpEntry, parent_item: O[QTreeWidgetItem] = None) -> None:
        """Add one ToC branch or page leaf."""
        item          : QTreeWidgetItem
        child_entries : tuple[HelpEntry, ...]

        # Use each page's relative path for selection and title lookup.
        if isinstance(entry, HelpPage):
            page = self._help_files.relative_page_path(entry.relative_path)
            item = QTreeWidgetItem([entry.title])
            item.setData(0, Qt.ItemDataRole.UserRole, page)
            self._items_by_path[page] = item
            self._page_titles_by_path[page] = entry.title
            child_entries = ()
        else:
            # Section branches organize child entries but do not open a document.
            item = QTreeWidgetItem([entry.title])
            item.setData(0, Qt.ItemDataRole.UserRole, '')
            item.setExpanded(True)
            child_entries = entry.entries

        # Preserve the validated nesting in the visible tree.
        if parent_item is None:
            self.addTopLevelItem(item)
        else:
            parent_item.addChild(item)

        for child in child_entries:
            self._add_entry(child, item)

    def _item_selected(self, item: QTreeWidgetItem, _column: int) -> None:
        """Emit the selected help page."""
        page = item.data(0, Qt.ItemDataRole.UserRole)
        if page:
            self.page_selected.emit(page)
