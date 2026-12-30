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

from collections.abc import Sequence
from difflib import SequenceMatcher
from operator import itemgetter
from typing import cast, Optional as O, TypeAlias

from PySide6.QtCore import QSignalBlocker, Qt
from PySide6.QtGui import QKeyEvent
from PySide6.QtWidgets import QHBoxLayout, QLabel, QLineEdit, QListWidget, QListWidgetItem, QVBoxLayout, QWidget

from src.backend.transmitter.commands.management.contact_models import ContactDisplay
from src.backend.transmitter.commands.management.group_models import GroupDisplay
from src.common.statics import FieldLength
from src.gui.common.theme.colors import ACCENT, POPOVER_BACKGROUND, TEXT_DISABLED, TEXT_NORMAL
from src.gui.common.widgets.buttons import ActionButton
from src.gui.common.widgets.popover import PopoverBase
from src.gui.transmitter.contact_management.contact_sharing.contact_sharing_models import ContactShareTarget
from src.gui.transmitter.main_window.navigation_pane.contact_list import RecipientListDelegate


FuzzyTokenMatch : TypeAlias = tuple[float, tuple[int, ...]]
TargetMatch     : TypeAlias = tuple[float, ContactShareTarget, tuple[int, ...]]


class ShareContactDialog(PopoverBase):
    """Let the user choose a contact or group that receives a contact card."""

    CONTACT_SELECTOR_PREFIX = 'contact:'
    GROUP_SELECTOR_PREFIX   = 'group:'

    ARROW_HEIGHT      = 12
    ARROW_WIDTH       = 22
    ARROW_MARGIN      = 42
    BORDER_RADIUS     = 8
    BUBBLE_BACKGROUND = POPOVER_BACKGROUND

    EMIT_REJECTED_ON_CLOSE = True
    PREFERRED_WIDTH        = 560
    PREFERRED_HEIGHT       = 520

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                           Styling / presentation                          │
    # └───────────────────────────────────────────────────────────────────────────┘

    def __init__(self,
                 parent         : QWidget,
                 shared_contact : ContactDisplay,
                 contacts       : Sequence[ContactDisplay],
                 groups         : Sequence[GroupDisplay],
                 accent_color   : str = ACCENT,
                 ) -> None:
        """Create the recipient-selection popover."""
        super().__init__(parent,
                         title       = 'Share Contact',
                         object_name = 'shareContactPopover',
                         arrow_tip_x = self.ARROW_MARGIN)
        self._accent_color       = accent_color
        self._targets            = self._build_targets(shared_contact, contacts, groups)
        self._target_by_selector = {target.selector: target for target in self._targets}

        self._share_button   : ActionButton
        self._search         : QLineEdit
        self._recipient_list : QListWidget
        self._status         : QLabel

        self._configure_popover()
        self._create_content(shared_contact.nick)
        self._filter_targets()

    def _configure_popover(self) -> None:
        """Apply the fixed initial size and contact-sharing palette."""
        self.resize(self.PREFERRED_WIDTH, self.PREFERRED_HEIGHT)
        self.setStyleSheet(f'''
            QWidget#shareContactPopover,
            QWidget#shareContactHeader {{
                background: transparent;
            }}
            QWidget#shareContactPopover QLabel {{
                background: transparent;
                color: {TEXT_NORMAL};
            }}
            QWidget#shareContactPopover QLabel#mutedLabel {{
                color: {TEXT_DISABLED};
            }}
        ''')

    def _create_content(self, shared_contact_name: str) -> None:
        """Create the header, search field, target list, and status line."""
        layout = QVBoxLayout(self)
        layout.setContentsMargins(20, self.ARROW_HEIGHT + 20, 20, 20)
        layout.setSpacing(12)

        self._add_header(layout)
        self._add_description(layout, shared_contact_name)
        self._add_search_field(layout)
        self._add_recipient_list(layout)
        self._add_status_label(layout)

    def _add_header(self, layout: QVBoxLayout) -> None:
        """Add the title and dialog actions to the popover."""
        header = QWidget()
        header.setObjectName('shareContactHeader')
        header_layout = QHBoxLayout(header)
        header_layout.setContentsMargins(0, 0, 0, 0)
        header_layout.setSpacing(8)

        title = QLabel('Share Contact')
        title.setObjectName('pageTitle')
        header_layout.addWidget(title)
        header_layout.addStretch(1)

        cancel_button = ActionButton('Cancel')
        cancel_button.clicked.connect(self.reject)
        header_layout.addWidget(cancel_button)

        self._share_button = ActionButton('Share')
        self._share_button.clicked.connect(self._accept_if_valid)
        header_layout.addWidget(self._share_button)
        layout.addWidget(header)

    @staticmethod
    def _add_description(layout: QVBoxLayout, shared_contact_name: str) -> None:
        """Explain which contact address will be shared."""
        description = QLabel(f'Select who should receive the address of {shared_contact_name}.')
        description.setObjectName('mutedLabel')
        description.setTextFormat(Qt.TextFormat.PlainText)
        description.setWordWrap(True)
        layout.addWidget(description)

    def _add_search_field(self, layout: QVBoxLayout) -> None:
        """Add the recipient search field."""
        self._search = QLineEdit()
        self._search.setPlaceholderText('Search contacts and groups')
        self._search.textChanged.connect(self._filter_targets)
        self._search.returnPressed.connect(self._accept_if_valid)
        layout.addWidget(self._search)

    def _add_recipient_list(self, layout: QVBoxLayout) -> None:
        """Add the contact and group result list."""
        self._recipient_list = QListWidget()
        self._recipient_list.setItemDelegate(
            RecipientListDelegate(self._recipient_list, self._current_accent_color))
        self._recipient_list.setMouseTracking(True)
        self._recipient_list.currentItemChanged.connect(self._selection_changed)
        self._recipient_list.itemDoubleClicked.connect(self._accept_selected_item)
        layout.addWidget(self._recipient_list, stretch=1)

    def _add_status_label(self, layout: QVBoxLayout) -> None:
        """Add the selection and empty-result status line."""
        self._status = QLabel('')
        self._status.setObjectName('mutedLabel')
        self._status.setTextFormat(Qt.TextFormat.PlainText)
        self._status.setWordWrap(True)
        self._status.setMinimumHeight(self._status.fontMetrics().lineSpacing())
        self._status.hide()
        layout.addWidget(self._status)

    def _current_accent_color(self) -> str:
        """Return the accent used by the recipient-list delegate."""
        return self._accent_color

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                     GUI interaction / state transitions                   │
    # └───────────────────────────────────────────────────────────────────────────┘

    def focus_search(self) -> None:
        """Move keyboard focus into the recipient search field."""
        self._search.setFocus(Qt.FocusReason.OtherFocusReason)

    def keyPressEvent(self, event: QKeyEvent) -> None:
        """Preserve dialog-style Escape cancellation."""
        if event.key() == Qt.Key.Key_Escape:
            self.reject()
            event.accept()
            return

        super().keyPressEvent(event)

    @property
    def recipient_addresses(self) -> tuple[str, ...]:
        """Return the addresses selected as contact-card recipients."""
        target = self._selected_target()
        return () if target is None else target.recipient_addresses

    @property
    def selected_target_title(self) -> str:
        """Return the label of the selected recipient target."""
        target = self._selected_target()
        return '' if target is None else target.title

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                             Backend connection                            │
    # └───────────────────────────────────────────────────────────────────────────┘

    @classmethod
    def _build_targets(cls,
                       shared_contact : ContactDisplay,
                       contacts       : Sequence[ContactDisplay],
                       groups         : Sequence[GroupDisplay],
                       ) -> list[ContactShareTarget]:
        """Build selectable destinations from unblocked eligible contacts."""
        targets        : list[ContactShareTarget] = []
        shared_address = shared_contact.address
        eligible_contacts = {
            contact.address: contact
            for contact in contacts
            if contact.can_be_group_member and not contact.is_blocked and contact.address != shared_address
        }

        for contact in sorted(eligible_contacts.values(), key=_contact_name_sort_key):
            targets.append(ContactShareTarget(
                selector            = f'{cls.CONTACT_SELECTOR_PREFIX}{contact.address}',
                title               = contact.nick,
                meta                = contact.address[:FieldLength.ONION_ADDRESS_TRUNC],
                recipient_addresses = (contact.address,),
                searchable_text     = contact.nick))

        for group in sorted(groups, key=_group_name_sort_key):
            recipients = tuple(address for address in group.member_addresses if address in eligible_contacts)
            if not recipients:
                continue

            recipient_suffix = '' if len(recipients) == 1 else 's'
            targets.append(ContactShareTarget(
                selector            = f'{cls.GROUP_SELECTOR_PREFIX}{group.group_id}',
                title               = group.name,
                meta                = f'{group.group_id} - {len(recipients)} recipient{recipient_suffix}',
                recipient_addresses = recipients,
                searchable_text     = group.name))

        return targets

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                     GUI interaction / state transitions                   │
    # └───────────────────────────────────────────────────────────────────────────┘

    def _filter_targets(self) -> None:
        """Filter selectable recipients by the search field."""
        selected_selector = self._selected_selector()
        query             = self._search.text().strip().casefold()

        matches : list[TargetMatch] = []

        for target in self._targets:
            score = fuzzy_match_score(query, target.searchable_text)
            if query and score is None:
                continue

            title_highlights = fuzzy_highlight_indices(query, target.title)
            matches.append((0.0 if score is None else score, target, title_highlights))

        if query:
            matches.sort(key=_target_match_sort_key)

        self._replace_result_items(matches, selected_selector)
        self._update_selection_status()

    def _replace_result_items(self, matches: Sequence[TargetMatch], selected_selector: str) -> None:
        """Replace result rows while preserving the selected target when possible."""
        item_to_reselect: O[QListWidgetItem] = None
        with QSignalBlocker(self._recipient_list):
            self._recipient_list.clear()

            for _rank, target, title_highlights in matches:
                item = QListWidgetItem()
                item.setData(Qt.ItemDataRole.UserRole, target.selector)
                item.setData(RecipientListDelegate.TITLE_ROLE, target.title)
                item.setData(RecipientListDelegate.META_ROLE, target.meta)
                item.setData(RecipientListDelegate.TITLE_HIGHLIGHT_ROLE, title_highlights)
                self._recipient_list.addItem(item)
                if target.selector == selected_selector:
                    item_to_reselect = item

            if item_to_reselect is not None:
                    self._recipient_list.setCurrentItem(item_to_reselect)

    def _selection_changed(self,
                           _current  : O[QListWidgetItem],
                           _previous : O[QListWidgetItem],
                           ) -> None:
        """Refresh the status when the selected recipient changes."""
        self._update_selection_status()

    def _accept_selected_item(self, _item: QListWidgetItem) -> None:
        """Accept a valid target activated by a double click."""
        self._accept_if_valid()

    def _update_selection_status(self) -> None:
        """Update status text and Share availability."""
        target = self._selected_target()
        self._share_button.setEnabled(target is not None)

        if not self._targets:
            message = 'No eligible recipients are available.'
        elif self._recipient_list.count() == 0:
            message = 'No contacts or groups match the search.'
        elif target is None:
            message = ''
        else:
            recipient_count  = len(target.recipient_addresses)
            recipient_suffix = '' if recipient_count == 1 else 's'
            message          = f'Selected {target.title} ({recipient_count} recipient{recipient_suffix}).'

        self._status.setText(message)
        self._status.setVisible(bool(message))

    def _accept_if_valid(self) -> None:
        """Accept only when a recipient target is selected."""
        if self._selected_target() is not None:
            self.accept()

    def _selected_selector(self) -> str:
        """Return the selected target selector."""
        item = cast(O[QListWidgetItem], self._recipient_list.currentItem())
        return '' if item is None else str(item.data(Qt.ItemDataRole.UserRole))

    def _selected_target(self) -> O[ContactShareTarget]:
        """Return the currently selected contact-share target."""
        return self._target_by_selector.get(self._selected_selector())


def _contact_name_sort_key(contact: ContactDisplay) -> str:
    """Return a case-insensitive contact-name ordering key."""
    return contact.nick.casefold()


def _group_name_sort_key(group: GroupDisplay) -> str:
    """Return a case-insensitive group-name ordering key."""
    return group.name.casefold()


def _target_match_sort_key(match: TargetMatch) -> tuple[float, str]:
    """Order fuzzy matches by descending score and then title."""
    score, target, _highlights = match
    return -score, target.title.casefold()


def fuzzy_match_score(query: str, text: str) -> O[float]:
    """Return a fuzzy token-match score, or None when any query token is absent."""
    query_tokens = query.casefold().split()
    if not query_tokens:
        return 0.0

    text_tokens = tuple(re.finditer(r'\S+', text.casefold()))
    if not text_tokens:
        return None

    score = 0.0
    for query_token in query_tokens:
        candidates = _fuzzy_token_candidates(query_token, text_tokens)
        if not candidates:
            return None
        score += max(candidates, key=itemgetter(0))[0]

    return score / len(query_tokens)


def fuzzy_highlight_indices(query: str, text: str) -> tuple[int, ...]:
    """Return character indexes participating in the best fuzzy matches."""
    query_tokens = query.casefold().split()
    text_tokens  = tuple(re.finditer(r'\S+', text.casefold()))

    highlighted  : set[int] = set()

    for query_token in query_tokens:
        candidates = _fuzzy_token_candidates(query_token, text_tokens)
        if candidates:
            _score, indices = max(candidates, key=itemgetter(0))
            highlighted.update(indices)

    return tuple(sorted(highlighted))


def _fuzzy_token_candidates(query: str, text_tokens: Sequence[re.Match[str]]) -> list[FuzzyTokenMatch]:
    """Return every viable match for one query token across the target text."""
    candidates: list[FuzzyTokenMatch] = []
    for text_token in text_tokens:
        match = _fuzzy_token_match(query, text_token.group(), text_token.start())
        if match is not None:
            candidates.append(match)

    return candidates


def _fuzzy_token_match(query: str, text: str, offset: int) -> O[FuzzyTokenMatch]:
    """Return the score and matched indexes for one query/text token pair."""
    direct_index = text.find(query)
    if direct_index >= 0:
        indices = tuple(offset + direct_index + index for index in range(len(query)))
        return 1.0 + (len(query) / len(text)), indices

    subsequence_indices: list[int] = []
    search_from = 0
    for character in query:
        index = text.find(character, search_from)
        if index < 0:
            subsequence_indices = []
            break
        subsequence_indices.append(index)
        search_from = index + 1

    if subsequence_indices:
        span              = subsequence_indices[-1] - subsequence_indices[0] + 1
        density           = len(query) / span
        length_similarity = len(query) / max(len(query), len(text))
        score             = 0.72 + (0.18 * density) + (0.10 * length_similarity)
        return score, tuple(offset + index for index in subsequence_indices)

    if len(query) < 3:
        return None

    matcher   = SequenceMatcher(None, query, text)
    ratio     = matcher.ratio()
    threshold = 0.65 if len(query) == 3 else 0.68
    if ratio < threshold:
        return None

    indices = tuple(
        offset + text_index + relative_index
        for _query_index, text_index, size in matcher.get_matching_blocks()
        for relative_index in range(size)
    )
    return ratio, indices
