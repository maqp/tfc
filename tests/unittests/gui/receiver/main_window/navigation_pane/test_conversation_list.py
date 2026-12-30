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
import unittest

from dataclasses import replace
from typing import cast, ClassVar
from unittest.mock import patch

os.environ.setdefault('QT_QPA_PLATFORM', 'offscreen')

from PySide6.QtCore import QCoreApplication, QEvent, QPoint, QRect, Qt, SignalInstance
from PySide6.QtGui import QColor, QFont, QIcon, QImage, QMouseEvent, QPainter, QPixmap
from PySide6.QtTest import QSignalSpy, QTest
from PySide6.QtWidgets import QApplication, QListWidget, QListWidgetItem, QStyle, QStyleOptionViewItem

from src.common.types_custom import IntOrderNoPinned
from src.gui.common.theme.colors import accent_palette, BUTTON_CANVAS, BUTTON_CARD, TEXT_MUTED, TEXT_NORMAL
from src.gui.receiver.backend_and_state.display_models import ReceiverProfileDisplay
from src.gui.receiver.common import CONTACT_OFFLINE_COLOR, CONTACT_ONLINE_COLOR
from src.gui.receiver.main_window.navigation_pane.conversation_list import ReceiverConversationList, ReceiverProfileList, ReceiverProfileListDelegate
from tests.factories import nick_to_profile_pub_key


class TestReceiverNavigationLists(unittest.TestCase):
    """Exercise real lists, event delivery and QPainter output without mocking Source-controlled selection."""

    app: ClassVar[QApplication]

    @classmethod
    def setUpClass(cls) -> None:
        """Retain an application for real list and paint widgets."""
        app = QApplication.instance() or QApplication([])
        assert isinstance(app, QApplication)
        cls.app = app

    def setUp(self) -> None:
        """Prepare independently named/accounted profiles and a passive contact list."""
        self.profiles = ReceiverProfileList()
        self.conversations = ReceiverConversationList()
        self.rows = [ReceiverProfileDisplay(nick_to_profile_pub_key(name).public_bytes_raw.hex(), name,
                                            f'{name} full address', address, active, status, unread)
                     for name, address, active, status, unread in (
                         ('Work', 'U:aaaaa', False, True, 2),
                         ('Family', 'U:bbbbb', True, False, 7),
                         ('Travel', 'U:ccccc', False, None, 0))]
        for widget in (self.profiles, self.conversations):
            widget.resize(420, 250)
            widget.show()
        self.app.processEvents()

    def tearDown(self) -> None:
        """Dispose of both independent list graphs."""
        for widget in (self.profiles, self.conversations):
            widget.close()
            widget.deleteLater()
        QCoreApplication.sendPostedEvents(None, QEvent.Type.DeferredDelete)

    def paint_row(self,
                  widget   : QListWidget,
                  row      : int,
                  *,
                  selected : bool = False,
                  hovered  : bool = False,
                  ) -> tuple[QImage, list[tuple[str, str, int, int, QRect]]]:
        """Capture actual rendered pixels and text calls, including the color/font used for each string."""
        option = QStyleOptionViewItem()
        option.rect = QRect(0, 0, 420, 56)
        option.state = QStyle.StateFlag.State_Enabled
        if selected:
            option.state |= QStyle.StateFlag.State_Selected
        if hovered:
            option.state |= QStyle.StateFlag.State_MouseOver
        image = QImage(420, 56, QImage.Format.Format_ARGB32)
        image.fill(QColor('black'))
        painter = QPainter(image)
        font = QFont()
        font.setPointSize(12)
        painter.setFont(font)
        original_pen = painter.pen()
        original_font = painter.font()
        draws: list[tuple[str, str, int, int, QRect]] = []
        draw_text = painter.drawText

        def record_text(rect  : QRect,
                        flags : int,
                        text  : str,
                        ) -> QRect:
            """Record TFC's draw inputs while still painting into the real image."""
            draws.append((text, painter.pen().color().name(), painter.font().pointSize(), flags, QRect(rect)))
            return draw_text(rect, flags, text)

        try:
            with patch.object(painter, 'drawText', side_effect=record_text):
                delegate = widget.itemDelegate()
                delegate.paint(painter, option, widget.model().index(row, 0))
                self.assertEqual(painter.pen(), original_pen)
                self.assertEqual(painter.font(), original_font)
        finally:
            painter.end()
        return image, draws

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                           Styling / presentation                          │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_profile_and_conversation_lists_use_distinct_roles_and_passive_focus_policy(self) -> None:
        """Profiles use Relay-observed status dots while contacts use their own decoration icons."""
        self.assertEqual(self.profiles.property('role'), 'passiveProfileList')
        self.assertEqual(self.conversations.property('role'), 'passiveContactList')
        for widget in (self.profiles, self.conversations):
            self.assertEqual(widget.focusPolicy(), Qt.FocusPolicy.NoFocus)
            self.assertTrue(widget.hasMouseTracking())
            self.assertIsInstance(widget.itemDelegate(), ReceiverProfileListDelegate)
        self.assertTrue(self.profiles._profile_delegate._show_status_indicator)
        self.assertFalse(self.conversations._conversation_delegate._show_status_indicator)

    def test_profile_paint_preserves_each_rows_identity_status_and_selected_hover_contrast(self) -> None:
        """Painted names/accounts and online/offline/unknown dots must come from the same profile row."""
        self.profiles.set_profiles(self.rows)
        self.profiles.set_accent_color('#4F8CFF')
        accent, _, muted_accent = accent_palette('#4f8cff')
        for row, status_color in enumerate((CONTACT_ONLINE_COLOR, CONTACT_OFFLINE_COLOR, TEXT_MUTED)):
            for selected, hovered in ((False, False), (False, True), (True, False), (True, True)):
                with self.subTest(profile=row, selected=selected, hovered=hovered):
                    image, draws = self.paint_row(self.profiles, row, selected=selected, hovered=hovered)
                    profile = self.rows[row]
                    suffix = f' ({profile.unread_count})' if profile.unread_count else ''
                    self.assertEqual([draw[0] for draw in draws], [profile.name + suffix, profile.truncated_address])
                    meta_color = TEXT_NORMAL if selected and hovered else accent if selected else TEXT_MUTED
                    self.assertEqual(draws[1][1:3], (meta_color, 11))
                    background = accent if selected and hovered else muted_accent if selected else BUTTON_CARD if hovered else BUTTON_CANVAS
                    self.assertEqual(image.pixelColor(4, 28).name(), QColor(background).name())
                    self.assertEqual(image.pixelColor(404, 27).name(), QColor(status_color).name())
        self.assertEqual(self.profiles._profile_delegate._meta_point_size(8), 8)
        self.assertEqual(self.profiles._profile_delegate.sizeHint(QStyleOptionViewItem(), self.profiles.model().index(1, 0)).height(), 56)

    def test_contact_paint_uses_its_icon_and_centers_title_when_metadata_is_hidden(self) -> None:
        """Contact presence comes from its supplied icon; empty icons leave the row background untouched."""
        item = QListWidgetItem()
        item.setData(ReceiverProfileListDelegate.TITLE_ROLE, 'Bob')
        self.conversations.addItem(item)
        self.conversations.set_accent_color('#4F8CFF')
        pixmap = QPixmap(16, 16)
        pixmap.fill(QColor('#123456'))
        for icon in (None, QIcon(), QIcon(pixmap)):
            with self.subTest(icon=icon):
                item.setData(Qt.ItemDataRole.DecorationRole, icon)
                image, draws = self.paint_row(self.conversations, 0)
                self.assertEqual([draw[0] for draw in draws], ['Bob'])
                self.assertTrue(draws[0][3] & Qt.AlignmentFlag.AlignVCenter)
                expected = '#123456' if icon is not None and not icon.isNull() else BUTTON_CANVAS
                self.assertEqual(image.pixelColor(401, 27).name(), QColor(expected).name())
        self.assertEqual(self.conversations._conversation_delegate._accent_color, '#4f8cff')
        item.setData(ReceiverProfileListDelegate.META_ROLE, 'B:bbbbb')
        _, draws = self.paint_row(self.conversations, 0, selected=True, hovered=True)
        self.assertEqual(draws[1][0:2], ('B:bbbbb', TEXT_NORMAL))

    def test_pinned_rows_show_the_pin_and_shift_the_title_with_or_without_metadata(self) -> None:
        """Place a pin before the trusted title and preserve the title's vertical alignment."""
        for metadata in (False, True):
            with self.subTest(metadata=metadata):
                self.profiles.set_show_truncated_address(metadata)
                self.profiles.set_profiles([replace(self.rows[0], order_no_pinned=IntOrderNoPinned(1))])
                self.assertIs(self.profiles.item(0).data(ReceiverProfileListDelegate.PINNED_ROLE), True)
                with patch('src.gui.receiver.main_window.navigation_pane.conversation_list.pin_icon') as pin:
                    _, draws = self.paint_row(self.profiles, 0)
                painter, pin_rect = pin.return_value.paint.call_args.args
                self.assertIsInstance(painter, QPainter)
                self.assertEqual(pin_rect.left(), 12)
                self.assertEqual(pin_rect.size().toTuple(), (16, 16))
                pin.return_value.paint.assert_called_once()
                self.assertEqual(draws[0][0], 'Work (2)')
                self.assertEqual(draws[0][4].left(), 34)
                alignment = Qt.AlignmentFlag.AlignTop if metadata else Qt.AlignmentFlag.AlignVCenter
                self.assertTrue(draws[0][3] & alignment)

    def test_separator_is_drawn_only_between_pinned_and_explicitly_unpinned_rows(self) -> None:
        """Draw one muted divider after the pinned section and leave other row gaps untouched."""
        self.profiles.set_profiles([replace(self.rows[0], order_no_pinned=IntOrderNoPinned(1)),
                                    replace(self.rows[1], order_no_pinned=IntOrderNoPinned(2)),
                                    self.rows[2]])
        # The divider occupies the gap below the rounded card, outside its background.
        for row, expected in ((0, 'black'), (1, TEXT_MUTED), (2, 'black')):
            with self.subTest(row=row):
                image, _ = self.paint_row(self.profiles, row)
                self.assertEqual(image.pixelColor(100, 54).name(), QColor(expected).name())
        self.profiles.set_profiles([replace(self.rows[0], order_no_pinned=IntOrderNoPinned(1))])
        image, _ = self.paint_row(self.profiles, 0)
        self.assertEqual(image.pixelColor(100, 54).name(), QColor('black').name())

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                     GUI interaction / state transitions                   │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_mouse_and_keyboard_cannot_change_source_selected_row_but_click_explains_management(self) -> None:
        """Clicks, double clicks and navigation keys cannot locally replace the authoritative selection."""
        for widget in (self.profiles, self.conversations):
            with self.subTest(list=type(widget).__name__):
                widget.addItems(['Alice', 'Bob'])
                widget.setCurrentRow(0)
                self.app.processEvents()
                changed = QSignalSpy(cast(SignalInstance, cast(object, widget.currentRowChanged)))
                notice = QSignalSpy(widget.managed_notice_requested)
                target = widget.visualItemRect(widget.item(1)).center()
                QTest.mouseClick(widget.viewport(), Qt.MouseButton.LeftButton, pos=target)
                self.assertEqual(widget.currentRow(), 0)
                self.assertEqual(notice.count(), 1)
                self.assertIs(notice.at(0)[0], widget.viewport())
                self.assertEqual(notice.at(0)[1], target)
                drag = QMouseEvent(QEvent.Type.MouseMove, target.toPointF(), target.toPointF(),
                                   Qt.MouseButton.NoButton, Qt.MouseButton.LeftButton, Qt.KeyboardModifier.NoModifier)
                QApplication.sendEvent(widget.viewport(), drag)
                self.assertTrue(drag.isAccepted())
                self.assertEqual(widget.currentRow(), 0)
                self.assertEqual(notice.count(), 1)
                QTest.mouseDClick(widget.viewport(), Qt.MouseButton.LeftButton, pos=target)
                QTest.mouseClick(widget.viewport(), Qt.MouseButton.RightButton, pos=target)
                empty = QPoint(10, widget.viewport().height() - 5)
                QTest.mouseClick(widget.viewport(), Qt.MouseButton.LeftButton, pos=empty)
                self.assertEqual(notice.count(), 1)
                for key in (Qt.Key.Key_Down, Qt.Key.Key_End, Qt.Key.Key_B, Qt.Key.Key_Return):
                    QTest.keyClick(widget, key)
                self.assertEqual(widget.currentRow(), 0)
                self.assertEqual(changed.count(), 0)
                widget.setCurrentRow(1)
                self.assertEqual(widget.currentRow(), 1)
                self.assertEqual(changed.count(), 1)

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                             Backend connection                            │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_profile_snapshot_selects_exact_active_owner_and_suppresses_initialization_callbacks(self) -> None:
        """Family's account, status and unread count cannot be supplied by adjacent Work/Travel rows."""
        selected = QSignalSpy(self.profiles.currentRowChanged)
        self.profiles.set_profiles(self.rows)
        self.assertEqual(self.profiles.currentRow(), 1)
        self.assertEqual(selected.count(), 0)
        for row, state in enumerate(('online', 'offline', 'unknown')):
            profile = self.rows[row]
            item = self.profiles.item(row)
            with self.subTest(profile=profile.name):
                suffix = f' ({profile.unread_count})' if profile.unread_count else ''
                self.assertEqual(item.data(Qt.ItemDataRole.UserRole), profile.profile_pub_key)
                self.assertEqual(item.data(ReceiverProfileListDelegate.TITLE_ROLE), profile.name + suffix)
                self.assertEqual(item.data(ReceiverProfileListDelegate.META_ROLE), profile.truncated_address)
                self.assertIs(item.data(ReceiverProfileListDelegate.STATUS_ROLE), profile.observed_online)
                self.assertEqual(item.data(Qt.ItemDataRole.AccessibleTextRole),
                                 f'{profile.name}{suffix}, {profile.truncated_address}, Relay-observed state {state}')
                self.assertEqual(item.toolTip(), f'Relay-observed state: {state}')
                self.assertNotIn(profile.onion_address, item.data(Qt.ItemDataRole.AccessibleTextRole))
        self.assertEqual(self.profiles.currentItem().data(Qt.ItemDataRole.UserRole), self.rows[1].profile_pub_key)
        self.profiles.setCurrentRow(0)
        self.assertEqual(selected.count(), 1)

    def test_privacy_toggle_hides_address_in_painted_and_accessible_rows_without_losing_owner_or_status(self) -> None:
        """Hidden secondary identifiers must also disappear from the accessible description."""
        self.profiles.set_show_truncated_address(False)
        self.profiles.set_profiles(self.rows)
        item = self.profiles.item(1)
        self.assertEqual(item.data(ReceiverProfileListDelegate.META_ROLE), '')
        self.assertEqual(item.data(Qt.ItemDataRole.AccessibleTextRole), 'Family (7), Relay-observed state offline')
        self.assertNotIn(self.rows[1].truncated_address, item.data(Qt.ItemDataRole.AccessibleTextRole))
        self.assertEqual(item.data(Qt.ItemDataRole.UserRole), self.rows[1].profile_pub_key)
        self.assertIs(item.data(ReceiverProfileListDelegate.STATUS_ROLE), False)
        _, draws = self.paint_row(self.profiles, 1)
        self.assertEqual([draw[0] for draw in draws], ['Family (7)'])
        self.profiles.set_show_truncated_address(True)
        self.profiles.set_profiles(self.rows)
        self.assertEqual(self.profiles.item(1).data(ReceiverProfileListDelegate.META_ROLE), 'U:bbbbb')

    def test_replacement_snapshot_drops_old_rows_and_unselects_when_no_active_profile_is_supplied(self) -> None:
        """Stale identities and selection cannot survive a new empty or inactive snapshot."""
        self.profiles.set_profiles(self.rows)
        replacement = replace(self.rows[2], active=False)
        self.profiles.set_profiles([replacement])
        self.assertEqual(self.profiles.count(), 1)
        self.assertEqual(self.profiles.currentRow(), -1)
        self.assertIsNone(self.profiles.currentItem())
        self.assertEqual(self.profiles.item(0).data(Qt.ItemDataRole.UserRole), replacement.profile_pub_key)
        self.profiles.set_profiles([])
        self.assertEqual(self.profiles.count(), 0)
        self.assertEqual(self.profiles.currentRow(), -1)

    def test_profile_snapshot_preserves_an_existing_outer_signal_block(self) -> None:
        """Refreshing profiles inside a broader synchronized update must not reenable its selection callbacks."""
        self.profiles.blockSignals(True)
        self.profiles.set_profiles(self.rows)
        self.assertTrue(self.profiles.signalsBlocked())
        self.assertEqual(self.profiles.currentRow(), 1)
        self.profiles.blockSignals(False)
        self.profiles.set_profiles(self.rows)
        self.assertFalse(self.profiles.signalsBlocked())


if __name__ == '__main__':
    unittest.main()
