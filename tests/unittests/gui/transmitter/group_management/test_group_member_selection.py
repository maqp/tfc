"""Test group-member identification and delayed selection feedback."""

import os
import unittest

from dataclasses import replace

os.environ.setdefault('QT_QPA_PLATFORM', 'offscreen')

from PySide6.QtCore import QCoreApplication, QEvent, Qt
from PySide6.QtTest import QSignalSpy, QTest
from PySide6.QtWidgets import QApplication, QLabel, QWidget

from src.backend.transmitter.commands.management.contact_models import contact_display_from_contact
from src.gui.transmitter.group_management.group_member_selection import group_member_scroll_style, GroupMemberCard
from src.gui.transmitter.statics import CLICK_FLASH_MS
from tests.factories import create_contact


class TestGroupMemberCard(unittest.TestCase):
    """Bind card actions to full accounts rather than nicknames or truncated address hints."""

    @classmethod
    def setUpClass(cls) -> None:
        """Retain the Qt application for card clicks and timer delivery."""
        cls.app = QApplication.instance() or QApplication([])

    def setUp(self) -> None:
        """Create an eligible contact with a nickname that resembles markup."""
        self.contact = replace(contact_display_from_contact(create_contact()), nick='<b>Same</b>',
                               can_be_group_member=True)
        self.owner = QWidget()
        self.card = GroupMemberCard(self.contact, accent_color='#123456')
        self.card.setParent(self.owner)
        self.card.resize(500, 60)
        self.owner.show()
        self.card.show()

    def tearDown(self) -> None:
        """Delete owned timers before another test opens a card."""
        self.owner.deleteLater()
        QCoreApplication.sendPostedEvents(None, QEvent.Type.DeferredDelete)

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                           Styling / presentation                          │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_identity_is_literal_and_accent_changes_preserve_selection(self) -> None:
        """Presentation updates cannot relabel a card or change its selected state."""
        labels = self.card.findChildren(QLabel)
        title = next(label for label in labels if label.text() == self.contact.nick)
        self.assertEqual(title.textFormat(), Qt.TextFormat.PlainText)
        self.assertIn(self.contact.address[:5], [label.text() for label in labels])
        self.assertEqual(self.card.toolTip(), self.contact.address)
        self.assertTrue(self.card.isEnabled())
        self.assertEqual(self.card.property('selected'), 'false')
        self.card.set_accent_color('#abcdef')
        self.assertIn('#abcdef', self.card.styleSheet())
        self.assertNotIn('#123456', self.card.styleSheet())
        self.assertEqual(self.card.property('selected'), 'false')
        scroll_style = group_member_scroll_style('#abcdef')
        self.assertIn('QScrollArea#groupMemberScroll', scroll_style)
        self.assertIn('#abcdef', scroll_style)

    def test_ineligible_contact_is_disabled_and_explains_required_key_exchange(self) -> None:
        """A contact without a usable key cannot be selected for group traffic."""
        disabled = GroupMemberCard(replace(self.contact, can_be_group_member=False))
        self.addCleanup(disabled.deleteLater)
        self.assertFalse(disabled.isEnabled())
        self.assertEqual(disabled.toolTip(), 'Complete key exchange before adding this contact.')
        toggled = QSignalSpy(disabled.toggled)
        QTest.mouseClick(disabled, Qt.MouseButton.LeftButton)
        self.assertEqual(toggled.count(), 0)
        self.assertFalse(disabled._toggle_timer.isActive())

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                  GUI interaction / state transitions                      │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_click_flash_then_toggle_emits_exact_address_once_and_second_click_deselects(self) -> None:
        """The flash precedes one account-bound selection change rather than sending on mouse-down."""
        toggled = QSignalSpy(self.card.toggled)
        QTest.mouseClick(self.card, Qt.MouseButton.RightButton)
        self.assertEqual(toggled.count(), 0)
        self.assertFalse(self.card._toggle_timer.isActive())
        for selected in (True, False):
            QTest.mouseClick(self.card, Qt.MouseButton.LeftButton)
            self.assertEqual(self.card.property('clickFlash'), 'true')
            self.assertEqual(self.card._toggle_timer.interval(), CLICK_FLASH_MS)
            self.card._toggle_timer.start(0)
            self.assertTrue(toggled.wait(1000))
            self.assertEqual(self.card.property('selected'), 'true' if selected else 'false')
            self.assertEqual(self.card.property('clickFlash'), 'false')
            self.assertEqual(toggled.at(toggled.count() - 1), [self.contact.address, selected])
        self.assertEqual(toggled.count(), 2)

    def test_rapid_clicks_restart_one_owned_timer_and_toggle_only_once(self) -> None:
        """Repeated clicks during a flash collapse into the same final toggle as before."""
        toggled = QSignalSpy(self.card.toggled)
        QTest.mouseClick(self.card, Qt.MouseButton.LeftButton)
        QTest.mouseClick(self.card, Qt.MouseButton.LeftButton)
        self.assertEqual(toggled.count(), 0)
        self.assertIs(self.card._toggle_timer.parent(), self.card)
        self.assertTrue(self.card._toggle_timer.isSingleShot())
        self.card._toggle_timer.start(0)
        self.assertTrue(toggled.wait(1000))
        self.assertEqual(toggled.count(), 1)
        self.assertEqual(toggled.at(0), [self.contact.address, True])

    def test_identical_nicknames_keep_distinct_addresses_and_initial_selected_state(self) -> None:
        """A selected card for Bob cannot emit Alice's account when both show the same nickname."""
        bob = replace(contact_display_from_contact(create_contact('Bob')), nick=self.contact.nick,
                      can_be_group_member=True)
        other = GroupMemberCard(bob, selected=True)
        self.addCleanup(other.deleteLater)
        toggled = QSignalSpy(other.toggled)
        QTest.mouseClick(other, Qt.MouseButton.LeftButton)
        other._toggle_timer.start(0)
        self.assertTrue(toggled.wait(1000))
        self.assertEqual(toggled.at(0), [bob.address, False])
        self.assertNotEqual(bob.address, self.contact.address)
        self.assertEqual(self.card.property('selected'), 'false')

    def test_deleting_card_cancels_a_pending_selection_toggle(self) -> None:
        """Closing a member form during a flash cannot invoke a callback on its deleted card."""
        toggled, destroyed = QSignalSpy(self.card.toggled), QSignalSpy(self.card._toggle_timer.destroyed)
        QTest.mouseClick(self.card, Qt.MouseButton.LeftButton)
        self.card.deleteLater()
        QCoreApplication.sendPostedEvents(None, QEvent.Type.DeferredDelete)
        self.assertEqual(destroyed.count(), 1)
        self.assertEqual(toggled.count(), 0)
