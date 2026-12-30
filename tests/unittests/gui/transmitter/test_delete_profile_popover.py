"""Test profile-owned deletion impact and explicit confirmation awaiting the backend."""

import os
import unittest

from typing import cast

os.environ.setdefault('QT_QPA_PLATFORM', 'offscreen')

from PySide6.QtCore import QCoreApplication, QEvent, Qt
from PySide6.QtTest import QSignalSpy, QTest
from PySide6.QtWidgets import QApplication, QLabel, QWidget

from src.backend.transmitter.commands.management.manage_profiles import ProfileDeletionImpact
from src.gui.common.widgets.buttons import ActionButton
from src.gui.transmitter.delete_profile_popover import DeleteProfilePopover


class TestDeleteProfilePopover(unittest.TestCase):
    """Block visible owned state while permitting explicit cleanup of pending keys."""

    @classmethod
    def setUpClass(cls) -> None:
        """Retain the application for confirmation input."""
        cls.app = QApplication.instance() or QApplication([])

    def setUp(self) -> None:
        """Prepare a deletable profile with distinct pending and cached counts."""
        self.owner = QWidget()
        self.popover = DeleteProfilePopover(self.owner, '<b>Work</b>', ProfileDeletionImpact(0, 0, 3, 5))

    def tearDown(self) -> None:
        """Destroy all confirmation surfaces with their owner."""
        self.owner.deleteLater()
        QCoreApplication.sendPostedEvents(None, QEvent.Type.DeferredDelete)

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                           Styling / presentation                          │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_deletable_profile_shows_literal_identity_and_cleanup_counts(self) -> None:
        """Pending exchanges and orphan keysets require confirmation but do not block deletion."""
        description = next(label for label in self.popover.findChildren(QLabel)
                           if label.text().startswith('Delete profile'))
        self.assertEqual(description.text(), 'Delete profile "<b>Work</b>"?\n\n'
                         'Pending key exchanges to remove: 3\nOrphan cached keysets to remove: 5')
        self.assertEqual(description.textFormat(), Qt.TextFormat.PlainText)
        self.assertEqual(self.popover.windowTitle(), 'Delete Profile')
        self.assertEqual(self.popover.cancel_button.text(), 'Cancel')
        self.assertEqual(self.popover.cancel_button.property('role'), 'neutralAction')
        self.assertIsNotNone(self.popover.delete_button)
        self.assertEqual(cast(ActionButton, self.popover.delete_button).property('role'), 'danger')
        self.assertTrue(self.popover.error_label.isHidden())
        self.popover.show()
        self.app.processEvents()
        self.assertGreaterEqual(description.height(), description.heightForWidth(description.width()))
        actions = self.popover.cancel_button.parentWidget()
        if not isinstance(actions, QWidget):
            self.fail('Expected a parent widget for the confirmation actions')
        self.assertLess(description.geometry().bottom(), actions.geometry().top())

    def test_contacts_or_groups_remove_destructive_action(self) -> None:
        """Either visible ownership category blocks deletion and keeps all impact counts explicit."""
        for contacts, groups in ((2, 0), (0, 4), (2, 4)):
            with self.subTest(contacts=contacts, groups=groups):
                popover = DeleteProfilePopover(self.owner, '<i>Friends</i>',
                                               ProfileDeletionImpact(contacts, groups, 7, 9))
                self.assertEqual(popover.windowTitle(), 'Cannot Delete Profile')
                self.assertIsNone(popover.delete_button)
                self.assertEqual(popover.cancel_button.text(), 'Close')
                description = next(label for label in popover.findChildren(QLabel)
                                   if label.text().startswith('Profile “'))
                self.assertEqual(description.text(), f'Profile “<i>Friends</i>” still owns:\n\n'
                                 f'Contacts: {contacts}\nGroups: {groups}\n'
                                 'Pending key exchanges: 7\nCached keysets: 9\n\nDelete these items first.')
                self.assertEqual(description.textFormat(), Qt.TextFormat.PlainText)
                confirmed = QSignalSpy(popover.confirmed)
                popover.cancel_button.click()
                self.assertEqual(confirmed.count(), 0)

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                  GUI interaction / state transitions                      │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_cancel_and_escape_never_confirm_deletion(self) -> None:
        """Both cancellation routes reject without invoking the owning deletion callback."""
        for escape in (False, True):
            with self.subTest(escape=escape):
                popover = DeleteProfilePopover(self.owner, 'Work', ProfileDeletionImpact(0, 0, 0, 0))
                confirmed, rejected = QSignalSpy(popover.confirmed), QSignalSpy(popover.rejected)
                if escape:
                    QTest.keyClick(popover, Qt.Key.Key_Escape)
                else:
                    popover.cancel_button.click()
                self.assertEqual(confirmed.count(), 0)
                self.assertEqual(rejected.count(), 1)

    def test_other_keys_do_not_confirm_or_finish(self) -> None:
        """Ordinary popover key handling leaves destructive confirmation pending."""
        confirmed, finished = QSignalSpy(self.popover.confirmed), QSignalSpy(self.popover.finished)
        QTest.keyClick(self.popover, Qt.Key.Key_Left)
        self.assertEqual(confirmed.count(), 0)
        self.assertEqual(finished.count(), 0)

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                            Backend connection                             │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_confirmation_emits_once_and_failure_preserves_retry(self) -> None:
        """The owner must approve deletion; a literal backend failure keeps the same surface available."""
        confirmed, accepted = QSignalSpy(self.popover.confirmed), QSignalSpy(self.popover.accepted)
        delete_button = cast(ActionButton, self.popover.delete_button)
        delete_button.click()
        self.assertEqual(confirmed.count(), 1)
        self.assertEqual(accepted.count(), 0)
        description = next(label for label in self.popover.findChildren(QLabel)
                           if label.text().startswith('Delete profile'))
        original_text = description.text()
        self.popover.show_error('<b>Profile is no longer empty.</b>')
        self.assertEqual(self.popover.error_label.text(), '<b>Profile is no longer empty.</b>')
        self.assertEqual(self.popover.error_label.textFormat(), Qt.TextFormat.PlainText)
        self.assertFalse(self.popover.error_label.isHidden())
        self.assertEqual(description.text(), original_text)
        self.assertTrue(delete_button.isEnabled())
        delete_button.click()
        self.assertEqual(confirmed.count(), 2)
        self.assertEqual(accepted.count(), 0)
