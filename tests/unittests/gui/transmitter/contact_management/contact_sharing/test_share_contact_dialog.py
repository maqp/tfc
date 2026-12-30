"""Test contact-card recipient eligibility, fuzzy search and explicit selection."""

import os
import unittest

from dataclasses import replace

os.environ.setdefault('QT_QPA_PLATFORM', 'offscreen')

from PySide6.QtCore import QCoreApplication, QEvent, QSignalBlocker, Qt
from PySide6.QtTest import QSignalSpy, QTest
from PySide6.QtWidgets import QApplication, QLabel, QPushButton, QWidget

from src.backend.transmitter.commands.management.contact_models import contact_display_from_contact
from src.backend.transmitter.commands.management.group_models import GroupDisplay
from src.gui.transmitter.contact_management.contact_sharing.share_contact_dialog import fuzzy_highlight_indices, fuzzy_match_score, ShareContactDialog
from src.gui.transmitter.main_window.navigation_pane.contact_list import RecipientListDelegate
from tests.factories import create_contact


class TestFuzzyContactSearch(unittest.TestCase):
    """Exercise exact, subsequence, typo and missing-token matching without a parallel search implementation."""

    def test_scores_rank_exact_matches_above_subsequences_and_typos(self) -> None:
        """Search accepts small typos but cannot invent matches for unrelated tokens."""
        exact = fuzzy_match_score('alice', 'Alice')
        subsequence = fuzzy_match_score('alce', 'Alice')
        typo = fuzzy_match_score('alcie', 'Alice')
        self.assertIsInstance(exact, float)
        self.assertIsInstance(subsequence, float)
        self.assertIsInstance(typo, float)
        self.assertGreater(exact, subsequence)
        self.assertGreater(subsequence, typo)
        self.assertIsNotNone(fuzzy_match_score('fmly', 'Family'))
        self.assertIsNotNone(fuzzy_match_score('bbo', 'Bob'))
        for query, text in (('zzq', 'Alice'), ('zz', 'Bob'), ('bob', ''), ('alice zzq', 'Alice Smith')):
            with self.subTest(query=query):
                self.assertIsNone(fuzzy_match_score(query, text))
        self.assertEqual(fuzzy_match_score('   ', 'Alice'), 0.0)
        self.assertEqual(fuzzy_match_score('SMITH alice', 'Alice Smith'), 2.0)

    def test_highlights_follow_best_token_offsets_and_ignore_unmatched_queries(self) -> None:
        """Highlights select literal title positions and combine repeated/multiple query tokens."""
        self.assertEqual(fuzzy_highlight_indices('alce', 'Alice'), (0, 1, 3, 4))
        self.assertEqual(fuzzy_highlight_indices('smith ali', 'Alice Smith'), (0, 1, 2, 6, 7, 8, 9, 10))
        self.assertEqual(fuzzy_highlight_indices('alice alice', 'Alice'), (0, 1, 2, 3, 4))
        self.assertTrue(fuzzy_highlight_indices('alcie', 'Alice'))
        self.assertEqual(fuzzy_highlight_indices('zzq', 'Alice'), ())
        self.assertEqual(fuzzy_highlight_indices('', 'Alice'), ())


class TestShareContactDialog(unittest.TestCase):
    """Keep real list items, selection signals and controls up to the backend recipient boundary."""

    @classmethod
    def setUpClass(cls) -> None:
        """Retain the application for contact-sharing popovers."""
        cls.app = QApplication.instance() or QApplication([])

    def setUp(self) -> None:
        """Prepare distinct recipients, an ineligible contact and groups with mixed members."""
        self.shared = replace(contact_display_from_contact(create_contact()), can_be_group_member=True)
        self.bob = replace(contact_display_from_contact(create_contact('Bob')), can_be_group_member=True)
        self.carol = replace(contact_display_from_contact(create_contact('Carol')), can_be_group_member=True)
        self.pending = replace(contact_display_from_contact(create_contact('Pending')), can_be_group_member=False)
        self.contacts = [self.carol, self.pending, self.shared, self.bob]
        self.groups = [GroupDisplay('Friends', 'ABCD1234', (self.shared.address, self.bob.address, self.pending.address, self.carol.address), False, True),
                       GroupDisplay('Alone', 'SINGLE', (self.bob.address,), False, True),
                       GroupDisplay('Empty', 'EMPTY', (self.shared.address, self.pending.address), False, True)]
        self.owner = QWidget()
        self.owner.resize(1000, 800)
        self.owner.show()
        self.dialog = ShareContactDialog(self.owner, self.shared, self.contacts, self.groups, '#4f8cff')
        self.dialog.show()
        self.app.processEvents()

    def tearDown(self) -> None:
        """Delete the recipient picker with its owner after queued events finish."""
        self.app.processEvents()
        self.owner.close()
        self.owner.deleteLater()
        QCoreApplication.sendPostedEvents(None, QEvent.Type.DeferredDelete)

    def select(self, selector: str) -> None:
        """Use the result's selector to distinguish identical labels."""
        items = self.dialog._recipient_list
        for index in range(items.count()):
            item = items.item(index)
            if item.data(Qt.ItemDataRole.UserRole) == selector:
                items.setCurrentItem(item)
                return
        self.fail(f'Missing target {selector}')

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                           Styling / presentation                          │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_initial_picker_requires_selection_and_describes_only_the_shared_contact(self) -> None:
        """Opening a share picker cannot implicitly select or send to the first eligible recipient."""
        self.assertFalse(self.dialog._share_button.isEnabled())
        self.assertEqual(self.dialog.recipient_addresses, ())
        self.assertEqual(self.dialog.selected_target_title, '')
        self.assertTrue(self.dialog._status.isHidden())
        description = next(label for label in self.dialog.findChildren(QLabel) if label.text().startswith('Select who'))
        self.assertIn(self.shared.nick, description.text())
        self.assertEqual(description.textFormat(), Qt.TextFormat.PlainText)
        self.assertEqual(self.dialog._current_accent_color(), '#4f8cff')
        self.dialog.focus_search()
        self.assertIs(QApplication.focusWidget(), self.dialog._search)

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                             Backend connection                            │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_targets_exclude_shared_and_ineligible_contacts_and_filter_each_group_member(self) -> None:
        """Group sharing includes only eligible recipients and cannot send the contact its own card."""
        targets = self.dialog._targets
        self.assertEqual([target.title for target in targets], ['Bob', 'Carol', 'Alone', 'Friends'])
        self.assertEqual([target.recipient_addresses for target in targets],
                         [(self.bob.address,), (self.carol.address,), (self.bob.address,), (self.bob.address, self.carol.address)])
        self.assertEqual(targets[-1].meta, 'ABCD1234 - 2 recipients')
        self.assertEqual(targets[-2].meta, 'SINGLE - 1 recipient')
        self.assertTrue(all(self.shared.address not in target.recipient_addresses and self.pending.address not in target.recipient_addresses for target in targets))

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                     GUI interaction / state transitions                   │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_search_matches_names_with_typos_and_subsequences_without_searching_group_members(self) -> None:
        """Bob's membership cannot make Friends match Bob's name; each result retains its selector/highlights."""
        for query, selector, title in (('bbo', 'contact:' + self.bob.address, 'Bob'), ('frnds', 'group:ABCD1234', 'Friends')):
            with self.subTest(query=query):
                self.dialog._search.setText(query)
                self.assertEqual(self.dialog._recipient_list.count(), 1)
                item = self.dialog._recipient_list.item(0)
                self.assertEqual(item.data(Qt.ItemDataRole.UserRole), selector)
                self.assertEqual(item.data(RecipientListDelegate.TITLE_ROLE), title)
                self.assertTrue(item.data(RecipientListDelegate.TITLE_HIGHLIGHT_ROLE))
        self.dialog._search.setText('zzq')
        self.assertEqual(self.dialog._recipient_list.count(), 0)
        self.assertEqual(self.dialog._status.text(), 'No contacts or groups match the search.')
        self.assertFalse(self.dialog._share_button.isEnabled())
        self.dialog._search.setText('')
        self.assertEqual(self.dialog._recipient_list.count(), 4)

    def test_filter_preserves_selector_and_outer_block_but_clears_disappearing_selection(self) -> None:
        """List rebuilds must not reroute an existing recipient or release a caller's signal block."""
        self.select('contact:' + self.bob.address)
        changed = QSignalSpy(self.dialog._recipient_list.currentItemChanged)
        with QSignalBlocker(self.dialog._recipient_list):
            self.dialog._search.setText('bo')
            self.assertTrue(self.dialog._recipient_list.signalsBlocked())
            self.assertEqual(self.dialog.recipient_addresses, (self.bob.address,))
        self.assertFalse(self.dialog._recipient_list.signalsBlocked())
        self.assertEqual(changed.count(), 0)
        self.dialog._search.setText('carol')
        self.assertEqual(self.dialog.recipient_addresses, ())
        self.assertFalse(self.dialog._share_button.isEnabled())
        self.select('contact:' + self.carol.address)
        self.assertEqual(self.dialog._status.text(), 'Selected Carol (1 recipient).')
        self.dialog._search.setText('')
        self.select('group:ABCD1234')
        self.assertEqual(self.dialog._status.text(), 'Selected Friends (2 recipients).')

    def test_identical_contact_and_group_labels_do_not_change_selected_identity(self) -> None:
        """Search rebuilds distinguish full account/group selectors even when every title is identical."""
        contacts = [self.shared, replace(self.bob, nick='Same'), replace(self.carol, nick='Same')]
        groups = [replace(self.groups[0], name='Same')]
        dialog = ShareContactDialog(self.owner, self.shared, contacts, groups)
        for selector, recipients in (('contact:' + self.bob.address, (self.bob.address,)),
                                     ('contact:' + self.carol.address, (self.carol.address,)),
                                     ('group:ABCD1234', (self.bob.address, self.carol.address))):
            with self.subTest(selector=selector):
                dialog._search.setText('')
                item = next(dialog._recipient_list.item(row) for row in range(dialog._recipient_list.count())
                            if dialog._recipient_list.item(row).data(Qt.ItemDataRole.UserRole) == selector)
                dialog._recipient_list.setCurrentItem(item)
                dialog._search.setText('same')
                self.assertEqual(dialog.selected_target_title, 'Same')
                self.assertEqual(dialog.recipient_addresses, recipients)
                self.assertEqual(dialog._recipient_list.currentItem().data(Qt.ItemDataRole.UserRole), selector)

    def test_share_button_return_and_double_click_accept_exact_selected_target_once(self) -> None:
        """All three activation paths require selection and retain the group's exact filtered recipients."""
        for action in ('button', 'return', 'double'):
            with self.subTest(action=action):
                dialog = ShareContactDialog(self.owner, self.shared, self.contacts, self.groups)
                dialog.show()
                accepted = QSignalSpy(dialog.accepted)
                dialog._search.returnPressed.emit()
                self.assertEqual(accepted.count(), 0)
                item = dialog._recipient_list.item(3)
                dialog._recipient_list.setCurrentItem(item)
                if action == 'button':
                    dialog._share_button.click()
                elif action == 'return':
                    QTest.keyClick(dialog._search, Qt.Key.Key_Return)
                else:
                    dialog._recipient_list.itemDoubleClicked.emit(item)
                self.assertEqual(accepted.count(), 1)
                self.assertEqual(dialog.recipient_addresses, (self.bob.address, self.carol.address))
                self.assertEqual(dialog.selected_target_title, 'Friends')

    def test_empty_eligible_catalog_disables_acceptance_and_shows_clear_feedback(self) -> None:
        """An empty eligible catalog cannot accept a stale Return action."""
        dialog = ShareContactDialog(self.owner, self.shared, [self.shared, self.pending], self.groups[2:])
        self.assertEqual(dialog._status.text(), 'No eligible recipients are available.')
        self.assertFalse(dialog._share_button.isEnabled())
        accepted = QSignalSpy(dialog.accepted)
        dialog._search.returnPressed.emit()
        self.assertEqual(accepted.count(), 0)

    def test_escape_and_cancel_reject_without_accepting_a_recipient(self) -> None:
        """Cancellation cannot send a selected card or accept an unrelated key press."""
        accepted = QSignalSpy(self.dialog.accepted)
        rejected = QSignalSpy(self.dialog.rejected)
        QTest.keyClick(self.dialog, Qt.Key.Key_F1)
        self.assertEqual(rejected.count(), 0)
        QTest.keyClick(self.dialog, Qt.Key.Key_Escape)
        self.assertEqual(rejected.count(), 1)
        self.assertEqual(accepted.count(), 0)
        dialog = ShareContactDialog(self.owner, self.shared, self.contacts, self.groups)
        rejected = QSignalSpy(dialog.rejected)
        next(button for button in dialog.findChildren(QPushButton) if button.text() == 'Cancel').click()
        self.assertEqual(rejected.count(), 1)
