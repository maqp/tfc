"""Test Source-selected Receiver identities, unread ownership and deferred scroll restoration.

Copyright (C) 2013-2027  Markus Ottela
Licensed under the GNU GPL v3 or later.
"""

import os
import unittest

from dataclasses import replace
from datetime import datetime
from types import SimpleNamespace
from typing import cast
from unittest.mock import Mock, patch

os.environ.setdefault('QT_QPA_PLATFORM', 'offscreen')

from PySide6.QtCore import QCoreApplication, QEvent, Qt
from PySide6.QtWidgets import QApplication

from src.common.entities.window_uid import WindowUID
from src.common.statics import WinSelectHeader
from src.database.db_settings import Settings
from src.gui.common.settings.secondary_identifier_visibility import SecondaryIdentifierVisibility
from src.gui.receiver.backend_and_state.display_models import ConversationDisplay, FileReceptionDisplay, MessageDisplay, ReceiverProfileDisplay
from src.gui.receiver.backend_and_state.receiver_backend import ReceiverBackend
from src.gui.receiver.common import SYSTEM_LOG_UID
from src.gui.receiver.main_window.conversation_pane.conversation_selection import profiles_with_unread_counts
from src.gui.receiver.main_window.conversation_pane.ephemeral_msg_log_renderer import ReceiverEphemeralMsgLogMixin
from src.gui.receiver.main_window.navigation_pane.conversation_list import ReceiverProfileListDelegate
from src.gui.receiver.main_window.receiver_main_window import ReceiverMainWindow
from tests.factories import create_contact, nick_to_profile_pub_key


class TestConversationSelection(unittest.TestCase):
    """Keep real rows, selection signals and timer delivery while isolating backend catalogs and rendering."""

    @classmethod
    def setUpClass(cls) -> None:
        """Retain a Qt application for live Receiver widgets."""
        cls.app = QApplication.instance() or QApplication([])

    def setUp(self) -> None:
        """Prepare distinct contacts and a group owned by Work, plus Alice's separate Family identity."""
        self.page = ReceiverMainWindow()
        self.page.resize(1200, 800)
        self.page.show()
        self.app.processEvents()
        self.state = self.page._conversation_state
        self.work = nick_to_profile_pub_key('Work').public_bytes_raw.hex()
        self.family = nick_to_profile_pub_key('Family').public_bytes_raw.hex()
        self.alice = str(WindowUID.for_contact(create_contact()))
        self.bob = str(WindowUID.for_contact(create_contact('Bob')))
        self.family_alice = str(WindowUID.for_contact(create_contact(profile_name='Family')))
        self.group = '42' * 32
        self.rows = [ConversationDisplay(self.alice, 'Alice', 'contact', 'Alice detail', True, 'aaaaalong', self.work),
                     ConversationDisplay(self.bob, 'Bob', 'contact', 'Bob detail', True, 'bbbbblong', self.work),
                     ConversationDisplay(self.group, 'Work group', 'group', 'group detail', False, 'group-id', self.work)]
        self.profiles = [ReceiverProfileDisplay(self.work, 'Work', 'a' * 56, 'U:aaaaa', True, True),
                         ReceiverProfileDisplay(self.family, 'Family', 'b' * 56, 'U:bbbbb', False, False)]
        self.backend = Mock(spec=ReceiverBackend)
        self.backend.settings = cast(Settings, cast(object, SimpleNamespace(message_text_contrast=35)))
        self.backend.list_conversations.return_value = self.rows
        self.backend.list_profiles.return_value = self.profiles
        self.backend.conversation_profile_ids.return_value = {self.alice: self.work, self.bob: self.work,
                                                              self.group: self.work, self.family_alice: self.family}
        self.page._backend = self.backend
        self.render_patch = patch.object(ReceiverEphemeralMsgLogMixin, '_render_active_conversation')
        self.render = self.render_patch.start()
        self.addCleanup(self.render_patch.stop)

    def tearDown(self) -> None:
        """Destroy rows and transcript with the owning page."""
        self.app.processEvents()
        self.page.close()
        self.page.deleteLater()
        QCoreApplication.sendPostedEvents(None, QEvent.Type.DeferredDelete)

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                           Styling / presentation                          │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_catalog_rows_keep_identity_unread_icon_and_accessible_identifier_together(self) -> None:
        """Background Bob's count and account cannot appear on Alice or on the noncounting group."""
        self.state.unread_by_uid = {self.bob: 7, self.group: 4, self.family_alice: 3}
        self.state.contact_online_by_uid[self.bob] = True
        self.page.refresh_conversations(self.alice)
        for row, title, meta in ((0, 'Alice', 'aaaaa'), (1, 'Bob (7)', 'bbbbb'), (2, 'Work group', 'group-id')):
            item = self.page._conversations.item(row)
            self.assertEqual(item.data(Qt.ItemDataRole.UserRole), self.rows[row].uid)
            self.assertEqual(item.data(ReceiverProfileListDelegate.TITLE_ROLE), title)
            self.assertEqual(item.data(ReceiverProfileListDelegate.META_ROLE), meta)
            self.assertEqual(item.data(Qt.ItemDataRole.AccessibleTextRole), f'{title}, {meta}')
        self.assertEqual(self.page._conversations.item(0).icon().cacheKey(), self.page._offline_icon.cacheKey())
        self.assertEqual(self.page._conversations.item(1).icon().cacheKey(), self.page._online_icon.cacheKey())
        self.assertTrue(self.page._conversations.item(2).icon().isNull())
        self.assertNotIn(self.group, self.state.unread_by_uid)
        self.assertEqual(self.page._profiles.item(0).data(ReceiverProfileListDelegate.TITLE_ROLE), 'Work (7)')
        self.assertEqual(self.state.unread_by_uid[self.family_alice], 3)
        self.assertEqual(self.page._conversation_title.text(), 'Alice')
        self.assertEqual(self.page._conversation_meta.text(), 'aaaaa')
        self.assertFalse(self.page._system_log_indicator.isChecked())

    def test_identifier_visibility_covers_each_surface_with_detail_fallback_and_contact_truncation(self) -> None:
        """Privacy removes secondary identifiers from painted and accessible rows as well as headers."""
        for scope in SecondaryIdentifierVisibility:
            self.page._show_truncated_contact_address_in = scope
            self.page._show_group_id_in = scope
            for conversation, identifier in ((replace(self.rows[0], identifier=''), 'Alice'), (self.rows[2], 'group-id')):
                with self.subTest(scope=scope, uid=conversation.uid):
                    self.assertEqual(self.page._conversation_identifier_meta(conversation, contact_list=True),
                                     identifier if scope.shows_contact_list() else '')
                    self.assertEqual(self.page._conversation_identifier_meta(conversation, contact_list=False),
                                     identifier if scope.shows_conversation_header() else '')
                    item = self.page._conversation_list_item(conversation)
                    self.assertEqual(item.data(Qt.ItemDataRole.AccessibleTextRole),
                                     f'{conversation.name}, {identifier}' if scope.shows_contact_list() else conversation.name)
        self.page._show_truncated_contact_address_in = SecondaryIdentifierVisibility.HIDDEN
        self.page.refresh_conversations(self.bob)
        self.assertTrue(self.page._conversation_meta.isHidden())

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                     GUI interaction / state transitions                   │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_replicated_scopes_update_actual_list_and_header_without_crossing_profile_privacy(self) -> None:
        """Contact/group scope setters drive both surfaces, while profile privacy hides only profile accounts."""
        for scope in SecondaryIdentifierVisibility:
            self.page.set_contact_address_scope(scope.value)
            self.page.set_group_id_scope(scope.value)
            for uid, identifier in ((self.alice, 'aaaaa'), (self.group, 'group-id')):
                with self.subTest(scope=scope, uid=uid):
                    self.page.set_active_window(bytes.fromhex(uid))
                    item = self.page._conversations.currentItem()
                    list_meta = identifier if scope.shows_contact_list() else ''
                    header_meta = identifier if scope.shows_conversation_header() else ''
                    self.assertEqual(item.data(ReceiverProfileListDelegate.META_ROLE), list_meta)
                    self.assertEqual(self.page._conversation_meta.text(), header_meta)
                    self.assertEqual(self.page._conversation_meta.isVisible(), bool(header_meta))
                    self.assertEqual(self.page._profiles.item(0).data(ReceiverProfileListDelegate.META_ROLE), 'U:aaaaa')
        self.page.set_active_window(bytes.fromhex(self.alice))
        self.page.set_profile_address_scope('nowhere')
        self.assertEqual(self.page._profiles.item(0).data(ReceiverProfileListDelegate.META_ROLE), '')
        self.assertNotIn('U:aaaaa', self.page._profiles.item(0).data(Qt.ItemDataRole.AccessibleTextRole))
        self.assertEqual(self.page._conversations.currentItem().data(ReceiverProfileListDelegate.META_ROLE), 'aaaaa')
        self.page.set_profile_address_scope('profile_list')
        self.assertEqual(self.page._profiles.item(0).data(ReceiverProfileListDelegate.META_ROLE), 'U:aaaaa')

    def test_scoped_refresh_and_selection_clear_preserve_outer_signal_block(self) -> None:
        """A synchronized caller's signal block survives both row replacement and selection clearing."""
        self.state.active_uid = None
        self.page._conversations.blockSignals(True)
        self.page._clear_unread(None)
        self.page.refresh_conversations(self.bob, preserve_scroll=True)
        self.assertTrue(self.page._conversations.signalsBlocked())
        self.assertEqual(self.page._current_uid(), self.bob)
        self.assertFalse(self.state.preserve_selection_render_scroll)
        self.page.refresh_conversations()
        self.assertEqual(self.page._current_uid(), self.bob)
        self.page._clear_conversation_list_selection()
        self.assertTrue(self.page._conversations.signalsBlocked())
        self.assertIsNone(self.page._current_uid())
        self.page._conversations.blockSignals(False)
        self.page.refresh_conversations(self.alice)
        self.assertFalse(self.page._conversations.signalsBlocked())

    def test_deferred_scroll_restore_is_bound_to_uid_clamped_and_discarded_after_selection_changes(self) -> None:
        """A pending Alice restore cannot scroll Bob, and overlarge saved positions are clamped to layout bounds."""
        self.page._messages.setHtml('<p>message</p>' * 150)
        self.app.processEvents()
        scrollbar = self.page._messages.verticalScrollBar()
        self.assertGreater(scrollbar.maximum(), 100)
        self.state.active_uid = self.alice
        self.state.scroll_by_uid[self.alice] = 37
        self.page._restore_saved_scroll(self.alice)
        self.assertNotIn(self.alice, self.state.scroll_by_uid)
        self.app.processEvents()
        self.assertEqual(scrollbar.value(), 37)
        self.state.scroll_by_uid[self.alice] = scrollbar.maximum() + 100
        self.page._restore_saved_scroll(self.alice)
        self.app.processEvents()
        self.assertEqual(scrollbar.value(), scrollbar.maximum())
        self.state.scroll_by_uid[self.alice] = 15
        self.page._restore_saved_scroll(self.alice)
        self.state.active_uid = self.bob
        scrollbar.setValue(61)
        self.app.processEvents()
        self.assertEqual(scrollbar.value(), 61)
        self.page._restore_saved_scroll(self.bob)
        self.assertEqual(scrollbar.value(), 61)

    def test_return_to_scrolled_group_survives_deferred_transcript_layout(self) -> None:
        """The transcript's deferred layout must retain the group's saved viewport."""
        def render(*, preserve_scroll: bool = False) -> None:
            """Render distinct transcripts through the real deferred-layout path."""
            content = ('<p>group message</p>' * 150
                       if self.state.active_uid == self.group else '<p>contact message</p>')
            self.page._set_messages_html(content, preserve_scroll=preserve_scroll)

        self.render.side_effect = render
        self.page.set_active_window(bytes.fromhex(self.group))
        self.app.processEvents()
        scrollbar = self.page._messages.verticalScrollBar()
        self.assertGreater(scrollbar.maximum(), 0)
        scrollbar.setValue(37)
        self.page.set_active_window(bytes.fromhex(self.bob))
        self.app.processEvents()
        self.page.set_active_window(bytes.fromhex(self.group))
        self.app.processEvents()
        self.assertEqual(scrollbar.value(), 37)

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                             Backend connection                            │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_source_selection_clears_only_target_unread_and_renders_once_with_correct_metadata(self) -> None:
        """Selecting Bob must not load Alice's state or cause recursive refresh/render cascades."""
        self.state.unread_by_uid = {self.alice: 2, self.bob: 7, self.family_alice: 3}
        self.page.set_active_window(bytes.fromhex(self.bob))
        self.assertEqual(self.state.active_uid, self.bob)
        self.assertEqual(self.page._current_uid(), self.bob)
        self.assertEqual(self.state.unread_by_uid, {self.alice: 2, self.family_alice: 3})
        self.assertEqual(self.page._conversation_title.text(), 'Bob')
        self.assertEqual(self.page._conversation_meta.text(), 'bbbbb')
        self.render.assert_called_once_with(preserve_scroll=False)
        self.backend.list_conversations.assert_called_once_with()
        self.assertEqual(self.page._profiles.item(0).data(ReceiverProfileListDelegate.TITLE_ROLE), 'Work (2)')
        self.assertEqual(self.page._profiles.item(1).data(ReceiverProfileListDelegate.TITLE_ROLE), 'Family (3)')
        self.render.reset_mock()
        self.page.set_active_window(bytes.fromhex(self.bob))
        self.render.assert_called_once_with(preserve_scroll=True)

    def test_profile_replacement_same_contact_name_cannot_retain_other_profiles_uid_or_metadata(self) -> None:
        """Family Alice is a separate authenticated window, even when its visible name matches Work Alice."""
        self.page.set_active_window(bytes.fromhex(self.alice))
        self.backend.list_conversations.return_value = [replace(self.rows[0], uid=self.family_alice, profile_pub_key=self.family,
                                                                 identifier='ffffflong')]
        self.backend.list_profiles.return_value = [replace(p, active=p.profile_pub_key == self.family) for p in self.profiles]
        self.page.set_active_window(bytes.fromhex(self.family_alice))
        self.assertEqual(self.page._current_uid(), self.family_alice)
        self.assertEqual(self.state.active_uid, self.family_alice)
        self.assertEqual(set(self.state.conversations_by_uid), {self.family_alice})
        self.assertEqual(self.page._conversation_meta.text(), 'fffff')
        self.assertEqual(self.page._profiles.currentItem().data(Qt.ItemDataRole.UserRole), self.family)

    def test_system_log_selection_and_absent_catalog_target_clear_stale_contact_surfaces(self) -> None:
        """Only the special Source header selects System Log; a removed contact yields the neutral empty pane."""
        self.page.set_active_window(bytes.fromhex(self.alice))
        self.page.set_active_window(cast(bytes, cast(object, WinSelectHeader.SYSTEM_MESSAGES.value)))
        self.assertEqual(self.state.active_uid, SYSTEM_LOG_UID)
        self.assertIsNone(self.page._current_uid())
        self.assertTrue(self.page._system_log_indicator.isChecked())
        self.page.set_active_window(cast(bytes, cast(object, WinSelectHeader.SYSTEM_MESSAGES.value)))
        self.backend.list_conversations.return_value = []
        self.page.set_active_window(bytes.fromhex(self.bob))
        self.assertIsNone(self.state.active_uid)
        self.assertEqual(self.page._conversation_title.text(), 'No contact selected')
        self.assertFalse(self.page._conversation_title._managed_notice_enabled)
        self.assertTrue(self.page._conversation_meta.isHidden())
        self.assertIn('No conversation selected.', self.page._messages.toPlainText())
        self.assertFalse(self.page._system_log_indicator.isChecked())
        self.backend.list_conversations.return_value = self.rows
        self.page.set_active_window(bytes.fromhex(self.bob))
        self.assertEqual(self.state.active_uid, self.bob)

    def test_missing_backend_and_programmatic_deselection_clear_catalog_and_selection(self) -> None:
        """A page without an authenticated backend cannot retain contact/profile rows or displayed identity."""
        self.page.refresh_conversations(self.alice)
        self.page._conversations.setCurrentRow(-1)
        self.assertIsNone(self.state.active_uid)
        self.page._backend = None
        self.page.refresh_conversations()
        self.assertEqual(self.state.conversations_by_uid, {})
        self.assertEqual(self.page._conversations.count(), 0)
        self.assertEqual(self.page._profiles.count(), 0)
        self.page.clear_active_conversation_selection()
        self.assertIsNone(self.page._current_uid())

    def test_ephemeral_reset_removes_only_target_caches_and_refreshes_selected_contact(self) -> None:
        """Clearing Work Alice preserves Family Alice's messages, import code, history, counts and transfers."""
        message = MessageDisplay(datetime(2026, 1, 2), 'Alice', 'message', False, False, False)
        for uid in (self.alice, self.family_alice):
            self.state.live_messages_by_uid[uid] = [message]
            self.state.history_load_count_by_uid[uid] = 5
            self.state.confirmation_code_by_uid[uid] = message
            self.state.unread_by_uid[uid] = 3
            transfer = FileReceptionDisplay(uid, uid, 'Alice', 'file', '', 0.5, 1, 2)
            self.state.multicast_file_receptions[uid] = transfer
        self.state.active_uid = self.alice
        self.page.reset_ephemeral_message_log(self.alice)
        for mapping in (self.state.live_messages_by_uid, self.state.history_load_count_by_uid,
                        self.state.confirmation_code_by_uid, self.state.unread_by_uid, self.state.multicast_file_receptions):
            self.assertEqual(set(mapping), {self.family_alice})
        self.assertEqual(self.state.active_uid, self.alice)
        self.render.assert_called_once_with(preserve_scroll=True)
        self.render.reset_mock()
        self.page.reset_ephemeral_message_log(self.family_alice)
        self.assertEqual(self.state.active_uid, self.alice)
        self.assertEqual(self.page._current_uid(), self.alice)
        self.assertEqual(self.page._conversation_title.text(), 'Alice')
        self.render.assert_called_once_with(preserve_scroll=True)
        self.assertEqual(self.state.live_messages_by_uid, {})
        self.state.system_log_messages = [message]
        self.page.reset_ephemeral_message_log(SYSTEM_LOG_UID)
        self.assertEqual(self.state.system_log_messages, [])
        self.state.active_uid = SYSTEM_LOG_UID
        self.state.system_log_messages = [message]
        self.page.reset_ephemeral_message_log(SYSTEM_LOG_UID)
        self.assertEqual(self.state.system_log_messages, [])

    def test_deleted_conversations_discard_private_caches_and_clear_only_deleted_selection(self) -> None:
        """Forget deleted identities while retaining live identities and System Log selection."""
        message = MessageDisplay(datetime(2026, 1, 2), 'Alice', 'message', False, False, False)
        for uid in (self.alice, self.bob):
            self.state.live_messages_by_uid[uid] = [message]
            self.state.history_load_count_by_uid[uid] = 2
            self.state.confirmation_code_by_uid[uid] = message
            self.state.unread_by_uid[uid] = 3
            self.state.scroll_by_uid[uid] = 40
            self.state.contact_online_by_uid[uid] = True
            self.state.contact_status_ts_by_uid[uid] = message.timestamp
            self.state.pending_history_notice_uids.add(uid)
            self.state.multicast_file_receptions[uid] = FileReceptionDisplay(uid, uid, 'Alice', 'file', '', 0.5, 1, 2)
        self.state.active_uid = self.bob
        self.page.discard_deleted_conversations({self.bob})
        for cache in (self.state.live_messages_by_uid, self.state.history_load_count_by_uid,
                      self.state.confirmation_code_by_uid, self.state.unread_by_uid, self.state.scroll_by_uid,
                      self.state.contact_online_by_uid, self.state.contact_status_ts_by_uid,
                      self.state.multicast_file_receptions):
            self.assertEqual(set(cache), {self.bob})
        self.assertEqual(self.state.pending_history_notice_uids, {self.bob})
        self.assertEqual(self.state.active_uid, self.bob)
        self.state.active_uid = SYSTEM_LOG_UID
        self.page.discard_deleted_conversations(set())
        self.assertEqual(self.state.active_uid, SYSTEM_LOG_UID)
        self.state.active_uid = self.alice
        self.page.discard_deleted_conversations(set())
        self.assertIsNone(self.state.active_uid)
        self.assertIn('No conversation selected.', self.page._messages.toPlainText())
        self.page.discard_deleted_conversations(set())

    def test_unread_aggregation_uses_profile_key_and_ignores_unknown_windows_without_mutating_profiles(self) -> None:
        """An unknown UID cannot contribute to another profile's trusted unread counter."""
        aggregated = profiles_with_unread_counts(self.profiles, {self.alice: self.work, self.bob: self.work, self.family_alice: self.family},
                                                 {self.alice: 1, self.bob: 2, self.family_alice: 5, 'unknown': 99})
        self.assertEqual([p.unread_count for p in aggregated], [3, 5])
        self.assertEqual([p.unread_count for p in self.profiles], [0, 0])
        self.assertEqual([p.profile_pub_key for p in aggregated], [self.work, self.family])


if __name__ == '__main__':
    unittest.main()
