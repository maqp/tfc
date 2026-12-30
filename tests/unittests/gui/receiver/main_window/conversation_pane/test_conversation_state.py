"""Test Receiver conversation state defaults and isolation of sensitive session data.

Copyright (C) 2013-2027  Markus Ottela
Licensed under the GNU GPL v3 or later.
"""

import unittest

from datetime import datetime

from src.common.entities.window_uid import WindowUID
from src.gui.receiver.backend_and_state.display_models import ConversationDisplay, FileReceptionDisplay, FileTransferDisplay, MessageDisplay
from src.gui.receiver.common import SYSTEM_LOG_UID
from src.gui.receiver.main_window.conversation_pane.conversation_state import ReceiverConversationState
from tests.factories import create_contact


class TestReceiverConversationState(unittest.TestCase):
    """Protect independent defaults for state that must not leak between pages or authenticated sessions."""

    def setUp(self) -> None:
        """Use the same remote Alice owned by two profiles with distinct composite conversation UIDs."""
        self.work, self.family = [
            ConversationDisplay(str(WindowUID.for_contact(create_contact(profile_name=profile))),
                                f'{profile} Alice', 'contact', '', True)
            for profile in ('Work', 'Family')
        ]
        self.now = datetime(2026, 1, 1)
        self.message = MessageDisplay(self.now, 'Alice', 'private message', False, False, False)
        self.code = MessageDisplay(self.now, 'System', 'Confirmation code: a1', False, True, False)

    def assert_empty_session(self, state: ReceiverConversationState) -> None:
        """New state has no earlier identity, transcript, code, history notice or file snapshot."""
        self.assertEqual(state.active_uid, SYSTEM_LOG_UID)
        self.assertIsNone(state.rendered_transcript_html)
        self.assertFalse(state.preserve_selection_render_scroll)
        for collection in (state.conversations_by_uid, state.rendered_messages, state.system_log_messages,
                           state.file_transfers, state.multicast_file_receptions, state.live_messages_by_uid,
                           state.history_load_count_by_uid, state.pending_history_notice_uids,
                           state.confirmation_code_by_uid, state.unread_by_uid, state.scroll_by_uid,
                           state.contact_online_by_uid, state.contact_status_ts_by_uid):
            self.assertFalse(collection)

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                     GUI interaction / state transitions                   │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_default_state_starts_in_empty_system_log(self) -> None:
        """A new Receiver page cannot display prior authenticated contact state."""
        self.assert_empty_session(ReceiverConversationState())

    def test_mutating_one_page_does_not_populate_another_pages_default_collections(self) -> None:
        """All mutable defaults must belong to one state instance, including confirmation codes and transfer snapshots."""
        state, other = ReceiverConversationState(), ReceiverConversationState()
        uid = self.work.uid
        state.conversations_by_uid[uid] = self.work
        state.active_uid = uid
        state.rendered_messages.append(self.message)
        state.rendered_transcript_html = '<p>private message</p>'
        state.system_log_messages.append(self.code)
        state.file_transfers.append(FileTransferDisplay('private.txt', '100 B', 'Alice', 'Pending', 20, uid))
        state.multicast_file_receptions['transfer-1'] = FileReceptionDisplay('transfer-1', uid, 'Alice', 'private.txt',
                                                                          '100 B', 20, 20, 100, self.now)
        state.live_messages_by_uid[uid] = [self.message]
        state.history_load_count_by_uid[uid] = 50
        state.pending_history_notice_uids.add(uid)
        state.confirmation_code_by_uid[uid] = self.code
        state.unread_by_uid[uid] = 2
        state.scroll_by_uid[uid] = 120
        state.contact_online_by_uid[uid] = True
        state.contact_status_ts_by_uid[uid] = self.now
        state.preserve_selection_render_scroll = True
        self.assert_empty_session(other)
        self.assert_empty_session(ReceiverConversationState())
        self.assertIs(state.confirmation_code_by_uid[uid], self.code)
        self.assertEqual(state.rendered_messages, [self.message])

    def test_explicit_initial_state_preserves_composite_owners_and_unselected_state(self) -> None:
        """Same-remote contacts from different profiles remain separate across message, confirmation and unread maps."""
        family_message = MessageDisplay(self.now, 'Alice', 'Family private message', False, False, False)
        family_code = MessageDisplay(self.now, 'System', 'Confirmation code: f2', False, True, False)
        state = ReceiverConversationState(
            conversations_by_uid={row.uid: row for row in (self.work, self.family)},
            active_uid=None,
            live_messages_by_uid={self.work.uid: [self.message], self.family.uid: [family_message]},
            confirmation_code_by_uid={self.work.uid: self.code, self.family.uid: family_code},
            unread_by_uid={self.work.uid: 2, self.family.uid: 7},
        )
        self.assertIsNone(state.active_uid)
        self.assertNotEqual(self.work.uid, self.family.uid)
        self.assertIs(state.conversations_by_uid[self.work.uid], self.work)
        self.assertIs(state.conversations_by_uid[self.family.uid], self.family)
        self.assertEqual(state.live_messages_by_uid[self.work.uid], [self.message])
        self.assertEqual(state.live_messages_by_uid[self.family.uid], [family_message])
        self.assertIs(state.confirmation_code_by_uid[self.work.uid], self.code)
        self.assertIs(state.confirmation_code_by_uid[self.family.uid], family_code)
        self.assertEqual((state.unread_by_uid[self.work.uid], state.unread_by_uid[self.family.uid]), (2, 7))
        state.live_messages_by_uid[self.work.uid].clear()
        self.assertEqual(state.live_messages_by_uid[self.family.uid], [family_message])


if __name__ == '__main__':
    unittest.main()
