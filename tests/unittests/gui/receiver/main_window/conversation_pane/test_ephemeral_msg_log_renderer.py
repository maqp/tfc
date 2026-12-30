"""Test Receiver transcript identity, escaping, history/live merging and owned scroll callbacks.

Copyright (C) 2013-2027  Markus Ottela
Licensed under the GNU GPL v3 or later.
"""

import os
import unittest

from dataclasses import replace
from datetime import datetime, timedelta
from types import SimpleNamespace
from typing import cast, ClassVar
from unittest.mock import call, Mock, patch

os.environ.setdefault('QT_QPA_PLATFORM', 'offscreen')

from PySide6.QtCore import QAbstractAnimation, QCoreApplication, QEvent, QPoint, Qt
from PySide6.QtGui import QFont
from PySide6.QtTest import QSignalSpy, QTest
from PySide6.QtWidgets import QApplication, QLabel

from src.backend.receiver.files.contact_file_reception import PendingFileNotice
from src.common.entities.message_revision import MessageRevision
from src.common.entities.window_uid import WindowUID
from src.common.statics import FieldLength, SECURITY_THREAT_PREFIX
from src.common.types_custom import BytesMessageID
from src.database.db_settings import Settings
from src.gui.common.message_bubbles import MESSAGE_EXPIRY_LINK_PREFIX, message_revisions_link
from src.gui.common.message_history_popover import MessageHistoryNotFoundPopover
from src.gui.common.message_revisions_dialog import MessageRevisionsDialog
from src.gui.common.rounded_bubble_text_edit import RoundedBubbleTextEdit
from src.gui.receiver.backend_and_state.display_models import ConversationDisplay, FileReceptionDisplay, MessageDisplay
from src.gui.receiver.backend_and_state.event_models import ReceiverConversationEvent, ReceiverEmptyLogEvent, ReceiverHistoryLoadEvent, ReceiverMessageSearchEvent
from src.gui.receiver.backend_and_state.receiver_backend import ReceiverBackend
from src.gui.receiver.main_window.conversation_pane.conversation_selection import ReceiverConversationSelectionMixin
from src.gui.receiver.main_window.conversation_pane.ephemeral_msg_log_renderer import ReceiverEphemeralMsgLogMixin
from src.gui.receiver.main_window.conversation_pane.message_search_popover import ReceiverMessageSearchPopover
from src.gui.receiver.main_window.conversation_pane.system_log_view import ReceiverSystemLogViewMixin
from src.gui.receiver.main_window.receiver_main_window import ReceiverMainWindow
from tests.factories import create_contact


class TestReceiverTranscriptRenderer(unittest.TestCase):
    """Use the complete Receiver widget graph and isolate only backend history/catalog data."""

    app: ClassVar[QApplication]

    @classmethod
    def setUpClass(cls) -> None:
        """Retain an application for real HTML documents and queued Qt callbacks."""
        cls.app = cast(QApplication, QApplication.instance() or QApplication([]))

    def setUp(self) -> None:
        """Prepare distinct Alice/Bob windows and Alice's separate Family profile identity."""
        self.page = ReceiverMainWindow()
        self.page.resize(1000, 700)
        self.page.show()
        self.app.processEvents()
        self.state = self.page._conversation_state
        self.alice = str(WindowUID.for_contact(create_contact()))
        self.bob = str(WindowUID.for_contact(create_contact('Bob')))
        self.family = str(WindowUID.for_contact(create_contact(profile_name='Family')))
        self.group = '42' * 32
        self.rows = [ConversationDisplay(self.alice, 'Alice', 'contact', '', True),
                     ConversationDisplay(self.bob, 'Bob', 'contact', '', True),
                     ConversationDisplay(self.group, 'Friends', 'group', '', False)]
        self.backend = Mock(spec=ReceiverBackend)
        self.backend.settings = cast(Settings, cast(object, SimpleNamespace(message_text_contrast=35)))
        self.backend.list_profiles.return_value = []
        self.backend.list_conversations.return_value = self.rows
        self.backend.conversation_profile_ids.return_value = {}
        self.backend.conversation_by_uid.return_value = ConversationDisplay(self.family, 'Family Alice', 'contact', '', True)
        self.backend.load_message_history.return_value = []
        self.page._backend = self.backend
        self.state.active_uid = self.alice
        self.state.conversations_by_uid = {row.uid: row for row in self.rows}
        self.page._conversation_title.setText('Alice')
        self.timestamp = datetime(2026, 1, 2, 12)
        self.message = MessageDisplay(self.timestamp, 'Alice', 'Alice message', False, False, False)
        self.code = MessageDisplay(self.timestamp + timedelta(seconds=1), 'System', 'Confirmation code (to Transmitter): AB', False, True, False)

    def tearDown(self) -> None:
        """Dispose of transcript and notices with their owning page."""
        self.app.processEvents()
        self.page.close()
        self.page.deleteLater()
        QCoreApplication.sendPostedEvents(None, QEvent.Type.DeferredDelete)

    def long_messages(self) -> list[MessageDisplay]:
        """Supply enough real message rows for an intentionally scrolled transcript."""
        return [replace(self.message, timestamp=self.timestamp + timedelta(seconds=index), content=f'Message {index} ' * 12)
                for index in range(60)]

    def search_results(self) -> list[MessageDisplay]:
        """Read result rows from the open Receiver popover."""
        popover = self.page._message_search_handle.popover
        if not isinstance(popover, ReceiverMessageSearchPopover):
            self.fail('Expected a Receiver message search popover.')
        messages: list[MessageDisplay] = [popover.results.item(index).data(Qt.ItemDataRole.UserRole)
                                        for index in range(popover.results.count())]
        return messages

    def test_search_filters_session_messages_and_includes_full_history_only_when_requested(self) -> None:
        """Keep sent/received text and whispers while excluding unrelated rows and expired plaintext."""
        incoming = replace(self.message, content='Straße <tag> & onion 🧅')
        outgoing = replace(incoming, timestamp=self.timestamp + timedelta(seconds=1), sender='You', is_from_user=True)
        whisper  = replace(incoming, timestamp=self.timestamp + timedelta(seconds=2), whisper=True)
        stored   = replace(incoming, timestamp=self.timestamp - timedelta(days=1))
        excluded = [replace(incoming, content='unrelated'), replace(incoming, system=True),
                    replace(incoming, event=True), replace(incoming, file_name='STRASSE.txt'),
                    replace(incoming, delete_at=int(self.timestamp.timestamp()) - 1)]
        self.state.live_messages_by_uid[self.alice] = [incoming, outgoing, whisper, *excluded]
        self.state.live_messages_by_uid[self.bob] = [replace(incoming, sender='Bob')]
        self.backend.load_message_history.return_value = [stored, incoming]

        with patch('src.gui.receiver.main_window.conversation_pane.ephemeral_msg_log_renderer.time.time',
                   return_value=int(self.timestamp.timestamp())):
            self.page.apply_message_search_events([ReceiverMessageSearchEvent(self.alice, 'STRASSE', False)])
            self.assertEqual(self.search_results(), [incoming, outgoing, whisper])
            self.backend.load_message_history.assert_not_called()
            self.page.apply_message_search_events([ReceiverMessageSearchEvent(self.alice, 'STRASSE', True)])
            self.assertEqual(self.search_results(), [stored, incoming, outgoing, whisper])
            self.backend.load_message_history.assert_called_with(self.alice, 0, since=None)
            self.assertEqual(self.state.history_load_count_by_uid[self.alice], 0)
            self.page.apply_message_search_events([ReceiverMessageSearchEvent(self.alice, 'STRASSE', False)])
            self.assertEqual(self.search_results(), [incoming, outgoing, whisper])

    def test_search_keeps_profiles_groups_and_literal_empty_queries_separate(self) -> None:
        """Select the requested UID and match literal Unicode and markup without broadening an empty search."""
        self.rows.append(ConversationDisplay(self.family, 'Family Alice', 'contact', '', True))
        for uid in (self.alice, self.family, self.group):
            self.state.live_messages_by_uid[uid] = [replace(self.message, content=f'needle <tag> 🧅 {uid}')]
        for uid in (self.alice, self.family, self.group):
            with self.subTest(uid=uid):
                self.page.apply_message_search_events([ReceiverMessageSearchEvent(uid, '<tag> 🧅', False)])
                self.assertEqual(self.state.active_uid, uid)
                self.assertEqual(self.search_results(), self.state.live_messages_by_uid[uid])
                for term in ('', '.*', 'not present'):
                    self.page.apply_message_search_events([ReceiverMessageSearchEvent(uid, term, False)])
                    self.assertEqual(self.search_results(), [])

    def test_search_without_backend_or_confirmed_conversation_does_not_show_results(self) -> None:
        """Ignore detached and deleted conversations rather than opening another conversation's results."""
        with patch.object(self.page, 'show_message_search_results') as show_results:
            self.page.apply_message_search_events([])
            self.page._backend = None
            self.page.apply_message_search_events([ReceiverMessageSearchEvent(self.alice, 'needle', True)])
            self.page._backend = self.backend
            self.backend.list_conversations.return_value = []
            self.page.apply_message_search_events([ReceiverMessageSearchEvent(self.alice, 'needle', False)])
            show_results.assert_not_called()
        self.backend.load_message_history.assert_not_called()
        self.assertIsNone(self.page._message_search_handle.popover)

    def test_search_navigation_errors_report_failure_without_exposing_the_query(self) -> None:
        """Translate expected navigation failures into a generic GUI-local error."""
        query = 'Private search query'
        for error_type in (KeyError, OSError, RuntimeError, ValueError):
            with self.subTest(error_type=error_type):
                with patch.object(cast(ReceiverConversationSelectionMixin, self.page), 'set_active_window',
                                  side_effect=error_type(query)):
                    self.page.apply_message_search_events([ReceiverMessageSearchEvent(self.alice, query, False)])
                self.assertEqual(self.state.system_log_messages[-1].content, 'Could not search message history.')
                self.assertIsNone(self.page._message_search_handle.popover)

    def test_search_clicks_jump_to_distinct_identical_messages_and_start_the_bubble_pulse(self) -> None:
        """Resolve the selected row even when an earlier message has the same body."""
        messages = self.long_messages()
        for index in (10, 41):
            messages[index] = replace(messages[index], content='Repeated needle')
        self.state.live_messages_by_uid[self.alice] = messages
        first_scroll = 0
        for index in (10, 41):
            with self.subTest(index=index):
                self.page.apply_message_search_events([ReceiverMessageSearchEvent(self.alice, 'needle', False)])
                self.app.processEvents()
                self.assertEqual(self.search_results(), [messages[10], messages[41]])
                popover = self.page._message_search_handle.popover
                if not isinstance(popover, ReceiverMessageSearchPopover):
                    self.fail('Expected a Receiver message search popover.')
                scrollbar = self.page._messages.verticalScrollBar()
                before = scrollbar.value()
                self.page.jump_to_search_message(replace(messages[index], timestamp=self.timestamp - timedelta(days=1)))
                self.assertIs(self.page._message_search_handle.popover, popover)
                self.assertEqual(scrollbar.value(), before)

                item = popover.results.item(0 if index == 10 else 1)
                transcript = cast(RoundedBubbleTextEdit, self.page._messages)
                with patch.object(transcript, 'highlight_message', wraps=transcript.highlight_message) as highlight:
                    QTest.mouseClick(popover.results.viewport(), Qt.MouseButton.LeftButton,
                                     pos=popover.results.visualItemRect(item).center())
                    highlight.assert_called_once_with(f'message-search-{index}')
                self.app.processEvents()
                self.assertIsNone(self.page._message_search_handle.popover)
                self.assertIsNotNone(self.page._messages._message_highlight_frame)
                self.assertEqual(self.page._messages._message_highlight_animation.state(), QAbstractAnimation.State.Running)
                if index == 10:
                    first_scroll = scrollbar.value()
                else:
                    self.assertGreater(scrollbar.value(), first_scroll + 500)

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                           Styling / presentation                          │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_directional_bubbles_escape_content_and_include_sender_only_in_group_windows(self) -> None:
        """Untrusted markup is literal text; incoming/outgoing and whisper styles stay attached to each message."""
        incoming = replace(self.message, sender='Alice <img>', content='text <script>\nsecond & line', whisper=True)
        for uid, group in ((self.alice, False), (self.group, True)):
            self.state.active_uid = uid
            for message in (incoming, replace(incoming, is_from_user=True)):
                with self.subTest(uid=uid, outgoing=message.is_from_user):
                    fragment = self.page._message_fragment(message)
                    self.assertIn('text &lt;script&gt;<br>second &amp; line', fragment)
                    self.assertNotIn('<script>', fragment)
                    self.assertEqual('Alice &lt;img&gt;' in fragment, group)
                    self.assertIn('align="right"' if message.is_from_user else 'align="left"', fragment)
                    self.assertIn(' dashed ', fragment)
        self.state.active_uid = None
        self.assertFalse(self.page._active_conversation_is_group())
        self.state.active_uid = self.family
        self.assertFalse(self.page._active_conversation_is_group())

    def test_expiry_icon_uses_each_incoming_messages_deadline_in_contact_and_group_windows(self) -> None:
        """Show a hoverable hourglass only on timed text received from contacts."""
        deadline = 2000000000
        for uid in (self.alice, self.group):
            self.state.active_uid = uid
            for outgoing in (False, True):
                for delete_at in (0, deadline, deadline + 60):
                    with self.subTest(uid=uid, outgoing=outgoing, delete_at=delete_at):
                        message = replace(self.message, is_from_user=outgoing, delete_at=delete_at)
                        fragment = self.page._message_fragment(message)
                        self.page._messages.setHtml(fragment)
                        document = self.page._messages.document()
                        icon = document.find('\u231b')
                        if delete_at and not outgoing:
                            self.assertFalse(icon.isNull())
                            self.assertEqual(icon.charFormat().anchorHref(),
                                             f'{MESSAGE_EXPIRY_LINK_PREFIX}{delete_at}')
                        else:
                            self.assertTrue(icon.isNull())
                            self.assertNotIn(MESSAGE_EXPIRY_LINK_PREFIX, fragment)

        for message in (replace(self.message, system=True, delete_at=deadline),
                        replace(self.message, event=True, delete_at=deadline)):
            with self.subTest(system=message.system, event=message.event):
                self.assertNotIn(MESSAGE_EXPIRY_LINK_PREFIX, self.page._message_fragment(message))

    def test_system_events_threats_and_confirmation_codes_escape_values_without_becoming_bubbles(self) -> None:
        """System warnings remain visible and codes get an isolated literal-text presentation."""
        warning = replace(self.message, system=True, sender='System <tag>', content=SECURITY_THREAT_PREFIX + '<danger>')
        fragment = self.page._message_fragment(warning)
        self.assertIn('&lt;danger&gt;', fragment)
        self.assertIn('System &lt;tag&gt;', fragment)
        self.assertIn('color:', fragment)
        ordinary = self.page._message_fragment(replace(self.message, event=True))
        self.assertIn('<b>Alice:</b> Alice message', ordinary)
        for prefix in ('', 'Keys imported <safely>\n'):
            code = replace(self.code, content=prefix + 'Confirmation code (to Transmitter): <AB&>')
            rendered = self.page._message_fragment(code)
            self.assertIn('&lt;AB&amp;&gt;', rendered)
            self.assertIn('font-size:20pt', rendered)
            self.assertEqual('Keys imported &lt;safely&gt;' in rendered, bool(prefix))
        self.assertIsNone(self.page._confirmation_code_fragment(replace(self.code, system=False), 'time', 'sender'))

    def test_received_files_and_progress_keep_exact_metadata_links_and_group_sender(self) -> None:
        """Filename/size/sender markup is escaped and file paths are encoded into Receiver reveal links."""
        self.state.active_uid = self.group
        file_message = replace(self.message, event=True, sender='Bob <b>', content='Stored file from Bob',
                               file_name='<archive>.zip', file_size='2 & MB', file_path='/received_files/Bob/private file.zip')
        fragment = self.page._message_fragment(file_message)
        self.assertIn('&lt;archive&gt;.zip', fragment)
        self.assertIn('2 &amp; MB', fragment)
        self.assertIn('Bob &lt;b&gt;', fragment)
        self.assertIn('rx-received-file:%2Freceived_files%2FBob%2Fprivate%20file.zip', fragment)
        self.assertNotIn('Stored file from', fragment)
        self.assertIn('Received on ', fragment)
        without_path = cast(str, self.page._received_file_fragment(replace(file_message, file_path=None, file_size=None)))
        self.assertIsInstance(without_path, str)
        self.assertNotIn('rx-received-file:', without_path)
        self.assertIsNone(self.page._received_file_fragment(replace(file_message, event=False)))
        self.assertIsNone(self.page._received_file_fragment(replace(file_message, file_name=None)))
        for percent, name, size, timestamp, expected in ((-0.1, 'Receiving file', '', None, '0.00%'),
                                                        (1.2, '<private>.zip', '2 & MB', self.timestamp, '100.00%')):
            reception = FileReceptionDisplay('transfer', self.group, 'Bob <b>', name, size, percent, 2, 8, timestamp)
            rendered = self.page._file_reception_fragment(reception)
            self.assertIn(expected, rendered)
            self.assertEqual('&lt;private&gt;.zip' in rendered, bool(size))
            self.assertEqual('2 &amp; MB' in rendered, bool(size))
            self.assertNotIn('tfc-timestamp:', rendered)
            self.assertIn('Bob &lt;b&gt;', rendered)

    def test_pending_file_card_shows_approval_for_the_active_conversation(self) -> None:
        """Display the active contact's pending file and reserve space for its buttons."""
        active_file = PendingFileNotice(b'active-file', self.alice, self.timestamp, '<draft>.txt', '32 B')
        other_file  = PendingFileNotice(b'other-file', self.bob, self.timestamp, 'other.txt', '64 B')
        self.page.set_file_transfer_status([active_file, other_file])

        view = self.page._messages
        text = view.toPlainText()
        self.assertIn('File awaiting approval', text)
        self.assertIn('<draft>.txt', text)
        self.assertIn('32 B', text)
        self.assertNotIn('other.txt', text)
        self.assertNotIn('100.00%', text)
        self.assertFalse(view._session_placeholder.isVisible())

        rendered_html = self.state.rendered_transcript_html or ''
        self.assertIn(view.file_approval_html(active_file.file_id), rendered_html)
        self.assertNotIn(view.file_approval_row_name(other_file.file_id), rendered_html)

    def test_file_bubble_hides_the_progress_bar_at_completion(self) -> None:
        """Retain the filename and size, center progress, and left-align the receipt time."""
        reception = FileReceptionDisplay('transfer', self.alice, 'Alice', 'archive.zip', '2 MB', 0.25, 2, 8,
                                         self.timestamp)
        saved     = replace(self.message, event=True, file_name=reception.file_name, file_size=reception.size)
        view      = self.page._messages

        self.page.apply_file_reception_progress([reception])
        active_html = self.state.rendered_transcript_html or ''
        active_text = view.toPlainText()
        self.assertIn('25.00%', active_text)
        self.assertNotIn('Received on', active_text)
        bar_position = active_html.index('<td width="25%" height="5"')
        self.assertLess(active_html.index('2 MB'), bar_position)
        self.assertLess(bar_position, active_html.index('25.00%'))

        self.page.apply_file_reception_progress([replace(reception, percent=0.999999)])
        nearly_done_html = self.state.rendered_transcript_html or ''
        self.assertIn('99.99%', view.toPlainText())
        self.assertIn('<td width="99%" height="5"', nearly_done_html)

        self.page.apply_file_reception_progress([replace(reception, percent=1.0, current=reception.total)])
        transferred_html = self.state.rendered_transcript_html or ''
        self.assertIn('100.00%', view.toPlainText())
        self.assertNotIn('height="5"', transferred_html)

        self.page.add_conversation_events([ReceiverConversationEvent(self.alice, saved)])
        completed_html = self.state.rendered_transcript_html or ''
        completed_text = view.toPlainText()
        self.assertEqual(completed_text.count('archive.zip'), 1)
        self.assertNotIn('Receiving file', completed_text)
        self.assertNotIn('%', completed_text)
        self.assertNotIn('height="5"', completed_html)

        for fragment, title, status, alignment in (
                (active_html, 'Receiving file', '25.00%', Qt.AlignmentFlag.AlignHCenter),
                (transferred_html, 'Receiving file', '100.00%', Qt.AlignmentFlag.AlignHCenter),
                (completed_html, 'File received', 'Received on ', Qt.AlignmentFlag.AlignLeft | Qt.AlignmentFlag.AlignAbsolute)):
            with self.subTest(status=status):
                markers   = (title, '📄', 'archive.zip', '2 MB', status)
                positions = [fragment.index(marker) for marker in markers]
                self.assertEqual(positions, sorted(positions))
                view.setHtml(fragment)
                self.app.processEvents()
                file_name = view.document().find(reception.file_name)
                self.assertEqual(file_name.block().layout().lineCount(), 1)
                cursor = view.document().find(status.strip())
                self.assertFalse(cursor.isNull())
                self.assertEqual(cursor.blockFormat().alignment(), alignment)
        self.assertIn('Received on 12:00:00', view.toPlainText())

    def test_rendering_empty_session_dates_and_progress_uses_real_document_without_replacement_on_resize(self) -> None:
        """Empty sessions display a centered placeholder; new dates retain their separators and progress remains visible."""
        self.page._render_messages([])
        self.assertTrue(self.page._messages._session_placeholder.isVisible())
        reception = FileReceptionDisplay('transfer', self.alice, 'Alice', 'Receiving file', '', 0.25, 2, 8)
        self.page._render_messages([], file_receptions=[reception])
        self.assertFalse(self.page._messages._session_placeholder.isVisible())
        self.assertIn('25.00%', self.page._messages.toPlainText())
        self.page._render_messages([self.message, replace(self.message, timestamp=self.timestamp + timedelta(days=1))])
        self.assertIn('Day changed to 2026-01-03', self.page._messages.toPlainText())
        self.assertEqual(len(self.state.rendered_messages), 2)
        self.assertIn('&lt;date&gt;', self.page._date_separator('<date>'))
        self.page._render_messages([replace(self.message, content='Long message ' * 250)])
        self.app.processEvents()
        revision = self.page._messages.document().revision()
        self.page.resize(1050, 700)
        self.app.processEvents()
        self.assertEqual(self.page._messages.document().revision(), revision)
        self.assertGreater(self.page._messages.verticalScrollBar().maximum(), 0)

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                     GUI interaction / state transitions                   │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_cached_html_preserves_intentional_scroll_and_new_messages_follow_only_near_bottom(self) -> None:
        """Idle refresh does not rebuild HTML; ordinary messages preserve an older reading position."""
        messages = self.long_messages()
        self.page._render_messages(messages)
        self.app.processEvents()
        scrollbar = self.page._messages.verticalScrollBar()
        self.assertGreater(scrollbar.maximum(), 100)
        self.assertTrue(self.page._scrollbar_is_near_bottom(scrollbar))
        scrollbar.setValue(20)
        self.assertFalse(self.page._scrollbar_is_near_bottom(scrollbar))
        revision = self.page._messages.document().revision()
        self.page._render_messages(messages, preserve_scroll=True, auto_scroll_near_bottom=True)
        self.app.processEvents()
        self.assertEqual(self.page._messages.document().revision(), revision)
        self.assertEqual(scrollbar.value(), 20)
        messages.append(replace(self.message, timestamp=self.timestamp + timedelta(minutes=2), content='new row'))
        self.page._render_messages(messages, preserve_scroll=True, auto_scroll_near_bottom=True)
        self.app.processEvents()
        self.assertEqual(scrollbar.value(), 20)
        scrollbar.setValue(scrollbar.maximum())
        messages.append(replace(self.message, timestamp=self.timestamp + timedelta(minutes=3), content='newest row'))
        self.page._render_messages(messages, preserve_scroll=True, auto_scroll_near_bottom=True)
        self.app.processEvents()
        self.assertEqual(scrollbar.value(), scrollbar.maximum())
        scrollbar.setValue(0)
        self.page._render_messages(messages)
        self.app.processEvents()
        self.assertEqual(scrollbar.value(), scrollbar.maximum())

    def test_deferred_scroll_cannot_change_another_uid_or_a_newer_render_and_is_canceled_with_owner(self) -> None:
        """Timers are bound to the QObject lifetime plus the UID/HTML that scheduled them."""
        messages = self.long_messages()
        self.page._render_messages(messages)
        scrollbar = self.page._messages.verticalScrollBar()
        self.state.active_uid = self.bob
        scrollbar.setValue(25)
        self.app.processEvents()
        self.assertEqual(scrollbar.value(), 25)
        self.page._render_messages(messages + [replace(self.message, content='first render')])
        scrollbar.setValue(30)
        self.page._render_messages(messages, preserve_scroll=True)
        self.app.processEvents()
        self.assertEqual(scrollbar.value(), 30)
        self.page._render_messages(messages + [replace(self.message, content='pending render')])
        self.page.close()
        self.page.deleteLater()
        QCoreApplication.sendPostedEvents(None, QEvent.Type.DeferredDelete)
        self.page = ReceiverMainWindow()
        self.app.processEvents()
        self.assertEqual(self.page._messages.toPlainText(), '')

    def test_saved_scroll_restores_even_when_conversations_have_identical_html(self) -> None:
        """Reusing the document cannot reuse the previous conversation's viewport."""
        messages = self.long_messages()
        self.page._render_messages(messages)
        self.app.processEvents()
        scrollbar = self.page._messages.verticalScrollBar()
        scrollbar.setValue(75)
        revision = self.page._messages.document().revision()
        self.state.active_uid = self.bob
        self.state.scroll_by_uid[self.bob] = 20

        self.page._render_messages(messages)
        self.app.processEvents()

        self.assertEqual(scrollbar.value(), 20)
        self.assertEqual(self.page._messages.document().revision(), revision)
        self.assertNotIn(self.bob, self.state.scroll_by_uid)

    def test_empty_history_notices_are_title_anchored_and_stale_dismissal_cannot_clear_replacement(self) -> None:
        """The notice names the selected catalog entry and is positioned below that title, not another control."""
        self.page._show_message_history_not_found(self.alice)
        first = cast(MessageHistoryNotFoundPopover, self.page._message_history_notice_popover)
        self.assertIsInstance(first, MessageHistoryNotFoundPopover)
        self.assertEqual(first.arrow_alignment, 'left')
        self.assertEqual(first.mapToGlobal(QPoint(first._arrow_tip_x, 0)),
                         self.page._conversation_title.mapToGlobal(QPoint(self.page._conversation_title.width() // 2,
                                                                           self.page._conversation_title.height())))
        self.assertTrue(any('Alice' in label.text() for label in first.findChildren(QLabel)))
        self.page._show_message_history_not_found(self.family)
        second = cast(MessageHistoryNotFoundPopover, self.page._message_history_notice_popover)
        self.assertIsInstance(second, MessageHistoryNotFoundPopover)
        self.assertTrue(any('selected conversation' in label.text() for label in second.findChildren(QLabel)))
        self.page._clear_message_history_notice_popover(first)
        self.assertIs(self.page._message_history_notice_popover, second)
        second.dismiss()
        self.assertIsNone(self.page._message_history_notice_popover)
        self.page._position_message_history_notice_popover()

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                             Backend connection                            │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_group_membership_notice_is_centered_bold_and_preserves_literal_text(self) -> None:
        """Render a live membership notice as a centered announcement with escaped text."""
        self.state.active_uid = self.group
        notice = replace(self.message, sender='', content='Alice <&> joined the group.\nWelcome!',
                         event=True, group_membership=True)
        self.page.add_conversation_events([ReceiverConversationEvent(self.group, notice)])

        document = self.page._messages.document()
        cursor   = document.find('Alice <&> joined the group.')
        self.assertFalse(cursor.isNull())
        self.assertEqual(cursor.blockFormat().alignment(), Qt.AlignmentFlag.AlignHCenter)
        self.assertEqual(cursor.charFormat().fontWeight(), QFont.Weight.Bold)
        self.assertEqual(cursor.block().text(), 'Alice <&> joined the group.\u2028Welcome!')

    def test_edit_events_replace_live_rows_without_incrementing_unread_counts(self) -> None:
        """Replace a stable message ID in active and background logs, ignoring repeated delivery."""
        original = replace(self.message, message_id=BytesMessageID(b'a' * FieldLength.MESSAGE_ID))
        other    = replace(original, timestamp=self.timestamp - timedelta(seconds=1), sender='Bob', content='Other')
        edited   = replace(original, content='Edited text',
                           revisions=(MessageRevision(self.timestamp, original.content),
                                      MessageRevision(self.timestamp + timedelta(seconds=1), 'Edited text')))
        for uid in (self.alice, self.bob):
            with self.subTest(uid=uid):
                self.state.live_messages_by_uid.clear()
                self.state.unread_by_uid.clear()
                self.page.add_conversation_events([ReceiverConversationEvent(uid, other),
                                                   ReceiverConversationEvent(uid, original)])
                unread = dict(self.state.unread_by_uid)
                self.assertEqual(unread, {} if uid == self.alice else {self.bob: 2})

                self.page.add_conversation_events([ReceiverConversationEvent(uid, edited)])
                self.assertEqual(self.state.live_messages_by_uid, {uid: [other, edited]})
                self.assertEqual(self.state.unread_by_uid, unread)
                if uid == self.alice:
                    self.assertIn('Edited text', self.page._messages.toPlainText())
                    self.assertNotIn(original.content, self.page._messages.toPlainText())
                revision = self.page._messages.document().revision()
                with patch.object(ReceiverConversationSelectionMixin, 'refresh_conversations') as refresh:
                    self.page.add_conversation_events([ReceiverConversationEvent(uid, edited)])
                    refresh.assert_not_called()
                self.assertEqual(self.page._messages.document().revision(), revision)
                self.assertEqual(self.state.unread_by_uid, unread)

    def test_deletion_event_removes_only_matching_author_direction_and_conversation(self) -> None:
        """Remove deleted revisions and close search while retaining unrelated live rows."""
        message_id = BytesMessageID(b'd' * FieldLength.MESSAGE_ID)

        original = replace(self.message, message_id=message_id, content='Deleted original')
        edited   = replace(original, content='Deleted edit',
                           revisions=(MessageRevision(self.timestamp, original.content),
                                      MessageRevision(self.timestamp + timedelta(seconds=1), 'Deleted edit')))
        retained = [replace(original, message_id=BytesMessageID(b'x' * FieldLength.MESSAGE_ID), content='Other ID'),
                    replace(original, sender='Bob', content='Other author'),
                    replace(original, is_from_user=True, content='Other direction')]
        self.state.live_messages_by_uid[self.family] = [original]

        for uid in (self.alice, self.bob):
            with self.subTest(uid=uid):
                self.state.live_messages_by_uid[uid] = [original, edited, *retained]
                unread   = self.state.unread_by_uid.copy()
                deletion = replace(original, content='', revisions=(), delete_at=2000000000)
                with patch('src.gui.receiver.main_window.conversation_pane.ephemeral_msg_log_renderer.time.time',
                           return_value=2000000000), \
                        patch.object(self.page, 'close_message_search', wraps=self.page.close_message_search) as close, \
                        patch.object(ReceiverConversationSelectionMixin, 'refresh_conversations') as refresh:
                    self.page.add_conversation_events([ReceiverConversationEvent(uid, deletion)])

                self.assertEqual(self.state.live_messages_by_uid[uid], retained)
                self.assertEqual(self.state.live_messages_by_uid[self.family], [original])
                self.assertEqual(self.state.unread_by_uid, unread)
                close.assert_called_once_with()
                refresh.assert_called_once_with(self.alice, preserve_scroll=True)
                self.assertNotIn('Deleted original', self.page._messages.toPlainText())
                self.assertNotIn('Deleted edit', self.page._messages.toPlainText())
        self.assertIn('Other author', self.page._messages.toPlainText())

    def test_expired_event_without_message_id_does_not_delete_live_history(self) -> None:
        """Ignore anonymous expired rows without publishing transcript changes."""
        self.state.live_messages_by_uid[self.alice] = [self.message]
        expired = replace(self.message, delete_at=2000000000)
        with patch('src.gui.receiver.main_window.conversation_pane.ephemeral_msg_log_renderer.time.time',
                   return_value=2000000000), \
                patch.object(self.page, 'close_message_search') as close, \
                patch.object(ReceiverConversationSelectionMixin, 'refresh_conversations') as refresh:
            self.page.add_conversation_events([ReceiverConversationEvent(self.alice, expired)])
        self.assertEqual(self.state.live_messages_by_uid[self.alice], [self.message])
        close.assert_not_called()
        refresh.assert_not_called()

    def test_history_merge_prefers_live_revisions_without_merging_other_authors(self) -> None:
        """Replace persisted text by ID while preserving different authors and directions."""
        original = replace(self.message, message_id=BytesMessageID(b'a' * FieldLength.MESSAGE_ID))
        edited   = replace(original, content='Live edit',
                           revisions=(MessageRevision(self.timestamp, original.content),
                                      MessageRevision(self.timestamp + timedelta(seconds=1), 'Live edit')))
        other_author = replace(original, sender='Bob', content='Bob text')
        outgoing     = replace(original, is_from_user=True, content='Outgoing text')

        merged = self.page._merge_messages([original, other_author, outgoing], [edited])

        self.assertEqual(merged, [edited, other_author, outgoing])
        self.assertIs(merged[0], edited)
        self.assertEqual(self.page._merge_messages(merged, [edited]), merged)

    def test_live_revisions_open_with_escaped_previews_and_original_expiry(self) -> None:
        """Render every revision using conversation bubbles without nested revision links."""
        now = int(datetime.now().timestamp())

        revisions = (MessageRevision(self.timestamp, 'Original <script>'),
                     MessageRevision(self.timestamp + timedelta(seconds=1), 'Edit & <tag>'))
        message = replace(self.message, content=revisions[-1].content, message_id=BytesMessageID(b'a' * FieldLength.MESSAGE_ID),
                          revisions=revisions, delete_at=now + 60)
        self.state.live_messages_by_uid[self.alice] = [message]
        self.page._backend = None
        anchor = message_revisions_link(message.message_id, message.timestamp, message.sender, message.is_from_user)

        self.page.show_message_revisions(anchor)

        dialogs = self.page.findChildren(MessageRevisionsDialog)
        self.assertEqual(len(dialogs), 1)
        dialog = dialogs[0]
        self.assertTrue(dialog.isVisible())
        self.assertEqual(dialog.revision_list.count(), 2)
        self.assertEqual(dialog.revision_list.currentRow(), 1)
        self.assertEqual(dialog._delete_at, message.delete_at)
        self.assertTrue(dialog._expiry_timer.isActive())
        for index, revision in enumerate(revisions):
            dialog.revision_list.setCurrentRow(index)
            self.assertIn(revision.content, dialog.preview.toPlainText())
            self.assertIn(f'{revision.timestamp:%H:%M:%S}', dialog.preview.toPlainText())
            self.assertEqual(dialog.revision_list.item(index).toolTip(),
                             revision.timestamp.isoformat(sep=' ', timespec='microseconds'))
            self.assertNotIn('<script>', dialog._revision_html[index])
            self.assertNotIn('<tag>', dialog._revision_html[index])
            self.assertNotIn('message-revisions:', dialog._revision_html[index])
        self.backend.load_message_history.assert_not_called()
        dialog.reject()

    def test_stored_revisions_load_selected_history_and_use_latest_live_edit(self) -> None:
        """Use the selected window's requested history and overlay its newer live revisions."""
        revisions = (MessageRevision(self.timestamp, 'Original'),
                     MessageRevision(self.timestamp + timedelta(seconds=1), 'Stored edit'))
        stored = replace(self.message, content='Stored edit', message_id=BytesMessageID(b'a' * FieldLength.MESSAGE_ID), revisions=revisions)
        live   = replace(stored, content='Latest edit',
                         revisions=(*revisions, MessageRevision(self.timestamp + timedelta(seconds=2), 'Latest edit')))
        self.state.history_load_count_by_uid[self.alice] = 25
        self.state.live_messages_by_uid[self.alice] = [live]
        self.backend.load_message_history.return_value = [self.message, stored]
        anchor = message_revisions_link(stored.message_id, stored.timestamp, stored.sender, stored.is_from_user)

        self.page.show_message_revisions(anchor)

        self.backend.load_message_history.assert_called_once_with(self.alice, 25, since=None)
        dialogs = self.page.findChildren(MessageRevisionsDialog)
        self.assertEqual(len(dialogs), 1)
        dialog = dialogs[0]
        self.assertEqual(dialog.revision_list.count(), 3)
        self.assertEqual(dialog.revision_list.currentRow(), 2)
        self.assertIn('Latest edit', dialog.preview.toPlainText())
        self.assertFalse(dialog._expiry_timer.isActive())
        dialog.reject()

    def test_revision_links_without_selection_or_matching_edits_do_not_open_dialogs(self) -> None:
        """Ignore stale links, other authors, and rows without at least two revisions."""
        message = replace(self.message, message_id=BytesMessageID(b'a' * FieldLength.MESSAGE_ID),
                          revisions=(MessageRevision(self.timestamp, self.message.content),))
        edited = replace(message, sender='Bob',
                         revisions=(*message.revisions, MessageRevision(self.timestamp + timedelta(seconds=1), 'Edit')))
        anchor = message_revisions_link(message.message_id, message.timestamp, message.sender, message.is_from_user)
        self.state.live_messages_by_uid[self.alice] = [message, edited]
        self.state.history_load_count_by_uid[self.bob] = 25
        self.page.show_message_revisions(anchor)
        self.page.show_message_revisions('unknown link')
        self.state.active_uid = None
        self.page.show_message_revisions(anchor)
        self.assertEqual(self.page.findChildren(MessageRevisionsDialog), [])
        self.backend.load_message_history.assert_not_called()

    def test_revision_history_errors_show_a_local_notice(self) -> None:
        """Report unavailable history without opening a partial revision viewer."""
        self.state.history_load_count_by_uid[self.alice] = 25
        for error in (RuntimeError('History closed'), ValueError('Invalid history')):
            with self.subTest(error=type(error).__name__):
                self.backend.load_message_history.side_effect = error
                with patch.object(ReceiverSystemLogViewMixin, 'add_local_system_message') as notice:
                    self.page.show_message_revisions('unavailable link')
                    notice.assert_called_once_with('Could not open message revisions.')
                self.assertEqual(self.page.findChildren(MessageRevisionsDialog), [])

    def test_late_expired_events_do_not_change_transcript_unread_counts_or_codes(self) -> None:
        """Reject expired delivery before creating a cache or affecting GUI state."""
        now = int(self.timestamp.timestamp())
        self.state.confirmation_code_by_uid[self.bob] = self.code
        self.page._render_messages([self.message])
        revision = self.page._messages.document().revision()
        events = [ReceiverConversationEvent(uid, replace(self.message, content='Expired delivery', delete_at=deadline))
                  for uid in (self.alice, self.bob) for deadline in (now - 1, now)]
        with patch('src.gui.receiver.main_window.conversation_pane.ephemeral_msg_log_renderer.time.time', return_value=now):
            self.page.add_conversation_events(events)
            self.assertEqual(self.state.live_messages_by_uid, {})
            self.assertEqual(self.state.unread_by_uid, {})
            self.assertEqual(self.state.confirmation_code_by_uid, {self.bob: self.code})
            self.assertEqual(self.page._messages.document().revision(), revision)
            future = replace(self.message, content='Future delivery', delete_at=now + 1)
            self.page.add_conversation_events([events[0], ReceiverConversationEvent(self.bob, future)])
            self.assertEqual(self.state.live_messages_by_uid, {self.bob: [future]})
            self.assertEqual(self.state.unread_by_uid, {self.bob: 1})
            self.assertEqual(self.state.confirmation_code_by_uid, {})
        self.assertNotIn('Expired delivery', self.page._messages.toPlainText())

    def test_pruning_expires_live_and_loaded_rows_without_reloading_backend(self) -> None:
        """Prune inactive chats and loaded text while retaining scroll and file progress."""
        now      = int(self.timestamp.timestamp())
        deadline = now + 60
        live     = replace(self.message, content='Timed live whisper', whisper=True, delete_at=deadline)
        stored   = replace(self.message, content='Timed loaded reply', sender='You', is_from_user=True, delete_at=deadline)
        future   = replace(self.message, content='Later deadline', delete_at=deadline + 1)

        untimed = self.long_messages()

        reception = FileReceptionDisplay('transfer', self.alice, 'Alice', 'archive.zip', '2 MB', .5, 4, 8, self.timestamp)
        self.state.multicast_file_receptions['transfer'] = reception
        self.state.live_messages_by_uid = {self.alice: [live, future, *untimed], self.bob: [live, self.message]}
        self.state.history_load_count_by_uid[self.alice] = 0
        self.backend.load_message_history.return_value = [stored]
        with patch('src.gui.receiver.main_window.conversation_pane.ephemeral_msg_log_renderer.time.time', return_value=now) as clock:
            self.page._render_active_conversation()
            self.app.processEvents()
            scrollbar = self.page._messages.verticalScrollBar()
            self.assertGreater(scrollbar.maximum(), 75)
            scrollbar.setValue(75)
            revision = self.page._messages.document().revision()
            self.backend.load_message_history.reset_mock()
            clock.return_value = deadline - 1
            self.page.prune_expired_messages()
            self.assertEqual(self.page._messages.document().revision(), revision)
            self.assertIn('Timed live whisper', self.page._messages.toPlainText())
            self.assertIn('Timed loaded reply', self.page._messages.toPlainText())

            clock.return_value = deadline
            self.page.prune_expired_messages()
            self.app.processEvents()
            self.assertEqual(scrollbar.value(), 75)
            self.assertEqual(self.state.live_messages_by_uid, {self.alice: [future, *untimed], self.bob: [self.message]})
            self.assertNotIn(live, self.state.rendered_messages)
            self.assertNotIn(stored, self.state.rendered_messages)
            self.assertNotIn('Timed', self.page._messages.toPlainText())
            self.assertIn('Later deadline', self.page._messages.toPlainText())
            self.assertIn('Message 0', self.page._messages.toPlainText())
            self.assertIn('archive.zip', self.page._messages.toPlainText())
            self.assertIn('50.00%', self.page._messages.toPlainText())
            self.assertEqual(self.state.multicast_file_receptions, {'transfer': reception})
            revision = self.page._messages.document().revision()
            self.page.prune_expired_messages()
            self.assertEqual(self.page._messages.document().revision(), revision)
            self.backend.load_message_history.assert_not_called()
            self.page._render_active_conversation()
            self.assertNotIn('Timed', self.page._messages.toPlainText())

    def test_pruning_without_selection_clears_due_rendered_rows(self) -> None:
        """Clear expired display snapshots without requiring an active conversation."""
        now = int(self.timestamp.timestamp())
        expired = replace(self.message, content='Expired snapshot', delete_at=now)
        self.state.active_uid = None
        self.state.live_messages_by_uid[self.bob] = [expired]
        self.page._render_messages([expired])
        with patch('src.gui.receiver.main_window.conversation_pane.ephemeral_msg_log_renderer.time.time', return_value=now):
            self.page.prune_expired_messages()
        self.assertEqual(self.state.live_messages_by_uid, {self.bob: []})
        self.assertEqual(self.state.rendered_messages, [])
        self.assertEqual(self.page._messages.toPlainText(), '')

    def test_empty_and_same_identity_moves_preserve_conversation_state_and_document(self) -> None:
        """Leave the existing transcript and its caches untouched when no identity changes."""
        self.state.live_messages_by_uid[self.alice] = [self.message]
        self.state.history_load_count_by_uid[self.alice] = 20
        self.state.unread_by_uid[self.alice] = 2
        self.state.pending_history_notice_uids.add(self.alice)
        self.state.confirmation_code_by_uid[self.alice] = self.code
        self.page._render_messages([self.message])
        html     = self.state.rendered_transcript_html
        revision = self.page._messages.document().revision()
        self.state.scroll_by_uid[self.alice] = 25

        self.page.move_conversation_histories([])
        self.page.move_conversation_histories([(self.alice, self.alice)])

        self.assertEqual(self.state.live_messages_by_uid, {self.alice: [self.message]})
        self.assertEqual(self.state.history_load_count_by_uid, {self.alice: 20})
        self.assertEqual(self.state.unread_by_uid, {self.alice: 2})
        self.assertEqual(self.state.scroll_by_uid, {self.alice: 25})
        self.assertEqual(self.state.pending_history_notice_uids, {self.alice})
        self.assertEqual(self.state.confirmation_code_by_uid, {self.alice: self.code})
        self.assertEqual(self.state.active_uid, self.alice)
        self.assertEqual(self.state.rendered_transcript_html, html)
        self.assertEqual(self.page._messages.document().revision(), revision)

    def test_active_conversation_move_retains_history_state_and_new_confirmation_on_repeated_delivery(self) -> None:
        """Retain both message directions and re-render the new identity with its own code."""
        sent = replace(self.message, timestamp=self.timestamp + timedelta(seconds=2),
                        sender='You', content='Sent before migration', is_from_user=True)
        new_code = replace(self.code, content='Confirmation code (to Transmitter): CD')
        self.state.live_messages_by_uid = {self.alice: [self.message, sent], self.bob: [self.message]}
        self.state.history_load_count_by_uid = {self.alice: 20, self.bob: 5}
        self.state.history_load_since_by_uid = {self.alice: 1_767_225_600}
        self.state.unread_by_uid = {self.alice: 2, self.bob: 1}
        self.state.pending_history_notice_uids = {self.alice, self.bob}
        self.state.confirmation_code_by_uid = {self.alice: self.code, self.family: new_code, self.bob: self.code}
        self.page._render_messages([self.message, sent, self.code])
        self.state.scroll_by_uid = {self.alice: 25, self.bob: 50}

        for delivery in ('initial', 'resent'):
            with self.subTest(delivery=delivery):
                self.page.move_conversation_histories([(self.alice, self.family)])

                self.assertEqual(self.state.live_messages_by_uid, {self.family: [self.message, sent], self.bob: [self.message]})
                self.assertEqual(self.state.history_load_count_by_uid, {self.family: 20, self.bob: 5})
                self.assertEqual(self.state.history_load_since_by_uid, {self.family: 1_767_225_600})
                self.assertEqual(self.state.unread_by_uid, {self.family: 2, self.bob: 1})
                self.assertEqual(self.state.scroll_by_uid, {self.family: 25, self.bob: 50})
                self.assertEqual(self.state.pending_history_notice_uids, {self.family, self.bob})
                self.assertEqual(self.state.confirmation_code_by_uid, {self.family: new_code, self.bob: self.code})
                self.assertEqual(self.state.active_uid, self.family)
                self.assertIsNone(self.state.rendered_transcript_html)

        self.page._render_active_conversation()

        self.assertIn('Alice message', self.page._messages.toPlainText())
        self.assertIn('Sent before migration', self.page._messages.toPlainText())
        self.assertIn('CD', self.page._messages.toPlainText())
        self.assertNotIn('AB', self.page._messages.toPlainText())

    def test_background_move_merges_replayed_history_and_preserves_destination_display_state(self) -> None:
        """Deduplicate replayed rows without replacing the destination's history limit or scroll."""
        earlier = replace(self.message, timestamp=self.timestamp - timedelta(seconds=1), content='Earlier message')
        later   = replace(self.message, timestamp=self.timestamp + timedelta(seconds=1), content='Later message')
        replay  = replace(self.message, timestamp=self.timestamp.replace(microsecond=725000))
        new_code = replace(self.code, content='Confirmation code (to Transmitter): CD')
        self.state.live_messages_by_uid = {self.alice: [self.message, earlier], self.family: [later, replay], self.bob: [self.message]}
        self.state.history_load_count_by_uid = {self.alice: 20, self.family: 5}
        self.state.unread_by_uid = {self.alice: 2, self.family: 1}
        self.state.scroll_by_uid = {self.alice: 25, self.family: 50}
        self.state.pending_history_notice_uids = {self.alice, self.family}
        self.state.confirmation_code_by_uid = {self.alice: self.code, self.family: new_code}
        self.state.active_uid = self.bob
        self.page._render_messages([self.message])
        html = self.state.rendered_transcript_html

        for delivery in ('initial', 'resent'):
            with self.subTest(delivery=delivery):
                self.page.move_conversation_histories([(self.alice, self.family)])

                self.assertEqual(self.state.live_messages_by_uid, {self.family: [earlier, self.message, later], self.bob: [self.message]})
                self.assertEqual(self.state.history_load_count_by_uid, {self.family: 5})
                self.assertEqual(self.state.unread_by_uid, {self.family: 3})
                self.assertEqual(self.state.scroll_by_uid, {self.family: 50})
                self.assertEqual(self.state.pending_history_notice_uids, {self.family})
                self.assertEqual(self.state.confirmation_code_by_uid, {self.family: new_code})
                self.assertEqual(self.state.active_uid, self.bob)
                self.assertEqual(self.state.rendered_transcript_html, html)

    def test_live_events_keep_background_profiles_unread_and_do_not_count_duplicate_or_noncounting_group_events(self) -> None:
        """Alice and Family Alice share a remote identity but own separate caches and unread counters."""
        events = [ReceiverConversationEvent(self.bob, replace(self.message, sender='Bob', content='Bob private')),
                  ReceiverConversationEvent(self.family, replace(self.message, content='Family private')),
                  ReceiverConversationEvent(self.group, replace(self.message, content='Group private'))]
        self.page.add_conversation_events(events + [events[0]])
        self.assertEqual(self.state.unread_by_uid, {self.bob: 1, self.family: 1})
        self.assertEqual(self.state.live_messages_by_uid[self.bob], [events[0].message])
        self.assertEqual(self.state.live_messages_by_uid[self.family], [events[1].message])
        self.assertNotIn('Bob private', self.page._messages.toPlainText())
        self.assertNotIn('Family private', self.page._messages.toPlainText())
        self.assertEqual(self.state.active_uid, self.alice)
        self.backend.reset_mock()
        self.page.add_conversation_events(events)
        self.page.add_conversation_events([])
        self.backend.list_conversations.assert_not_called()
        self.backend.conversation_by_uid.assert_not_called()

    def test_background_preview_uses_fresh_setting_and_exact_truncation_boundary(self) -> None:
        """Emit one preview per new message and add an ellipsis only beyond 80 characters."""
        self.assertFalse(self.state.conversations_by_uid[self.bob].show_message_preview)
        self.backend.conversation_by_uid.return_value = replace(self.rows[1], show_message_preview=True)
        previews = QSignalSpy(self.page.message_preview_requested)
        cases = (('', 'Bob\n'),
                 ('x' * 79, 'Bob\n' + 'x' * 79),
                 ('x' * 80, 'Bob\n' + 'x' * 80),
                 ('x' * 81, 'Bob\n' + 'x' * 80 + '…'),
                 ('Hello\r\nworld', 'Bob\nHello  world'))
        for index, (content, expected) in enumerate(cases):
            with self.subTest(content=content):
                event = ReceiverConversationEvent(self.bob, replace(self.message, sender='Bob', content=content))
                self.page.add_conversation_events([event])
                self.assertEqual(previews.count(), index + 1)
                self.assertEqual(previews.at(index), [expected])
                self.page.add_conversation_events([event])
                self.assertEqual(previews.count(), index + 1)
                self.assertEqual(self.state.unread_by_uid[self.bob], index + 1)
        self.assertEqual(self.state.active_uid, self.alice)
        self.assertNotIn('Hello', self.page._messages.toPlainText())

    def test_group_preview_includes_group_name_and_author_without_unread_counter(self) -> None:
        """Preview an inactive group using its backend name and the incoming author's nickname."""
        self.backend.conversation_by_uid.return_value = replace(self.rows[2], name='<Friends & family>',
                                                                show_message_preview=True)
        previews = QSignalSpy(self.page.message_preview_requested)
        message  = replace(self.message, sender='<b>Alice</b>', content='Group message')
        self.page.add_conversation_events([ReceiverConversationEvent(self.group, message)])
        self.assertEqual(previews.count(), 1)
        self.assertEqual(previews.at(0), ['<Friends & family>/<b>Alice</b>\nGroup message'])
        self.assertNotIn(self.group, self.state.unread_by_uid)
        self.assertEqual(self.state.active_uid, self.alice)

    def test_preview_suppresses_active_outgoing_system_event_and_unavailable_conversations(self) -> None:
        """Request no popup when the message or its current backend preference disallows it."""
        enabled  = replace(self.rows[1], show_message_preview=True)
        previews = QSignalSpy(self.page.message_preview_requested)
        cases = ((self.alice, self.message, enabled, True),
                 (self.bob, replace(self.message, is_from_user=True), enabled, True),
                 (self.bob, replace(self.message, system=True), enabled, True),
                 (self.bob, replace(self.message, event=True), enabled, True),
                 (self.bob, self.message, enabled, False),
                 (self.bob, self.message, None, True),
                 (self.bob, self.message, self.rows[1], True))
        self.state.conversations_by_uid[self.bob] = enabled
        for uid, message, conversation, ready in cases:
            with self.subTest(uid=uid, message=message, conversation=conversation, ready=ready):
                self.page._backend = self.backend if ready else None
                self.backend.conversation_by_uid.return_value = conversation
                self.backend.conversation_by_uid.reset_mock()
                self.page._request_message_preview(ReceiverConversationEvent(uid, message))
                self.assertEqual(previews.count(), 0)
                if conversation is not enabled and ready:
                    self.backend.conversation_by_uid.assert_called_once_with(uid)
                else:
                    self.backend.conversation_by_uid.assert_not_called()

    def test_edits_replays_and_expired_messages_do_not_repeat_preview(self) -> None:
        """Show a new incoming message once while later edits and expired arrivals stay quiet."""
        self.backend.conversation_by_uid.return_value = replace(self.rows[1], show_message_preview=True)
        previews = QSignalSpy(self.page.message_preview_requested)
        original = replace(self.message, sender='Bob', content='Original', message_id=BytesMessageID(b'p' * 32))
        edited   = replace(original, content='Edited')
        expired  = replace(self.message, content='Already expired', delete_at=999)
        with patch('src.gui.receiver.main_window.conversation_pane.ephemeral_msg_log_renderer.time.time', return_value=1000):
            self.page.add_conversation_events([ReceiverConversationEvent(self.bob, original)])
            self.page.add_conversation_events([ReceiverConversationEvent(self.bob, original),
                                               ReceiverConversationEvent(self.bob, edited),
                                               ReceiverConversationEvent(self.bob, expired)])
        self.assertEqual(previews.count(), 1)
        self.assertEqual(previews.at(0), ['Bob\nOriginal'])
        self.assertEqual(self.state.live_messages_by_uid[self.bob], [edited])
        self.assertEqual(self.state.unread_by_uid[self.bob], 1)

    def test_preview_preferences_remain_independent_for_the_same_peer_in_two_profiles(self) -> None:
        """Read the complete window identity when one of Alice's profile conversations permits previews."""
        self.state.active_uid = self.bob
        conversations = {self.alice: self.rows[0],
                         self.family: ConversationDisplay(self.family, 'Family Alice', 'contact', '', True,
                                                          show_message_preview=True)}
        self.backend.conversation_by_uid.side_effect = conversations.get
        previews = QSignalSpy(self.page.message_preview_requested)
        self.page.add_conversation_events([ReceiverConversationEvent(self.alice, self.message),
                                           ReceiverConversationEvent(self.family, self.message)])
        self.assertEqual(previews.count(), 1)
        self.assertEqual(previews.at(0), ['Alice\nAlice message'])
        self.assertEqual(self.state.unread_by_uid, {self.alice: 1, self.family: 1})

    def test_new_contact_message_supersedes_its_code_but_replay_cannot_erase_new_import_code(self) -> None:
        """Only a newly added ordinary message supersedes that UID's code, including within one event batch."""
        self.page.add_conversation_events([ReceiverConversationEvent(self.alice, self.message)])
        self.page.add_conversation_events([ReceiverConversationEvent(self.alice, self.code)])
        self.assertEqual(self.state.confirmation_code_by_uid[self.alice], self.code)
        self.page.add_conversation_events([ReceiverConversationEvent(self.alice, self.message), ReceiverConversationEvent(self.alice, self.code)])
        self.assertEqual(self.state.confirmation_code_by_uid[self.alice], self.code)
        self.state.confirmation_code_by_uid[self.bob] = self.code
        next_message = replace(self.message, timestamp=self.timestamp + timedelta(seconds=2), content='next message')
        self.page.add_conversation_events([ReceiverConversationEvent(self.alice, next_message)])
        self.assertNotIn(self.alice, self.state.confirmation_code_by_uid)
        self.assertEqual(self.state.confirmation_code_by_uid[self.bob], self.code)
        self.assertEqual(self.state.live_messages_by_uid[self.alice], [self.message, next_message])

    def test_active_confirmation_scrolls_to_bottom_and_ordinary_messages_preserve_reading_position(self) -> None:
        """New codes remain visible even when the active conversation is scrolled into older messages."""
        self.state.live_messages_by_uid[self.alice] = self.long_messages()
        self.page._render_active_conversation()
        self.app.processEvents()
        scrollbar = self.page._messages.verticalScrollBar()
        scrollbar.setValue(0)
        self.page.add_conversation_events([ReceiverConversationEvent(self.alice, replace(self.message, content='ordinary new row'))])
        self.app.processEvents()
        self.assertEqual(scrollbar.value(), 0)
        self.page.add_conversation_events([ReceiverConversationEvent(self.alice, self.code)])
        self.app.processEvents()
        self.assertEqual(scrollbar.value(), scrollbar.maximum())
        self.assertIn('AB', self.page._messages.toPlainText())
        self.page.add_conversation_events([ReceiverConversationEvent(self.alice, replace(self.code, content='Confirmation code (to Transmitter): CD')),
                                           ReceiverConversationEvent(self.alice, replace(self.message, content='ordinary supersedes CD'))])
        self.assertNotIn(self.alice, self.state.confirmation_code_by_uid)

    def test_background_or_missing_confirmation_clears_do_not_render_the_active_conversation(self) -> None:
        """Remove only requested cached codes and leave the visible transcript untouched."""
        self.state.confirmation_code_by_uid = {self.alice: self.code, self.bob: self.code, self.family: self.code}
        with patch.object(cast(ReceiverEphemeralMsgLogMixin, self.page), '_render_active_conversation') as render:
            self.page.clear_confirmation_codes([])
            self.page.clear_confirmation_codes(['missing', self.bob, self.bob])
            render.assert_not_called()
        self.assertEqual(self.state.confirmation_code_by_uid, {self.alice: self.code, self.family: self.code})

    def test_active_confirmation_clear_preserves_messages_other_profiles_and_reading_position(self) -> None:
        """Refresh the active transcript once while keeping its ordinary messages and scroll."""
        messages = self.long_messages()
        self.state.live_messages_by_uid[self.alice] = messages
        self.state.confirmation_code_by_uid = {self.alice: self.code, self.family: self.code}
        self.page._render_active_conversation()
        QApplication.processEvents()
        scrollbar = self.page._messages.verticalScrollBar()
        scrollbar.setValue(20)
        self.assertIn('Confirmation code', self.page._messages.toPlainText())

        with patch.object(cast(ReceiverEphemeralMsgLogMixin, self.page), '_render_active_conversation',
                          wraps=self.page._render_active_conversation) as render:
            self.page.clear_confirmation_codes([self.alice, self.alice, 'missing'])
            render.assert_called_once_with(preserve_scroll=True)
        QApplication.processEvents()

        self.assertNotIn('Confirmation code', self.page._messages.toPlainText())
        self.assertEqual(self.state.live_messages_by_uid[self.alice], messages)
        self.assertEqual(self.state.rendered_messages, messages)
        self.assertEqual(self.state.confirmation_code_by_uid, {self.family: self.code})
        self.assertEqual(scrollbar.value(), 20)

    def test_stored_file_events_finish_only_matching_reception_and_can_resolve_uncataloged_windows(self) -> None:
        """A completed Bob file removes Bob's progress but leaves Family progress at the same timestamp."""
        for uid in (self.bob, self.family):
            self.state.multicast_file_receptions[uid] = FileReceptionDisplay(uid, uid, 'Alice', 'file', '', 1.0, 8, 8, self.timestamp)
        event = replace(self.message, event=True, file_name='bob.zip')
        self.page.add_conversation_events([ReceiverConversationEvent(self.bob, event)])
        self.assertEqual(set(self.state.multicast_file_receptions), {self.family})
        self.assertTrue(self.page._is_stored_file_message(replace(event, file_name=None, content='Stored file from Bob')))
        self.assertFalse(self.page._is_stored_file_message(replace(event, file_name=None, content='other event')))
        self.page._backend = None
        self.page.add_conversation_events([ReceiverConversationEvent(self.family, replace(self.message, content='while detached'))])
        self.assertIn(self.family, self.state.live_messages_by_uid)
        self.assertEqual(self.page._messages.toPlainText(), 'No conversation selected.')

    def test_requested_history_loads_only_active_uid_merges_live_and_shows_empty_notice_once(self) -> None:
        """Pending Bob requests do not query Bob while Alice is displayed, and repeat polling does not repeat empty feedback."""
        self.page.apply_message_history_load_events([])
        self.page.apply_message_history_load_events([ReceiverHistoryLoadEvent(self.bob, 19)])
        self.backend.load_message_history.assert_not_called()
        self.page.apply_message_history_load_events([ReceiverHistoryLoadEvent(self.alice, 7)])
        self.backend.load_message_history.assert_called_once_with(self.alice, 7, since=None)
        self.assertNotIn(self.alice, self.state.pending_history_notice_uids)
        self.assertIn(self.bob, self.state.pending_history_notice_uids)
        notice = self.page._message_history_notice_popover
        self.page._render_active_conversation()
        self.assertIs(self.page._message_history_notice_popover, notice)
        history = self.long_messages()
        self.backend.load_message_history.return_value = history
        self.state.live_messages_by_uid[self.alice] = [history[0]]
        self.page.apply_message_history_load_events([ReceiverHistoryLoadEvent(self.alice, 60)])
        self.app.processEvents()
        self.assertEqual(self.state.rendered_messages, history)
        scrollbar = self.page._messages.verticalScrollBar()
        self.assertEqual(scrollbar.value(), scrollbar.maximum())
        self.page.apply_empty_log_events([ReceiverEmptyLogEvent(self.bob, True)])
        self.assertIs(self.page._message_history_notice_popover, notice)
        self.page.apply_empty_log_events([ReceiverEmptyLogEvent(self.alice, True)])
        self.assertIsNot(self.page._message_history_notice_popover, notice)

    def test_history_cutoff_persists_until_a_count_request_replaces_it(self) -> None:
        """Use the date for repeat renders and clear it for a later count-based command."""
        since = 1_767_225_600
        self.backend.load_message_history.return_value = self.long_messages()
        self.page.apply_message_history_load_events([ReceiverHistoryLoadEvent(self.alice, 0, since)], render_active=False)
        self.backend.load_message_history.assert_not_called()
        self.page._render_active_conversation(preserve_scroll=True)
        self.app.processEvents()
        scrollbar = self.page._messages.verticalScrollBar()
        self.assertGreater(scrollbar.maximum(), 0)
        self.assertEqual(scrollbar.value(), scrollbar.maximum())
        self.page._render_active_conversation()
        self.assertEqual(self.backend.load_message_history.call_args_list, [call(self.alice, 0, since=since)] * 2)

        self.page.apply_message_history_load_events([ReceiverHistoryLoadEvent(self.alice, 5)])
        self.backend.load_message_history.assert_called_with(self.alice, 5, since=None)
        self.assertNotIn(self.alice, self.state.history_load_since_by_uid)
        self.page.move_conversation_histories([(self.alice, self.family)])
        self.assertEqual(self.state.history_load_count_by_uid, {self.family: 5})
        self.assertEqual(self.state.history_load_since_by_uid, {})

    def test_missing_backend_or_selection_clears_stale_transcript_and_placeholder(self) -> None:
        """Detached/cleared windows cannot continue displaying another contact's cached HTML."""
        self.page._render_messages([self.message])
        self.state.active_uid = None
        self.page._render_active_conversation()
        self.assertEqual(self.page._messages.toPlainText(), '')
        self.assertIsNone(self.state.rendered_transcript_html)
        self.state.active_uid = self.alice
        self.page._backend = None
        self.page._render_active_conversation()
        self.assertEqual(self.page._messages.toPlainText(), '')
        self.assertFalse(self.page._messages._session_placeholder.isVisible())
        self.assertTrue(self.page._scrollbar_is_near_bottom(self.page._messages.verticalScrollBar()))

    def test_history_live_merge_ignores_subsecond_storage_rounding_but_preserves_distinct_authorship_and_metadata(self) -> None:
        """Equal content must remain separate when sender, direction, whisper or file identity differs."""
        stored = replace(self.message, timestamp=self.timestamp.replace(microsecond=0))
        live = replace(stored, timestamp=self.timestamp.replace(microsecond=725000))
        variants = [replace(live, sender='Bob'), replace(live, is_from_user=True), replace(live, whisper=True),
                    replace(live, system=True), replace(live, event=True, file_name='bob.zip', file_size='2 MB', file_path='/bob.zip')]
        merged = self.page._merge_messages([stored], [live, *variants])
        self.assertEqual(merged, [stored, *variants])
        self.assertEqual(self.page._merge_messages([], []), [])


if __name__ == '__main__':
    unittest.main()
