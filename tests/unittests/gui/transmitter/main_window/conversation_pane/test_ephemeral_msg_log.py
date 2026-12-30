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

import unittest

from dataclasses import replace
from datetime import datetime, timedelta
from pathlib import Path
from tempfile import TemporaryDirectory
from typing import cast, ClassVar
from unittest.mock import Mock, patch

from PySide6.QtCore import QAbstractAnimation, QCoreApplication, QEvent, Qt, QUrl
from PySide6.QtTest import QSignalSpy, QTest
from PySide6.QtWidgets import QApplication, QTextBrowser

from src.backend.transmitter.commands.management.contact_models import contact_display_from_contact
from src.backend.transmitter.commands.management.group_models import GroupDisplay
from src.backend.transmitter.commands.management.manage_logs import LogAccessDisplay, MessageHistoryDisplay
from src.common.entities.group_id import GroupID
from src.common.entities.message_revision import MessageRevision
from src.common.entities.window_uid import WindowUID
from src.common.statics import FieldLength, KexStatus, KexType, PayloadType
from src.common.types_custom import BytesMessageID
from src.database.db_settings import Settings
from src.gui.common.message_bubbles import message_revisions_link
from src.gui.common.message_revisions_dialog import MessageRevisionsDialog
from src.gui.common.rounded_bubble_text_edit import RoundedBubbleTextEdit
from src.gui.common.theme.colors import BG_2_RAISED, TEXT_MUTED
from src.gui.transmitter.backend_and_state.transmitter_backend import TransmitterBackend
from src.gui.transmitter.common import markdown_help_document_style
from src.gui.transmitter.help.help_files import HelpFiles
from src.gui.transmitter.main_window.conversation_pane.history_date_popover import HistoryDatePopover
from src.gui.transmitter.main_window.conversation_pane.message_search_popover import MessageSearchPopover
from src.gui.transmitter.main_window.transmitter_main_window import TransmitterMainWindow
from src.gui.transmitter.statics import ADD_CONTACT_PLACEHOLDER_ACCOUNT, GROUP_SELECTOR_PREFIX, SYSTEM_LOG_ACCOUNT
from tests.factories import create_contact, nick_to_profile_pub_key


class TestEphemeralMsgLog(unittest.TestCase):
    """Test recipient-bound transcript caches, real documents, cancellation verdicts and deferred layout."""

    app: ClassVar[QApplication]

    @classmethod
    def setUpClass(cls) -> None:
        """Retain Qt for native overlay controls and document scrolling."""
        cls.app = cast(QApplication, QApplication.instance() or QApplication([]))

    def setUp(self) -> None:
        """Build the transcript widget with a separate backend for the test."""
        self.window = TransmitterMainWindow()
        self.window.resize(900, 600)
        self.window.show()
        self.alice = contact_display_from_contact(create_contact())
        self.bob = contact_display_from_contact(create_contact('Bob'))
        self.group = GroupDisplay('Alice', GroupID(b'abcd').hr_value, (self.alice.address,), True, False)
        self.backend = Mock(spec=TransmitterBackend)
        self.backend.settings = Mock(spec=Settings, traffic_masking=False, message_text_contrast=100,
                                     load_message_log_automatically=False, ask_password_for_log_access=False)
        self.backend.list_profiles.return_value = []
        self.backend.list_contacts.return_value = [self.alice, self.bob]
        self.backend.list_groups.return_value = [self.group]
        self.backend.onion_service.profiles.active_profile_pub_key = nick_to_profile_pub_key('Main')
        self.window._backend = self.backend
        self.alice_uid = self.window.message_history_uid(self.alice.address)
        self.bob_uid   = self.window.message_history_uid(self.bob.address)
        self.window.refresh_contacts(emit_selection=False)
        self.timestamp = datetime(2026, 7, 16, 14, 2, 31)
        self.message = MessageHistoryDisplay(self.timestamp, 'You', 'Session message', False, is_from_user=True)
        self.app.processEvents()

    def tearDown(self) -> None:
        """Delete the real owner only after draining pending document events."""
        self.window._backend = None
        self.app.processEvents()
        self.window.close()
        self.window.deleteLater()
        QCoreApplication.sendPostedEvents(None, QEvent.Type.DeferredDelete)

    def queued(self, batch_id: str, *, file: bool = False) -> MessageHistoryDisplay:
        """Create a live row with the cancellation ID issued by the backend."""
        return replace(self.message, content='archive.zip' if file else batch_id, cancel_batch_id=batch_id,
                       cancel_kind=PayloadType.FILE if file else PayloadType.MESSAGE,
                       file_name='archive.zip' if file else None, file_size='2.0MB' if file else None)

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                           Styling / presentation                          │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_message_bubbles_escape_names_content_and_cancellation_identity(self) -> None:
        """Incoming, outgoing and group lanes preserve content as text and bind links to opaque batch IDs."""
        outgoing = replace(self.queued('batch-1'), sender='<You>', content='<script>\n& escaped')
        rendered = self.window._message_history_html([outgoing])
        self.assertIn('align="right"', rendered)
        self.assertIn('&lt;script&gt;<br>&amp; escaped', rendered)
        self.assertNotIn('&lt;You&gt;', rendered)
        self.assertIn('tfc-tm-cancel:message:batch-1', rendered)
        self.assertLess(rendered.index('14:02:31'), rendered.index('>X</a>'))
        self.assertIn('tfc-timestamp:2026-07-16%2014%3A02%3A31', rendered)
        incoming = replace(outgoing, sender='<Alice>', is_from_user=False, cancel_batch_id='')
        rendered = self.window._message_history_html([incoming], show_sender_names=True)
        self.assertIn('align="left"', rendered)
        self.assertIn(BG_2_RAISED, rendered)
        self.assertLess(rendered.index('&lt;Alice&gt;'), rendered.index('&lt;script&gt;'))
        self.assertNotIn('tfc-tm-cancel:', rendered)
        link = self.window._message_cancel_button_html(replace(outgoing, cancel_batch_id='batch"&<'))
        self.assertIn('batch&quot;&amp;&lt;', link)
        self.assertIn(self.window.message_text_color(), link)

    def test_file_whisper_canceled_chat_and_event_rows_keep_distinct_presentation(self) -> None:
        """File metadata, whisper outlines and cancellation strikethrough survive actual rich-text rendering."""
        file = replace(self.queued('batch-file', file=True), canceled=True)
        rendered = self.window._message_history_html([file], show_sender_names=True)
        self.assertIn('archive.zip', rendered)
        self.assertIn('2.0MB', rendered)
        self.assertIn('📄', rendered)
        self.assertIn('tfc-tm-cancel:file:batch-file', rendered)
        self.assertIn('<s ', rendered)
        self.assertIn('You', rendered)
        self.assertIn('archive.zip', self.window._message_history_html([replace(file, canceled=False)]))
        chat = replace(self.message, whisper=True, canceled=True)
        rendered = self.window._message_history_html([chat])
        self.assertIn('border:0 dashed', rendered)
        self.assertIn('<s ', rendered)
        event = replace(self.queued('event-batch'), event=True, canceled=True)
        rendered = self.window._message_history_html([event])
        self.assertIn('<b>You:</b>', rendered)
        self.assertIn('tfc-tm-cancel:message:event-batch', rendered)
        self.assertIn('<s ', rendered)
        system = replace(self.message, system=True)
        self.assertNotIn('align="right"', self.window._message_history_html([system]))
        self.window.set_messages_html(rendered)
        self.assertIn('event-batch', self.window.message_view.toPlainText())

    def test_history_adds_date_boundaries_and_escapes_separator_text(self) -> None:
        """Chronological rows mark midnight transitions without interpreting a supplied separator as HTML."""
        next_day = replace(self.message, timestamp=self.timestamp + timedelta(days=1), content='Tomorrow')
        rendered = self.window._message_history_html([self.message, next_day])
        self.assertEqual(rendered.count('Day changed to 2026-07-17'), 1)
        self.assertLess(rendered.index('Session message'), rendered.index('Day changed'))
        self.assertLess(rendered.index('Day changed'), rendered.index('Tomorrow'))
        self.assertIn('&lt;untrusted&gt;', self.window._date_separator('<untrusted>'))

    def test_empty_session_overlay_is_centered_with_history_in_the_header_menu(self) -> None:
        """Keep the empty message centered and load stored history through the header menu."""
        self.window.set_selected_recipient(self.alice.address)
        self.window.render_message_history(self.alice.address)
        self.app.processEvents()
        view = self.window.message_view
        placeholder = view._session_placeholder
        header = self.window.conversation_pane.header
        button = header.load_history_button
        self.assertTrue(placeholder.isVisible())
        self.assertEqual(placeholder.text(), 'Sent messages for this session will appear here')
        self.assertEqual(placeholder.alignment(), Qt.AlignmentFlag.AlignCenter)
        self.assertIn(TEXT_MUTED, placeholder.styleSheet())
        self.assertTrue(button.isEnabled())
        self.assertEqual(button.text(), 'Load History')
        self.assertIs(button.parentWidget(), header.conversation_menu)
        spy = QSignalSpy(header.load_history_requested)
        self.backend.access_message_log.return_value = LogAccessDisplay('', 'Loaded', (), True)
        header.conversation_menu_button.click()
        QTest.mouseClick(button, Qt.MouseButton.LeftButton)
        self.assertEqual(spy.count(), 1)
        picker = self.window.history_date_picker.popover
        self.assertIsInstance(picker, HistoryDatePopover)
        assert isinstance(picker, HistoryDatePopover)
        self.backend.access_message_log.assert_not_called()
        picker.load_button.click()
        self.assertTrue(self.window.has_stored_message_history(self.alice.address))
        self.assertTrue(button.isEnabled())
        view.show_session_placeholder()
        view.hide_session_placeholder()
        self.assertFalse(placeholder.isVisible())

    def test_history_menu_stays_outside_the_document_and_placeholder_recenters_on_resize(self) -> None:
        """Keep header controls outside the scrolling transcript and resize its empty state."""
        view = self.window.message_view
        button = self.window.conversation_pane.header.conversation_menu_button
        position = button.pos()
        self.window.set_messages_html('<br>'.join(f'Row {index}' for index in range(150)))
        self.app.processEvents()
        scrollbar = view.verticalScrollBar()
        self.assertGreater(scrollbar.maximum(), 0)
        scrollbar.setValue(35)
        self.assertEqual(button.pos(), position)
        self.window.resize(1100, 700)
        self.app.processEvents()
        self.assertIs(button.parentWidget().parentWidget(), self.window.conversation_pane.header)
        self.assertEqual(view._session_placeholder.width(), view.viewport().width() - 48)

    def test_embedded_help_html_preserves_paragraph_spacing_and_scroll(self) -> None:
        """The embedded warning uses the same real paragraph layout as dedicated help rendering."""
        source = '<p>First paragraph</p><p>Second paragraph</p><h3>Next section</h3><p>Third paragraph</p>'
        help_view = QTextBrowser(self.window)
        help_view.document().setDefaultStyleSheet(markdown_help_document_style())
        help_view.document().setDocumentMargin(16)
        help_view.setHtml(source)
        self.window._set_psk_warning_html(source)
        view = self.window.message_view
        self.assertEqual(view.document().documentMargin(), help_view.document().documentMargin())
        expected = help_view.document().firstBlock()
        actual = view.document().firstBlock()
        while actual.isValid():
            self.assertEqual(actual.text(), expected.text())
            self.assertEqual(actual.blockFormat().topMargin(), expected.blockFormat().topMargin())
            self.assertEqual(actual.blockFormat().bottomMargin(), expected.blockFormat().bottomMargin())
            actual, expected = actual.next(), expected.next()
        long_html = ''.join(f'<p>Paragraph {index}</p>' for index in range(100))
        self.window._set_psk_warning_html(long_html)
        self.app.processEvents()
        view.verticalScrollBar().setValue(40)
        self.window._set_psk_warning_html(long_html, preserve_scroll=True)
        self.app.processEvents()
        self.assertEqual(view.verticalScrollBar().value(), 40)

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                  GUI interaction / state transitions                      │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_search_matches_literal_unicode_text_with_explicit_history_and_address_scope(self) -> None:
        """Search chronological text rows without exposing expired messages or other recipients."""
        now = int(self.timestamp.timestamp())

        live    = replace(self.message, content='Straße <tag> & onion 🧅')
        whisper = replace(live, timestamp=self.timestamp + timedelta(seconds=1), whisper=True)
        stored  = replace(live, timestamp=self.timestamp - timedelta(days=1))

        excluded = [replace(live, content='unrelated'), replace(live, system=True), replace(live, event=True),
                    replace(live, file_name='STRASSE.txt'), replace(live, delete_at=now),
                    replace(live, delete_at=now - 1)]
        self.window._message_history_by_uid[self.alice_uid] = [whisper, live, *excluded]
        self.window._stored_message_history_by_uid[self.alice_uid] = [stored, live]
        self.window._message_history_by_uid[self.bob_uid] = [replace(live, content='Bob Straße')]
        group_address = GROUP_SELECTOR_PREFIX + self.group.group_id
        self.window._message_history_by_uid[self.window.message_history_uid(group_address)] = [replace(live, content='Group Straße')]
        with patch('src.gui.transmitter.main_window.conversation_pane.ephemeral_msg_log.time.time', return_value=now):
            self.assertEqual(self.window.search_message_history(self.alice.address, 'STRASSE'), [stored, live, whisper])
            self.assertEqual(self.window.search_message_history(self.alice.address, 'STRASSE', include_history=False),
                             [live, whisper])
            for query in ('<tag> & onion 🧅', 'Straße'):
                self.assertEqual(self.window.search_message_history(self.alice.address, query), [stored, live, whisper])
            for query in ('', '.*', 'not present', ' Straße '):
                self.assertEqual(self.window.search_message_history(self.alice.address, query), [])
            for address in (self.bob.address, group_address):
                self.assertEqual(self.window.search_message_history(address, 'STRASSE'),
                                 self.window._message_history_by_uid[self.window.message_history_uid(address)])
        self.backend.access_message_log.assert_not_called()

    def test_search_selection_jumps_to_exact_duplicate_and_stale_rows_leave_results_open(self) -> None:
        """Use the result's message ID to jump to and highlight the matching bubble."""
        self.window.set_selected_recipient(None)
        transcript = cast(RoundedBubbleTextEdit, self.window.message_view)
        with patch.object(transcript, 'highlight_message', wraps=transcript.highlight_message) as highlight:
            self.window.jump_to_message(self.message)
            highlight.assert_not_called()
        messages = [replace(self.message, timestamp=self.timestamp + timedelta(seconds=index),
                            content=f'Message {index} ' * 12) for index in range(60)]
        for index in (10, 41):
            messages[index] = replace(messages[index], content='Repeated needle')
        self.window._message_history_by_uid[self.alice_uid] = messages
        self.backend.select_contact.return_value = self.alice
        self.backend.get_pending_migration.return_value = None
        self.backend.awaits_relay_address_code.return_value = False
        self.backend.awaits_receiver_migration_code.return_value = False
        self.window.contacts_widget.setCurrentRow(0)
        self.assertEqual(self.window.selected_address, self.alice.address)
        self.window.render_message_history(self.alice.address)
        self.app.processEvents()
        first_scroll = 0
        for index in (10, 41):
            with self.subTest(index=index):
                self.window.open_message_search()
                popover = self.window._message_search_handle.popover
                if not isinstance(popover, MessageSearchPopover):
                    self.fail('Expected a message search popover')
                self.window.search_loaded_messages('needle')
                self.app.processEvents()
                self.assertEqual(popover.results.count(), 2)
                scrollbar = self.window.message_view.verticalScrollBar()
                before = scrollbar.value()
                self.window.jump_to_message(replace(messages[index], timestamp=self.timestamp - timedelta(days=1)))
                self.assertIs(self.window._message_search_handle.popover, popover)
                self.assertEqual(scrollbar.value(), before)
                item = popover.results.item(0 if index == 10 else 1)
                with patch.object(transcript, 'highlight_message', wraps=transcript.highlight_message) as highlight:
                    QTest.mouseClick(popover.results.viewport(), Qt.MouseButton.LeftButton,
                                     pos=popover.results.visualItemRect(item).center())
                    highlight.assert_called_once_with(f'message-search-{index}')
                self.app.processEvents()
                self.assertIsNone(self.window._message_search_handle.popover)
                self.assertIsNotNone(self.window.message_view._message_highlight_frame)
                self.assertEqual(self.window.message_view._message_highlight_animation.state(), QAbstractAnimation.State.Running)
                if index == 10:
                    first_scroll = scrollbar.value()
                else:
                    self.assertGreater(scrollbar.value(), first_scroll + 500)

    def test_sent_message_rejects_uneditable_rows_in_both_history_sources(self) -> None:
        """Exclude other IDs, incoming text, notices, canceled rows, files, and expired text."""
        now      = int(self.timestamp.timestamp())
        original = replace(self.message, message_id=BytesMessageID(b'a' * FieldLength.MESSAGE_ID))

        invalid = (replace(original, message_id=BytesMessageID(b'')),
                   replace(original, message_id=BytesMessageID(b'b' * FieldLength.MESSAGE_ID)),
                   replace(original, is_from_user=False), replace(original, system=True),
                   replace(original, event=True), replace(original, canceled=True),
                   replace(original, file_name='report.txt'),
                   replace(original, delete_at=now - 1), replace(original, delete_at=now))
        with patch('src.gui.transmitter.main_window.conversation_pane.ephemeral_msg_log.time.time', return_value=now):
            for histories in (self.window._message_history_by_uid, self.window._stored_message_history_by_uid):
                for row in invalid:
                    with self.subTest(stored=histories is self.window._stored_message_history_by_uid, row=row):
                        histories[self.alice_uid] = [row]
                        self.assertIsNone(self.window.sent_message(self.alice.address, b''))
                        self.assertIsNone(self.window.sent_message(self.alice.address, original.message_id))
                histories.clear()
        self.assertIsNone(self.window.sent_message(self.alice.address, original.message_id))

    def test_sent_message_prefers_live_text_and_falls_back_to_selected_stored_history(self) -> None:
        """Find untimed and unexpired sent text without reading another account's cache."""
        now = int(self.timestamp.timestamp())

        stored = replace(self.message, message_id=BytesMessageID(b'a' * FieldLength.MESSAGE_ID))
        live   = replace(stored, content='Latest live text', delete_at=now + 1)

        self.window._stored_message_history_by_uid[self.alice_uid] = [stored]
        self.window._message_history_by_uid[self.alice_uid] = [live]
        with patch('src.gui.transmitter.main_window.conversation_pane.ephemeral_msg_log.time.time', return_value=now):
            self.assertIs(self.window.sent_message(self.alice.address, stored.message_id), live)
            self.assertIsNone(self.window.sent_message(self.bob.address, stored.message_id))
            self.window._message_history_by_uid[self.alice_uid] = [replace(live, canceled=True)]
            self.assertIs(self.window.sent_message(self.alice.address, stored.message_id), stored)

    def test_remove_sent_message_clears_both_caches_without_deleting_other_rows(self) -> None:
        """Remove sent revisions by ID while preserving received rows and other conversations."""
        original = replace(self.message, message_id=BytesMessageID(b'd' * FieldLength.MESSAGE_ID),
                           content='Deleted original')
        edited   = replace(original, content='Deleted edit',
                           revisions=(MessageRevision(self.timestamp, original.content),
                                      MessageRevision(self.timestamp + timedelta(seconds=1), 'Deleted edit')))
        incoming  = replace(original, sender='Alice', is_from_user=False, content='Received copy')
        unrelated = replace(original, message_id=BytesMessageID(b'x' * FieldLength.MESSAGE_ID), content='Other ID')
        for histories in (self.window._message_history_by_uid, self.window._stored_message_history_by_uid):
            histories[self.alice_uid] = [original, edited, incoming, unrelated]
            histories[self.bob_uid]   = [original]
        self.window.set_selected_recipient(self.alice.address)
        self.window.render_message_history(self.alice.address)

        with patch.object(self.window, 'close_message_search', wraps=self.window.close_message_search) as close:
            self.window.remove_sent_message(self.alice.address, original.message_id)

        close.assert_called_once_with()
        for histories in (self.window._message_history_by_uid, self.window._stored_message_history_by_uid):
            self.assertEqual(histories[self.alice_uid], [incoming, unrelated])
            self.assertEqual(histories[self.bob_uid], [original])
        transcript = self.window.message_view.toPlainText()
        self.assertNotIn('Deleted original', transcript)
        self.assertNotIn('Deleted edit', transcript)
        self.assertIn('Received copy', transcript)
        self.assertIn('Other ID', transcript)
        self.assertIsNone(self.window.sent_message(self.alice.address, original.message_id))

    def test_replace_sent_message_updates_both_caches_and_preserves_original_metadata(self) -> None:
        """Append revisions and clear cancellation links without changing author, time, or expiry."""
        original = replace(self.queued('batch'), message_id=BytesMessageID(b'a' * FieldLength.MESSAGE_ID), whisper=True,
                           delete_at=int(datetime.now().timestamp()) + 60)

        incoming  = replace(original, sender='Alice', is_from_user=False)
        unrelated = replace(original, content='Other text', message_id=BytesMessageID(b'b' * FieldLength.MESSAGE_ID))

        self.window._message_history_by_uid[self.alice_uid] = [incoming, original, unrelated]
        self.window._stored_message_history_by_uid[self.alice_uid] = [original, unrelated, incoming]
        self.window.set_selected_recipient(self.bob.address)
        revision = self.window.message_view.document().revision()

        expected_revisions = [MessageRevision(original.timestamp, original.content)]
        for index, content in enumerate(('First edit', 'Second edit'), start=1):
            edited_at = self.timestamp + timedelta(seconds=index)
            expected_revisions.append(MessageRevision(edited_at, content))
            expected = replace(original, content=content, cancel_batch_id='', cancel_kind='',
                               revisions=tuple(expected_revisions))

            self.window.replace_sent_message(self.alice.address, original.message_id, content, edited_at)

            self.assertEqual(self.window._message_history_by_uid[self.alice_uid], [incoming, expected, unrelated])
            self.assertEqual(self.window._stored_message_history_by_uid[self.alice_uid], [expected, unrelated, incoming])
            self.assertEqual(self.window.message_view.document().revision(), revision)
        self.window.set_selected_recipient(self.alice.address)
        self.window.replace_sent_message(self.alice.address, original.message_id, 'Third edit',
                                         self.timestamp + timedelta(seconds=3))
        self.assertIn('Third edit', self.window.message_view.toPlainText())
        self.assertIn('Edited', self.window.message_view.toPlainText())
        self.assertEqual(len(self.window._message_history_by_uid[self.alice_uid][1].revisions), 4)

    def test_revision_dialog_uses_latest_live_text_and_group_author_presentation(self) -> None:
        """Show escaped revisions with the original expiry and no queue or revision links."""
        revisions = (MessageRevision(self.timestamp, 'Original <script>'),
                     MessageRevision(self.timestamp + timedelta(seconds=1), 'Stored edit'))
        stored = replace(self.queued('batch'), message_id=BytesMessageID(b'a' * FieldLength.MESSAGE_ID),
                         revisions=revisions, content='Stored edit', delete_at=int(datetime.now().timestamp()) + 60)
        live = replace(stored, content='Latest & <tag>',
                       revisions=(*revisions, MessageRevision(self.timestamp + timedelta(seconds=2), 'Latest & <tag>')))
        anchor = message_revisions_link(stored.message_id, stored.timestamp, stored.sender, stored.is_from_user)
        for address in (self.alice.address, GROUP_SELECTOR_PREFIX + self.group.group_id):
            with self.subTest(address=address):
                self.window.set_selected_recipient(address)
                self.window._stored_message_history_by_uid[self.window.message_history_uid(address)] = [self.message, stored]
                self.window._message_history_by_uid[self.window.message_history_uid(address)] = [live]

                self.window.show_message_revisions(anchor)

                dialogs = self.window.findChildren(MessageRevisionsDialog)
                self.assertEqual(len(dialogs), 1)
                dialog = dialogs[0]
                self.assertTrue(dialog.isVisible())
                self.assertEqual(dialog.revision_list.count(), 3)
                self.assertEqual(dialog.revision_list.currentRow(), 2)
                self.assertEqual(dialog._delete_at, stored.delete_at)
                self.assertTrue(dialog._expiry_timer.isActive())
                for index, revision in enumerate(live.revisions):
                    dialog.revision_list.setCurrentRow(index)
                    self.assertIn(revision.content, dialog.preview.toPlainText())
                    self.assertIn(f'{revision.timestamp:%H:%M:%S}', dialog.preview.toPlainText())
                    self.assertEqual('You' in dialog.preview.toPlainText(), address != self.alice.address)
                    self.assertNotIn('<script>', dialog._revision_html[index])
                    self.assertNotIn('<tag>', dialog._revision_html[index])
                    self.assertNotIn('tfc-message-revisions:', dialog._revision_html[index])
                    self.assertNotIn('tfc-tm-cancel:', dialog._revision_html[index])
                dialog.reject()
                QCoreApplication.sendPostedEvents(None, QEvent.Type.DeferredDelete)

    def test_revision_links_require_selection_matching_author_and_multiple_revisions(self) -> None:
        """Ignore stale or foreign links and unedited messages without constructing a dialog."""
        message = replace(self.message, message_id=BytesMessageID(b'a' * FieldLength.MESSAGE_ID),
                          revisions=(MessageRevision(self.timestamp, self.message.content),))
        edited = replace(message, sender='Alice', is_from_user=False,
                         revisions=(*message.revisions, MessageRevision(self.timestamp + timedelta(seconds=1), 'Edit')))
        anchor = message_revisions_link(message.message_id, message.timestamp, message.sender, message.is_from_user)
        self.window._message_history_by_uid[self.alice_uid] = [message, edited]
        self.window.set_selected_recipient(None)
        self.window.show_message_revisions(anchor)
        self.window.set_selected_recipient(self.alice.address)
        self.window.show_message_revisions(anchor)
        self.window.show_message_revisions('unknown link')
        self.window.set_selected_recipient(self.bob.address)
        self.window.show_message_revisions(anchor)
        self.assertEqual(self.window.findChildren(MessageRevisionsDialog), [])

    def test_revision_dialog_errors_are_reported_without_changing_history(self) -> None:
        """Keep history intact when Qt or invalid revision data prevents opening the viewer."""
        revisions = (MessageRevision(self.timestamp, 'Original'),
                     MessageRevision(self.timestamp + timedelta(seconds=1), 'Edit'))
        message = replace(self.message, message_id=BytesMessageID(b'a' * FieldLength.MESSAGE_ID), revisions=revisions)
        self.window.set_selected_recipient(self.alice.address)
        self.window._message_history_by_uid[self.alice_uid] = [message]
        anchor = message_revisions_link(message.message_id, message.timestamp, message.sender, message.is_from_user)
        for error in (RuntimeError('Closed window'), ValueError('Invalid revision')):
            with self.subTest(error=type(error).__name__):
                with patch('src.gui.transmitter.main_window.conversation_pane.ephemeral_msg_log.MessageRevisionsDialog',
                           side_effect=error):
                    self.window.show_message_revisions(anchor)
                self.assertEqual(self.window.status_text, 'Could not open message revisions.')
                self.assertEqual(self.window._message_history_by_uid[self.alice_uid], [message])
                self.assertEqual(self.window.findChildren(MessageRevisionsDialog), [])

    def test_merge_edited_history_replaces_by_id_without_collapsing_other_authors(self) -> None:
        """Overlay live edits on stored text while retaining the same ID in other author lanes."""
        stored = replace(self.message, message_id=BytesMessageID(b'a' * FieldLength.MESSAGE_ID))
        live   = replace(stored, content='Live edit',
                         revisions=(MessageRevision(self.timestamp, stored.content),
                                    MessageRevision(self.timestamp + timedelta(seconds=1), 'Live edit')))
        incoming = replace(stored, sender='Alice', is_from_user=False)
        other    = replace(stored, sender='Bob')
        self.assertEqual(self.window._merge_message_history([stored, incoming, other], [live]), [live, incoming, other])

    def test_live_rows_and_stored_caches_are_bound_to_full_recipient_identity(self) -> None:
        """Appending to another account changes its cache without contaminating the selected transcript."""
        self.window.set_selected_recipient(self.alice.address)
        self.window.append_message_history(self.bob.address, replace(self.message, content='Bob only'))
        self.assertNotIn('Bob only', self.window.message_view.toPlainText())
        self.window.append_message_history(self.alice.address, self.message)
        self.assertIn('Session message', self.window.message_view.toPlainText())
        self.window.store_message_history(self.alice.address, [replace(self.message, content='Stored Alice')])
        self.assertTrue(self.window.has_stored_message_history(self.alice.address))
        self.assertFalse(self.window.has_stored_message_history(self.bob.address))
        self.window.render_message_history(self.alice.address)
        self.assertIn('Stored Alice', self.window.message_view.toPlainText())
        self.assertNotIn('Bob only', self.window.message_view.toPlainText())
        self.window.clear_message_history(self.alice.address)
        self.window.clear_message_history(self.alice.address)
        self.assertFalse(self.window.has_stored_message_history(self.alice.address))
        self.window.render_message_history(self.alice.address)
        self.assertNotIn('Session message', self.window.message_view.toPlainText())
        self.window.render_message_history(self.bob.address)
        self.assertIn('Bob only', self.window.message_view.toPlainText())

    def test_appends_by_window_uid_refresh_only_the_matching_profile_transcript(self) -> None:
        """Keep a queued row in its profile's transcript even when both profiles share a contact."""
        profiles       = self.backend.onion_service.profiles
        active_profile = profiles.active_profile_pub_key
        other_profile  = nick_to_profile_pub_key('Other profile')

        profiles.active_profile_pub_key = other_profile
        other_uid = self.window.message_history_uid(self.alice.address)
        profiles.active_profile_pub_key = active_profile

        self.window.set_selected_recipient(self.alice.address)
        self.window.render_current_message_view()
        document = self.window.message_view.document()
        revision = document.revision()
        other_row = replace(self.message, content='Queued for other profile')

        self.window.append_message_history(other_uid, other_row)
        self.assertEqual(document.revision(), revision)
        self.window.append_message_history(self.alice_uid, self.message)
        self.assertIn(self.message.content, document.toPlainText())
        self.assertNotIn(other_row.content, document.toPlainText())

        profiles.active_profile_pub_key = other_profile
        self.assertEqual(self.window.loaded_message_history(self.alice.address), [other_row])

    def test_expired_appends_loads_and_merges_cannot_restore_deleted_text(self) -> None:
        """Reject due rows in both input caches and overlapping stored/live history."""
        now = int(self.timestamp.timestamp())
        expired = [replace(self.message, content=f'Expired {deadline}', delete_at=deadline)
                   for deadline in (now - 1, now)]
        future  = replace(self.message, content='Future message', delete_at=now + 1)
        untimed = replace(self.message, content='Untimed message')
        self.window.set_selected_recipient(self.alice.address)
        revision = self.window.message_view.document().revision()

        with patch('src.gui.transmitter.main_window.conversation_pane.ephemeral_msg_log.time.time', return_value=now):
            for message in expired:
                self.window.append_message_history(self.alice.address, message)
            self.assertNotIn(self.alice_uid, self.window._message_history_by_uid)
            self.assertEqual(self.window.message_view.document().revision(), revision)
            self.window.store_message_history(self.alice.address, [*expired, future, untimed])
            self.assertEqual(self.window._stored_message_history_by_uid[self.alice_uid], [future, untimed])
            self.assertEqual(self.window._merge_message_history([*expired, future], [untimed, *expired, future]),
                             [future, untimed])
            different_deadline = replace(future, delete_at=now + 2)
            self.assertEqual(self.window._merge_message_history([future], [future, different_deadline]),
                             [future, different_deadline])
            self.window.append_message_history(self.alice.address, future)
            self.window.render_message_history(self.alice.address)
        self.assertIn('Future message', self.window.message_view.toPlainText())
        self.assertIn('Untimed message', self.window.message_view.toPlainText())
        self.assertNotIn('Expired', self.window.message_view.toPlainText())

    def test_pruning_removes_due_rows_from_both_caches_and_preserves_scroll(self) -> None:
        """Expire active and background rows at their original deadline without a reload."""
        now      = int(self.timestamp.timestamp())
        deadline = now + 60
        outgoing = replace(self.message, content='Timed outgoing', delete_at=deadline)
        incoming = replace(self.message, content='Timed stored reply', sender='Alice', is_from_user=False,
                           whisper=True, delete_at=deadline)
        future   = replace(self.message, content='Later deadline', delete_at=deadline + 1)

        untimed = [replace(self.message, content=f'Untimed {index} ' * 12,
                           timestamp=self.timestamp + timedelta(seconds=index + 1)) for index in range(60)]
        with patch('src.gui.transmitter.main_window.conversation_pane.ephemeral_msg_log.time.time', return_value=now) as clock:
            self.window.set_selected_recipient(self.alice.address)
            for message in [outgoing, *untimed]:
                self.window.append_message_history(self.alice.address, message)
            self.window.store_message_history(self.alice.address, [incoming, future])
            self.window.append_message_history(self.bob.address, outgoing)
            self.window.store_message_history(self.bob.address, [incoming, self.message])
            self.window.render_message_history(self.alice.address)
            self.app.processEvents()
            scrollbar = self.window.message_view.verticalScrollBar()
            self.assertGreater(scrollbar.maximum(), 75)
            scrollbar.setValue(75)
            revision = self.window.message_view.document().revision()
            clock.return_value = deadline - 1
            self.window.prune_expired_messages()
            self.assertEqual(self.window.message_view.document().revision(), revision)
            self.assertIn('Timed outgoing', self.window.message_view.toPlainText())
            self.assertIn('Timed stored reply', self.window.message_view.toPlainText())

            clock.return_value = deadline
            self.window.prune_expired_messages()
            self.app.processEvents()
            self.assertEqual(scrollbar.value(), 75)
            self.assertEqual(self.window._message_history_by_uid[self.alice_uid], untimed)
            self.assertEqual(self.window._stored_message_history_by_uid[self.alice_uid], [future])
            self.assertEqual(self.window._message_history_by_uid[self.bob_uid], [])
            self.assertEqual(self.window._stored_message_history_by_uid[self.bob_uid], [self.message])
            self.assertNotIn('Timed', self.window.message_view.toPlainText())
            self.assertIn('Later deadline', self.window.message_view.toPlainText())
            self.assertIn('Untimed 0', self.window.message_view.toPlainText())
            revision = self.window.message_view.document().revision()
            self.window.prune_expired_messages()
            self.assertEqual(self.window.message_view.document().revision(), revision)
            self.backend.access_message_log.assert_not_called()

    def test_background_expiry_does_not_replace_another_or_unselected_document(self) -> None:
        """Prune inactive caches even when no conversation is selected."""
        now = int(self.timestamp.timestamp())
        with patch('src.gui.transmitter.main_window.conversation_pane.ephemeral_msg_log.time.time', return_value=now) as clock:
            for selected in (self.alice.address, None):
                with self.subTest(selected=selected):
                    clock.return_value = now
                    self.window.set_selected_recipient(selected)
                    self.window.render_current_message_view()
                    self.window.append_message_history(self.bob.address, replace(self.message, delete_at=now + 1))
                    revision = self.window.message_view.document().revision()
                    clock.return_value = now + 1
                    self.window.prune_expired_messages()
                    self.assertEqual(self.window._message_history_by_uid[self.bob_uid], [])
                    self.assertEqual(self.window.message_view.document().revision(), revision)

    def test_history_identity_requires_a_profile_and_retains_the_last_authenticated_owner(self) -> None:
        """Reject unowned contact history and keep the owning profile after backend detachment."""
        self.window._backend = None
        self.window._message_history_profile = None

        self.assertEqual(self.window.message_history_uid(SYSTEM_LOG_ACCOUNT), WindowUID.system_messages())
        with self.assertRaisesRegex(RuntimeError, 'Transmitter backend is not ready'):
            self.window.message_history_uid(self.alice.address)

        self.window._backend = self.backend
        self.assertEqual(self.window.message_history_uid(self.alice.address), self.alice_uid)

        other_profile = nick_to_profile_pub_key('Other profile')
        self.backend.onion_service.profiles.active_profile_pub_key = other_profile
        other_uid = self.window.message_history_uid(self.alice.address)
        self.assertNotEqual(other_uid, self.alice_uid)

        self.window._backend = None
        self.assertEqual(self.window.message_history_uid(self.alice.address), other_uid)
        self.assertEqual(self.window.message_history_uid(GROUP_SELECTOR_PREFIX + self.group.group_id),
                         WindowUID.for_profile_group(other_profile, GroupID.from_string(self.group.group_id)))

    def test_scroll_capture_ignores_placeholder_and_detached_panes_without_rendered_identity(self) -> None:
        """Avoid assigning an unowned viewport to a contact while preserving saved scroll positions."""
        self.window._backend = None
        self.window.render_current_message_view()
        self.window._conversation_scroll_by_uid[self.bob_uid] = 75
        document = self.window.message_view.toHtml()

        for address in (ADD_CONTACT_PLACEHOLDER_ACCOUNT, self.alice.address):
            with self.subTest(address=address):
                self.window.remember_conversation_scroll_position(address)
                self.assertEqual(self.window._conversation_scroll_by_uid, {self.bob_uid: 75})
                self.assertIsNone(self.window._rendered_message_uid)
                self.assertEqual(self.window.message_view.toHtml(), document)

    def test_history_move_rebinds_rendered_identity_before_capturing_the_old_panes_scroll(self) -> None:
        """Keep the visible document and subsequent viewport capture bound to the moved conversation."""
        self.window.set_selected_recipient(self.alice.address)
        self.window.append_message_history(self.alice.address, self.message)
        document = self.window.message_view.toHtml()

        self.window.move_message_history(self.alice_uid, self.bob_uid)

        self.assertEqual(self.window._rendered_message_uid, self.bob_uid)
        self.assertEqual(self.window.loaded_message_history(self.bob.address), [self.message])
        self.assertEqual(self.window.loaded_message_history(self.alice.address), [])
        self.assertEqual(self.window.message_view.toHtml(), document)

        self.window.remember_conversation_scroll_position(self.alice.address)

        self.assertEqual(self.window._conversation_scroll_by_uid,
                         {self.bob_uid: self.window.message_view.verticalScrollBar().value()})

    def test_history_move_for_same_or_missing_address_preserves_caches_and_document(self) -> None:
        """Leave retained messages and the selected transcript intact for no-op moves."""
        self.window.set_selected_recipient(self.alice.address)
        self.window.append_message_history(self.alice.address, self.message)
        self.window.store_message_history(self.alice.address, [self.message])
        self.window._conversation_scroll_by_uid[self.alice_uid] = 75
        document = self.window.message_view.toHtml()
        live = self.window._message_history_by_uid[self.alice_uid]
        stored = self.window._stored_message_history_by_uid[self.alice_uid]

        for old_uid in (self.alice_uid, WindowUID(b'missing')):
            with self.subTest(old_uid=old_uid):
                self.window.move_message_history(old_uid, self.alice_uid)
                self.assertEqual(self.window._message_history_by_uid, {self.alice_uid: live})
                self.assertEqual(self.window._stored_message_history_by_uid, {self.alice_uid: stored})
                self.assertIs(self.window._message_history_by_uid[self.alice_uid], live)
                self.assertIs(self.window._stored_message_history_by_uid[self.alice_uid], stored)
                self.assertEqual(self.window._conversation_scroll_by_uid, {self.alice_uid: 75})
                self.assertEqual(self.window.selected_address, self.alice.address)
                self.assertEqual(self.window.message_view.toHtml(), document)

    def test_history_move_retains_live_and_stored_rows_and_restores_scroll_under_new_address(self) -> None:
        """Render both retained history sources after account replacement and a repeated move."""
        old_address = self.alice.address
        new_contact = contact_display_from_contact(create_contact('Charlie'))
        new_address = new_contact.address
        new_uid     = self.window.message_history_uid(new_address)

        live = [replace(self.message, content=f'Live row {index}',
                        timestamp=self.timestamp + timedelta(seconds=index)) for index in range(50)]
        stored = replace(self.message, content='Stored incoming message', sender='Alice', is_from_user=False,
                         timestamp=self.timestamp - timedelta(seconds=1))
        self.window._message_history_by_uid[self.alice_uid] = live
        self.window.store_message_history(old_address, [stored])
        self.window._conversation_scroll_by_uid[self.alice_uid] = 75

        self.window.move_message_history(self.alice_uid, new_uid)
        self.window.move_message_history(self.alice_uid, new_uid)
        self.assertEqual(self.window._message_history_by_uid, {new_uid: live})
        self.assertEqual(self.window._stored_message_history_by_uid, {new_uid: [stored]})
        self.assertEqual(self.window._conversation_scroll_by_uid, {new_uid: 75})
        self.assertFalse(self.window.has_stored_message_history(old_address))
        self.assertTrue(self.window.has_stored_message_history(new_address))

        self.backend.list_contacts.return_value = [new_contact, self.bob]
        self.window.refresh_contacts(emit_selection=False)
        self.window.set_selected_recipient(new_address)
        self.window.render_message_history(new_address)
        QCoreApplication.processEvents()
        transcript = self.window.message_view.toPlainText()
        self.assertIn('Stored incoming message', transcript)
        for index in range(50):
            self.assertIn(f'Live row {index}\n', transcript)
        self.assertLess(transcript.index('Stored incoming message'), transcript.index('Live row 0'))
        self.assertEqual(self.window.message_view.verticalScrollBar().value(), 75)
        self.assertNotIn(new_uid, self.window._conversation_scroll_by_uid)
        self.assertTrue(self.window.conversation_pane.header.load_history_button.isEnabled())

    def test_history_move_merges_destination_once_without_changing_another_conversation(self) -> None:
        """Keep chronological rows, deduplicate replay and preserve destination scroll."""
        new_address = contact_display_from_contact(create_contact('Charlie')).address
        new_uid     = self.window.message_history_uid(new_address)
        self.window.set_selected_recipient(self.bob.address)
        bob_message = replace(self.message, content='Bob only')
        self.window.append_message_history(self.bob.address, bob_message)
        self.window.store_message_history(self.bob.address, [bob_message])
        document = self.window.message_view.toHtml()

        incoming = replace(self.message, sender='Alice', content='Incoming', is_from_user=False,
                           timestamp=self.timestamp - timedelta(seconds=1))
        later = replace(self.message, content='Destination only', timestamp=self.timestamp + timedelta(seconds=1))
        replay = replace(self.message, timestamp=self.timestamp.replace(microsecond=123456))

        self.window._message_history_by_uid[self.alice_uid] = [self.message, incoming]
        self.window._message_history_by_uid[new_uid] = [later, replay]
        self.window.store_message_history(self.alice.address, [incoming, self.message])
        self.window.store_message_history(new_address, [replay, later])
        self.window._conversation_scroll_by_uid.update({self.alice_uid: 75, new_uid: 30, self.bob_uid: 10})

        for _ in range(2):
            self.window.move_message_history(self.alice_uid, new_uid)
            self.assertEqual(self.window._message_history_by_uid,
                             {self.bob_uid: [bob_message], new_uid: [incoming, self.message, later]})
            self.assertEqual(self.window._stored_message_history_by_uid,
                             {self.bob_uid: [bob_message], new_uid: [incoming, self.message, later]})
            self.assertEqual(self.window._conversation_scroll_by_uid, {new_uid: 30, self.bob_uid: 10})
            self.assertEqual(self.window.selected_address, self.bob.address)
            self.assertEqual(self.window.message_view.toHtml(), document)

    def test_history_move_keeps_loaded_empty_history_distinct_from_unloaded_history(self) -> None:
        """Retain the manual-loading state when only one source cache exists."""
        self.window._message_history_by_uid[self.alice_uid] = []
        self.window.move_message_history(self.alice_uid, self.bob_uid)
        self.assertEqual(self.window._message_history_by_uid, {self.bob_uid: []})
        self.assertFalse(self.window.has_stored_message_history(self.bob.address))
        self.assertEqual(self.window._conversation_scroll_by_uid, {})

        self.window.clear_message_history(self.bob.address)
        self.window.store_message_history(self.alice.address, [])
        self.window.move_message_history(self.alice_uid, self.bob_uid)
        self.assertEqual(self.window._message_history_by_uid, {})
        self.assertEqual(self.window._stored_message_history_by_uid, {self.bob_uid: []})
        self.assertFalse(self.window.has_stored_message_history(self.alice.address))
        self.assertTrue(self.window.has_stored_message_history(self.bob.address))
        self.window.set_selected_recipient(self.bob.address)
        self.window.render_message_history(self.bob.address)
        self.assertTrue(self.window.conversation_pane.header.load_history_button.isEnabled())
        self.assertTrue(self.window.message_view._session_placeholder.isVisible())

    def test_stored_and_live_overlap_is_deduplicated_by_display_identity(self) -> None:
        """Ignore subsecond storage rounding and cancellation metadata while keeping distinct row kinds."""
        microseconds = replace(self.message, timestamp=self.timestamp.replace(microsecond=123456), cancel_batch_id='live')
        variants = [replace(self.message, **changes) for changes in
                    ({'sender': 'Alice'}, {'content': 'Other'}, {'whisper': True}, {'system': True}, {'event': True},
                     {'is_from_user': False}, {'file_name': 'archive.zip'}, {'file_size': '1.0MB'})]
        later = replace(self.message, timestamp=self.timestamp + timedelta(seconds=1))
        merged = self.window._merge_message_history([later, self.message], [microseconds, *variants])
        self.assertEqual(len(merged), 10)
        self.assertIs(merged[0], self.message)
        self.assertIs(merged[-1], later)
        self.assertEqual(self.window._merge_message_history([], []), [])

    def test_current_view_selects_system_normal_group_and_no_selection_documents(self) -> None:
        """Use the selected account to choose the cache and whether to show group senders."""
        selector = GROUP_SELECTOR_PREFIX + self.group.group_id
        self.window.append_message_history(selector, replace(self.message, sender='Alice', content='Group only'))
        self.window.set_selected_recipient(selector)
        self.window.render_current_message_view()
        self.assertIn('Alice', self.window.message_view.toPlainText())
        self.assertIn('Group only', self.window.message_view.toPlainText())
        self.window.set_selected_recipient(SYSTEM_LOG_ACCOUNT)
        self.window.render_current_message_view()
        self.assertIn('Command history for the session', self.window.message_view.toPlainText())
        self.window.append_system_log('<dangerous command>')
        self.assertIn('<dangerous command>', self.window.message_view.toPlainText())
        self.assertIn('&lt;dangerous command&gt;', self.window._system_log_history[-1])
        self.window.set_selected_recipient(self.alice.address)
        self.window.append_system_log('Invisible command')
        self.assertNotIn('Invisible command', self.window.message_view.toPlainText())
        self.window.set_selected_recipient(None)
        self.window.render_current_message_view(preserve_scroll=True)
        self.assertIn('No conversation selected.', self.window.message_view.toPlainText())
        self.window.clear_system_log()
        self.window.render_system_log()
        self.assertEqual(self.window._system_log_history, [])

    def test_loaded_empty_history_and_temporary_notice_control_manual_action(self) -> None:
        """Allow another date selection after an empty result in an eligible conversation."""
        self.window.store_message_history(self.alice.address, [])
        self.window._message_history_notice_address = self.alice.address
        self.window.render_message_history(self.alice.address)
        self.assertTrue(self.window.conversation_pane.header.load_history_button.isEnabled())
        self.window._message_history_notice_address = None
        self.window.render_message_history(self.alice.address)
        self.assertTrue(self.window.conversation_pane.header.load_history_button.isEnabled())
        self.window.render_system_log()
        self.assertFalse(self.window.conversation_pane.header.load_history_button.isEnabled())
        self.window._backend = None
        self.window.render_message_history(self.bob.address)
        self.assertFalse(self.window.conversation_pane.header.load_history_button.isEnabled())
        self.window.render_message_history(SYSTEM_LOG_ACCOUNT)
        self.assertFalse(self.window.conversation_pane.header.load_history_button.isEnabled())

    def test_psk_pending_warning_precedes_empty_state_but_live_or_loaded_history_remains_visible(self) -> None:
        """Receiver-side PSK unavailability suppresses loading without hiding real cached messages."""
        pending = replace(contact_display_from_contact(create_contact(kex_status=KexStatus.PSK_NO_RX_PSK)),
                          kex_type=KexType.PSK_PRINTOUT)
        self.window.apply_contact_display(pending)
        self.assertTrue(self.window.contact_waiting_for_receiver_psk(self.alice.address))
        self.assertFalse(self.window.contact_waiting_for_receiver_psk(self.bob.address))
        self.assertFalse(self.window.contact_waiting_for_receiver_psk('missing'))
        wiki = Path(self.enterContext(TemporaryDirectory()))
        self.enterContext(patch.object(HelpFiles, 'wiki_root', wiki))
        for medium, article, heading in (
            (KexType.PSK_PRINTOUT, '7_psk_5_import_printouts.html', 'Importing PSK printouts'),
            (KexType.PSK_THUMB_DRIVE, '7_psk_6_import_thumbdrive.html', 'Importing PSK thumb drives'),
        ):
            with self.subTest(medium=medium):
                (wiki / article).write_text(f'<h1>{heading}</h1>', encoding='utf-8')
                self.window.apply_contact_display(replace(pending, kex_type=medium))
                self.window.render_message_history(self.alice.address)
                self.assertIn(heading, self.window.message_view.toPlainText())
                self.assertEqual(self.window.message_view.document().baseUrl(), QUrl.fromLocalFile(f'{wiki}/'))

        self.assertFalse(self.window.conversation_pane.header.load_history_button.isEnabled())
        self.window.set_selected_recipient(self.alice.address)
        self.window.append_message_history(self.alice.address, self.message)
        self.assertIn('Session message', self.window.message_view.toPlainText())
        self.assertTrue(self.window.message_view.document().baseUrl().isEmpty())
        self.window.clear_message_history(self.alice.address)
        self.window.store_message_history(self.alice.address, [])
        self.window.render_message_history(self.alice.address)
        self.assertTrue(self.window.message_view._session_placeholder.isVisible())

    def test_saved_address_scroll_restores_once_and_live_updates_preserve_viewport(self) -> None:
        """Returning to an account restores its previous position while later fresh renders follow the newest row."""
        self.window.store_message_history(self.alice.address, [])
        for index in range(100):
            self.window.append_message_history(self.alice.address, replace(self.message, content=f'Row {index}'))
        self.window.render_message_history(self.alice.address)
        self.app.processEvents()
        scrollbar = self.window.message_view.verticalScrollBar()
        self.assertEqual(scrollbar.value(), scrollbar.maximum())
        scrollbar.setValue(75)
        self.window.remember_conversation_scroll_position(self.alice.address)
        self.window.set_selected_recipient(self.bob.address)
        self.window.render_message_history(self.bob.address)
        self.app.processEvents()
        self.window.set_selected_recipient(self.alice.address)
        self.window.render_message_history(self.alice.address)
        self.app.processEvents()
        self.assertEqual(scrollbar.value(), 75)
        self.window.append_message_history(self.alice.address, replace(self.message, content='Later'))
        self.app.processEvents()
        self.assertEqual(scrollbar.value(), 75)
        self.window.render_message_history(self.alice.address)
        self.app.processEvents()
        self.assertEqual(scrollbar.value(), scrollbar.maximum())
        self.window.set_messages_html('Short', preserve_scroll=True, scroll_value=100000)
        self.app.processEvents()
        self.assertEqual(scrollbar.value(), scrollbar.maximum())
        self.window.set_messages_html('<br>'.join('Log row' for _ in range(100)))
        self.app.processEvents()
        scrollbar.setValue(30)
        self.window.remember_conversation_scroll_position(SYSTEM_LOG_ACCOUNT)
        self.window.render_system_log()
        self.app.processEvents()
        self.assertEqual(scrollbar.value(), scrollbar.maximum())
        self.window.render_system_log(preserve_scroll=True)

    def test_destroyed_transcript_retires_all_deferred_scroll_callbacks(self) -> None:
        """Message and warning scroll callbacks cannot run against a deleted scrollbar."""
        view = self.window.message_view
        self.window.set_messages_html('Fresh')
        self.window.set_messages_html('Preserved', preserve_scroll=True)
        self.window._set_psk_warning_html('<h1>Warning</h1>', preserve_scroll=True)
        destroyed = QSignalSpy(view.destroyed)
        view.deleteLater()
        QCoreApplication.sendPostedEvents(None, QEvent.Type.DeferredDelete)
        self.assertEqual(destroyed.count(), 1)
        self.app.processEvents()

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                            Backend connection                             │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_automatic_history_requests_captured_address_once_and_ignores_stale_selection(self) -> None:
        """The queued history action uses its account and the owner rejects it after browsing elsewhere."""
        self.backend.settings.load_message_log_automatically = True
        self.backend.access_message_log.return_value = LogAccessDisplay('', 'Loaded', (self.message,), True)
        self.window.set_selected_recipient(self.alice.address)
        self.window.render_message_history(self.alice.address)
        self.window.render_message_history(self.alice.address)
        self.app.processEvents()
        self.backend.access_message_log.assert_called_once_with(self.alice.address, 0, False)
        self.assertIn('Session message', self.window.message_view.toPlainText())
        self.window.clear_message_history(self.alice.address)
        self.backend.access_message_log.reset_mock()
        self.window.render_message_history(self.alice.address)
        self.window.set_selected_recipient(self.bob.address)
        self.app.processEvents()
        self.backend.access_message_log.assert_not_called()

    def test_cancel_link_uses_backend_kind_batch_and_cache_address_after_browsing(self) -> None:
        """Cancel Alice's queued file while browsing Bob without reinterpreting the displayed account."""
        self.window.append_message_history(self.alice.address, self.queued('batch-file', file=True))
        self.window.set_selected_recipient(self.bob.address)
        self.backend.cancel_traffic_masked_batch.return_value = (True, 'Canceled Alice file')
        self.assertTrue(self.window.handle_message_anchor('tfc-tm-cancel:file:batch-file'))
        self.backend.cancel_traffic_masked_batch.assert_called_once_with('batch-file', PayloadType.FILE)
        row = self.window._message_history_by_uid[self.alice_uid][0]
        self.assertTrue(row.canceled)
        self.assertEqual(row.cancel_batch_id, '')
        self.assertEqual(row.cancel_kind, '')
        self.assertEqual(self.window.status_text, 'Canceled Alice file')
        self.assertNotIn('archive.zip', self.window.message_view.toPlainText())
        self.window.render_message_history(self.alice.address)
        self.assertNotIn('tfc-tm-cancel:', self.window.message_view.toHtml())

    def test_cancel_denied_verdict_clears_obsolete_link_without_marking_sent_row_canceled(self) -> None:
        """A consumed backend batch keeps its transcript text and retires the now-invalid control."""
        row = self.queued('batch-1')
        self.window.append_message_history(self.alice.address, row)
        self.window.set_selected_recipient(self.alice.address)
        self.backend.cancel_traffic_masked_batch.return_value = (False, 'Already sent')
        self.window.handle_message_anchor('tfc-tm-cancel:message:batch-1')
        self.backend.cancel_traffic_masked_batch.assert_called_once_with('batch-1', PayloadType.MESSAGE)
        updated = self.window._message_history_by_uid[self.alice_uid][0]
        self.assertFalse(updated.canceled)
        self.assertEqual(updated.cancel_batch_id, '')
        self.assertIn('batch-1', self.window.message_view.toPlainText())

    def test_invalid_missing_and_unready_cancellation_never_calls_backend(self) -> None:
        """Malformed links are consumed locally, and unrecognized or expired targets fail visibly closed."""
        self.assertFalse(self.window.handle_message_anchor('https://example.test'))
        for anchor in ('tfc-tm-cancel:message', 'tfc-tm-cancel:message:'):
            with self.subTest(anchor=anchor):
                self.assertTrue(self.window.handle_message_anchor(anchor))
        self.window.handle_message_anchor('tfc-tm-cancel:unknown:batch-1')
        self.assertEqual(self.window.status_text, 'Invalid traffic-masking cancellation target.')
        self.window.handle_message_anchor('tfc-tm-cancel:message:expired')
        self.assertEqual(self.window.status_text, 'Traffic-masked payload is no longer cancelable.')
        self.window.append_message_history(self.alice.address, self.queued('batch-1'))
        self.window._backend = None
        self.window.handle_message_anchor('tfc-tm-cancel:message:batch-1')
        self.assertEqual(self.window.status_text, 'Transmitter backend is not ready')
        self.backend.cancel_traffic_masked_batch.assert_not_called()
        self.assertEqual(self.window._message_history_by_uid[self.alice_uid][0].cancel_batch_id, 'batch-1')

    def test_cancellation_backend_failure_keeps_row_available_for_retry(self) -> None:
        """No optimistic cache mutation precedes an authoritative cancellation verdict."""
        row = self.queued('batch-1')
        self.window.append_message_history(self.alice.address, row)
        self.backend.cancel_traffic_masked_batch.side_effect = OSError('Sender unavailable')
        with self.assertRaisesRegex(OSError, 'Sender unavailable'):
            self.window.handle_message_anchor('tfc-tm-cancel:message:batch-1')
        self.assertIs(self.window._message_history_by_uid[self.alice_uid][0], row)

    def test_sender_consumed_batches_clear_each_cache_and_rerender_only_selected_address_once(self) -> None:
        """A backend consumption batch updates all recipients before one visible transcript refresh."""
        first = self.queued('batch-1')
        second = self.queued('batch-2')
        bob = self.queued('bob-batch')
        self.window.append_message_history(self.alice.address, first)
        self.window.append_message_history(self.alice.address, second)
        self.window.append_message_history(self.bob.address, bob)
        self.window.set_selected_recipient(self.alice.address)
        self.window.render_message_history(self.alice.address)
        self.app.processEvents()
        changed = QSignalSpy(self.window.message_view.textChanged)
        self.window.clear_sent_traffic_masking_cancel_buttons(['expired', 'batch-1', 'batch-2', 'bob-batch'])
        self.assertEqual(changed.count(), 1)
        self.assertNotIn('tfc-tm-cancel:', self.window.message_view.toHtml())
        self.assertEqual([row.cancel_batch_id for row in self.window._message_history_by_uid[self.alice_uid]],
                         ['', ''])
        self.assertEqual(self.window._message_history_by_uid[self.bob_uid][0].cancel_batch_id, '')
        self.assertTrue(all(not row.canceled for row in self.window._message_history_by_uid[self.alice_uid]))
        self.window.set_selected_recipient(None)
        self.window.clear_sent_traffic_masking_cancel_buttons(['expired'])
        self.window.set_selected_recipient(self.bob.address)
        self.window.append_message_history(self.alice.address, self.queued('another'))
        self.window.clear_sent_traffic_masking_cancel_buttons(['another'])

    def test_psk_warning_read_failure_is_visible_fallback_text(self) -> None:
        """An unavailable local warning file produces explicit warning content instead of an empty document."""
        wiki = Path(self.enterContext(TemporaryDirectory()))
        self.enterContext(patch.object(HelpFiles, 'wiki_root', wiki))
        fallback = '<h1>PSK Import Warning</h1><p>PSK import warning text is unavailable.</p>'
        self.assertEqual(self.window._receiver_psk_pending_warning_html(KexType.PSK_PRINTOUT), fallback)

        (wiki / '7_psk_5_import_printouts.html').touch()
        with patch.object(Path, 'read_text', side_effect=OSError('Cannot read warning')):
            self.assertEqual(self.window._receiver_psk_pending_warning_html(KexType.PSK_PRINTOUT), fallback)
