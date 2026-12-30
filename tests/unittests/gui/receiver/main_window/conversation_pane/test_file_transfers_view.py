"""Test profile-bound reception progress and confinement of transcript file links.

Copyright (C) 2013-2027  Markus Ottela
Licensed under the GNU GPL v3 or later.
"""

import os
import unittest

from dataclasses import replace
from datetime import datetime, timedelta
from html import escape
from pathlib import Path
from tempfile import TemporaryDirectory
from types import SimpleNamespace
from typing import cast, ClassVar
from unittest.mock import Mock, patch
from urllib.parse import quote

os.environ.setdefault('QT_QPA_PLATFORM', 'offscreen')

from PySide6.QtCore import QCoreApplication, QEvent, QPoint, QPointF, Qt, QUrl
from PySide6.QtGui import QContextMenuEvent, QMouseEvent, QTextDocument
from PySide6.QtTest import QTest
from PySide6.QtWidgets import QApplication, QMenu, QPushButton, QWidget

from src.backend.receiver.files.contact_file_reception import PendingFileNotice
from src.common.entities.window_uid import WindowUID
from src.common.statics import DataDir
from src.gui.common.file_manager import open_file_in_disposable_vm, reveal_file_in_manager
from src.gui.receiver.backend_and_state.display_models import FileReceptionDisplay, FileTransferDisplay, MessageDisplay
from src.gui.receiver.common import RECEIVED_FILE_LINK_PREFIX
from src.gui.receiver.main_window.conversation_pane import file_transfers_view
from src.gui.receiver.main_window.conversation_pane.ephemeral_msg_log_renderer import ReceiverEphemeralMsgLogMixin
from src.gui.receiver.main_window.receiver_main_window import ReceiverMainWindow
from tests.factories import create_contact


class TestFileTransfersView(unittest.TestCase):
    """Use the real owning page and transcript, with renderer and desktop-launch boundaries isolated."""

    app: ClassVar[QApplication]

    @classmethod
    def setUpClass(cls) -> None:
        """Retain an application for Receiver widgets and actual mouse delivery."""
        cls.app = cast(QApplication, QApplication.instance() or QApplication([]))

    def setUp(self) -> None:
        """Give Alice two owning profiles and Bob distinct progress and file identities."""
        self.page = ReceiverMainWindow()
        self.page.resize(1200, 800)
        self.page.show()
        self.app.processEvents()
        self.state = self.page._conversation_state
        self.alice = str(WindowUID.for_contact(create_contact()))
        self.family = str(WindowUID.for_contact(create_contact(profile_name='Family')))
        self.bob = str(WindowUID.for_contact(create_contact('Bob')))
        self.state.active_uid = self.alice
        self.timestamp = datetime(2026, 1, 2, 12)
        self.alice_progress = FileReceptionDisplay(f'multicast:{self.alice}:first', self.alice, 'Alice',
                                                   'Receiving file', '', 0.25, 2, 8, self.timestamp)
        self.family_progress = replace(self.alice_progress, transfer_id=f'multicast:{self.family}:first', uid=self.family)
        self.bob_progress = replace(self.alice_progress, transfer_id=f'multicast:{self.bob}:first', uid=self.bob, sender='Bob')
        self.masked = FileTransferDisplay('archive.zip', '2 MB', 'Alice', '25%', 0.25, self.alice)
        self.temporary = TemporaryDirectory()
        self.addCleanup(self.temporary.cleanup)
        self.root = Path(self.temporary.name) / 'received_files'
        self.file = self.root / 'Alice' / 'archive with spaces.zip'
        self.file.parent.mkdir(parents=True)
        self.file.write_bytes(b'file')
        directory = SimpleNamespace(RECEIVED_FILES=str(self.root))
        self.directory_patch = patch.object(file_transfers_view, DataDir.__name__, directory)
        self.directory_patch.start()
        self.addCleanup(self.directory_patch.stop)
        self.reveal_patch = patch.object(file_transfers_view, reveal_file_in_manager.__name__, return_value=True)
        self.reveal       = self.reveal_patch.start()
        self.addCleanup(self.reveal_patch.stop)

    def tearDown(self) -> None:
        """Destroy the live transcript with its owning page."""
        self.page.close()
        self.page.deleteLater()
        QCoreApplication.sendPostedEvents(None, QEvent.Type.DeferredDelete)

    @staticmethod
    def anchor(path: Path) -> str:
        """Encode a filesystem path using the same Receiver link scheme as message rendering."""
        return RECEIVED_FILE_LINK_PREFIX + quote(str(path), safe='')

    def prepare_transcript(self, anchor: str) -> list[QPoint]:
        """Return actual viewport positions inside the file anchor and adjacent ordinary text."""
        self.page._messages.setHtml(f'<p><a href="{escape(anchor)}">Archive</a></p><p>Plain text</p>')
        self.app.processEvents()
        positions = []
        for text in ('Archive', 'Plain text'):
            cursor = self.page._messages.document().find(text)
            self.assertFalse(cursor.isNull())
            cursor.setPosition(cursor.selectionStart() + 2)
            positions.append(self.page._messages.cursorRect(cursor).center())
        self.assertEqual(self.page._messages.anchorAt(positions[0]), anchor)
        self.assertEqual(self.page._messages.anchorAt(positions[1]), '')
        return positions

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                     GUI interaction / state transitions                   │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_real_viewport_hover_and_leave_update_link_cursor_without_launching_desktop(self) -> None:
        """The installed event filter must receive actual hover events, including return to ordinary text."""
        link, text = self.prepare_transcript(self.anchor(self.file))
        viewport = self.page._messages_viewport
        QTest.mouseMove(viewport, link)
        self.assertEqual(viewport.cursor().shape(), Qt.CursorShape.PointingHandCursor)
        QTest.mouseMove(viewport, text)
        self.assertEqual(viewport.cursor().shape(), Qt.CursorShape.ArrowCursor)
        QTest.mouseMove(viewport, link)
        self.assertEqual(viewport.cursor().shape(), Qt.CursorShape.PointingHandCursor)
        QCoreApplication.sendEvent(viewport, QEvent(QEvent.Type.Leave))
        self.assertEqual(viewport.cursor().shape(), Qt.CursorShape.ArrowCursor)
        self.reveal.assert_not_called()

    def test_only_primary_double_click_on_received_anchor_reveals_exact_file_once(self) -> None:
        """Ordinary selection, secondary double-clicks and non-link text must never invoke the desktop."""
        link, text = self.prepare_transcript(self.anchor(self.file))
        viewport = self.page._messages_viewport
        QTest.mouseClick(viewport, Qt.MouseButton.LeftButton, pos=link)
        QTest.mouseDClick(viewport, Qt.MouseButton.RightButton, pos=link)
        QTest.mouseDClick(viewport, Qt.MouseButton.LeftButton, pos=text)
        self.reveal.assert_not_called()
        QTest.mouseDClick(viewport, Qt.MouseButton.LeftButton, pos=link)
        self.reveal.assert_called_once_with(self.file.resolve())

    def test_unrelated_events_and_failed_reveal_are_not_consumed(self) -> None:
        """Unhandled events retain Qt behavior and a failed desktop launch is not reported as handled."""
        link, _ = self.prepare_transcript(self.anchor(self.file))
        viewport = self.page._messages_viewport
        self.assertFalse(self.page._handle_transcript_mouse_event(self.page, QEvent(QEvent.Type.Leave)))
        self.assertFalse(self.page._handle_transcript_mouse_event(viewport, QEvent(QEvent.Type.FocusIn)))
        event = QMouseEvent(QEvent.Type.MouseButtonDblClick, QPointF(link), QPointF(link),
                            Qt.MouseButton.LeftButton, Qt.MouseButton.LeftButton, Qt.KeyboardModifier.NoModifier)
        event.ignore()
        self.reveal.return_value = False
        self.assertFalse(self.page._handle_transcript_mouse_event(viewport, event))
        self.assertFalse(event.isAccepted())
        self.reveal.assert_called_once_with(self.file.resolve())
        self.reveal.return_value = True
        self.assertTrue(self.page._handle_transcript_mouse_event(viewport, event))
        self.assertTrue(event.isAccepted())
        self.assertEqual(self.reveal.call_count, 2)

    def test_file_context_menu_offers_location_and_qubes_disposable_action(self) -> None:
        """Route real menu actions to the received file without launching external programs."""
        link, _  = self.prepare_transcript(self.anchor(self.file))
        viewport = self.page._messages_viewport
        for qubes in (False, True):
            with self.subTest(qubes=qubes):
                menu  = QMenu(self.page._messages)
                event = QContextMenuEvent(QContextMenuEvent.Reason.Mouse, link, viewport.mapToGlobal(link))
                event.ignore()
                self.reveal.reset_mock()
                with patch.object(file_transfers_view, QMenu.__name__, return_value=menu) as create_menu, \
                        patch.object(menu, 'popup') as popup, \
                        patch.object(file_transfers_view, open_file_in_disposable_vm.__name__, return_value=True) as disposable:
                    self.assertTrue(self.page._show_received_file_menu(event, qubes=qubes))
                    self.assertTrue(event.isAccepted())
                    create_menu.assert_called_once_with(self.page._messages)
                    popup.assert_called_once_with(event.globalPos())
                    actions  = menu.actions()
                    expected = ['Open file location']
                    if qubes:
                        expected.append('Open in disposable VM')
                    self.assertEqual([action.text() for action in actions], expected)
                    self.reveal.assert_not_called()
                    disposable.assert_not_called()
                    actions[0].trigger()
                    self.reveal.assert_called_once_with(self.file.resolve())
                    if qubes:
                        actions[1].trigger()
                        disposable.assert_called_once_with(self.file.resolve())
                    else:
                        disposable.assert_not_called()
                menu.aboutToHide.emit()

    def test_context_menu_ignores_plain_text_and_consumes_invalid_received_links_without_actions(self) -> None:
        """Keep the normal text menu while preventing file actions for paths outside reception storage."""
        link, text = self.prepare_transcript(self.anchor(Path(self.temporary.name) / 'outside.txt'))
        for position, handled in ((text, False), (link, True)):
            with self.subTest(handled=handled):
                event = QContextMenuEvent(QContextMenuEvent.Reason.Mouse, position,
                                          self.page._messages_viewport.mapToGlobal(position))
                event.ignore()
                with patch.object(file_transfers_view, QMenu.__name__) as create_menu:
                    self.assertEqual(self.page._show_received_file_menu(event, qubes=True), handled)
                    self.assertEqual(event.isAccepted(), handled)
                    create_menu.assert_not_called()
        self.reveal.assert_not_called()

    def test_disposable_vm_action_rechecks_path_before_launch(self) -> None:
        """Reject invalid and escaped paths even when the action is invoked directly."""
        outside = Path(self.temporary.name) / 'outside.txt'
        with patch.object(file_transfers_view, open_file_in_disposable_vm.__name__, return_value=False) as disposable:
            for anchor in ('https://example.com/file', self.anchor(outside)):
                with self.subTest(anchor=anchor):
                    self.assertFalse(self.page._open_received_file_in_disposable_vm(anchor))
                    disposable.assert_not_called()
            self.assertFalse(self.page._open_received_file_in_disposable_vm(self.anchor(self.file)))
            disposable.assert_called_once_with(self.file.resolve())

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                             Backend connection                            │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_received_link_resolves_encoded_path_and_in_root_symlink_before_reveal(self) -> None:
        """Pass one decoded path to the desktop handler and preserve spaces."""
        alias = self.root / 'alias.zip'
        alias.symlink_to(self.file)
        for path in (self.file, alias):
            with self.subTest(path=path):
                self.reveal.reset_mock()
                self.assertTrue(self.page._reveal_received_file_anchor(self.anchor(path)))
                self.reveal.assert_called_once_with(self.file.resolve())

    def test_external_traversal_sibling_root_symlink_and_invalid_links_never_reach_desktop(self) -> None:
        """Resolve paths before confinement checks so encoded traversal and symlink escapes cannot bypass the root."""
        outside = Path(self.temporary.name) / 'outside.txt'
        outside.write_text('outside')
        sibling = Path(self.temporary.name) / 'received_files_other' / 'private.txt'
        sibling.parent.mkdir()
        sibling.write_text('private')
        alias = self.root / 'outside-link'
        alias.symlink_to(outside)
        anchors = ('https://example.com/archive', '', RECEIVED_FILE_LINK_PREFIX,
                   RECEIVED_FILE_LINK_PREFIX + '%00', self.anchor(outside), self.anchor(sibling),
                   self.anchor(self.root / '..' / 'outside.txt'), self.anchor(alias))
        for anchor in anchors:
            with self.subTest(anchor=anchor):
                self.assertFalse(self.page._reveal_received_file_anchor(anchor))
                self.reveal.assert_not_called()

    def test_resolution_failure_leaves_desktop_untouched(self) -> None:
        """A filesystem lookup failure cannot launch a fallback path."""
        with patch.object(Path, 'resolve', side_effect=OSError('filesystem unavailable')):
            self.assertFalse(self.page._reveal_received_file_anchor(self.anchor(self.file)))
        self.reveal.assert_not_called()

    def test_pending_file_buttons_follow_their_cards_and_send_only_the_selected_file_decision(self) -> None:
        """Show separate controls for identically named files and keep decisions scoped to their IDs."""
        backend      = Mock(settings=SimpleNamespace(message_text_contrast=70))
        active_file  = PendingFileNotice(b'active-file', self.alice, self.timestamp, 'design.png', '32 B')
        second_file  = replace(active_file, file_id=b'second-file', timestamp=self.timestamp + timedelta(seconds=1))
        other_file   = replace(active_file, file_id=b'other-file', uid=self.family)
        self.page._backend = backend

        view    = self.page._messages
        history = [MessageDisplay(self.timestamp, 'Alice', f'Earlier message {index}', False, False, False)
                   for index in range(30)]
        # A pasted object replacement character must have no approval controls.
        history.append(replace(history[-1], content='Earlier message with \ufffc'))
        self.state.live_messages_by_uid[self.alice] = history
        self.page.apply_file_reception_progress([self.alice_progress, self.family_progress])
        self.page.set_file_transfer_status([active_file, second_file, other_file])
        self.app.processEvents()

        first_row  = view.findChild(QWidget, view.file_approval_row_name(active_file.file_id))
        second_row = view.findChild(QWidget, view.file_approval_row_name(second_file.file_id))
        assert first_row is not None
        assert second_row is not None
        self.assertIsNone(view.findChild(QWidget, view.file_approval_row_name(other_file.file_id)))
        self.assertEqual(self.state.multicast_file_receptions, {})
        self.assertEqual(view.toPlainText().count('File awaiting approval'), 2)
        self.assertNotIn('100%', view.toPlainText())
        self.assertLess(first_row.geometry().bottom(), second_row.geometry().top())

        scrollbar = view.verticalScrollBar()
        bottom    = scrollbar.maximum()
        second_y  = second_row.y()
        scrollbar.setValue(bottom - 20)
        self.assertEqual(second_row.y(), second_y + 20)
        scrollbar.setValue(0)
        self.assertFalse(second_row.isVisible())
        scrollbar.setValue(bottom)

        accept = next(button for button in second_row.findChildren(QPushButton) if button.text() == 'Accept')
        self.assertIs(view.viewport().childAt(second_row.pos() + accept.geometry().center()), accept)
        QTest.mouseClick(accept, Qt.MouseButton.LeftButton)
        backend.decide_contact_file.assert_called_once_with(second_file.file_id, True)
        self.assertTrue(accept.isVisible())

        self.page.set_file_transfer_status([active_file, other_file])
        self.assertFalse(second_row.isVisible())
        self.assertTrue(first_row.isVisible())
        self.page.set_file_transfer_status([other_file])
        self.assertFalse(first_row.isVisible())
        self.assertNotIn('File awaiting approval', view.toPlainText())

        self.state.active_uid = None
        self.page._render_active_conversation()
        self.state.active_uid = self.family
        self.page._render_active_conversation()
        self.assertIsNotNone(view.document().resource(QTextDocument.ResourceType.ImageResource,
                                                      QUrl(view.FILE_APPROVAL_IMAGE)))
        other_row = view.findChild(QWidget, view.file_approval_row_name(other_file.file_id))
        assert other_row is not None
        reject = next(button for button in other_row.findChildren(QPushButton) if button.text() == 'Reject')
        self.assertTrue(reject.isVisible())
        QTest.mouseClick(reject, Qt.MouseButton.LeftButton)
        backend.decide_contact_file.assert_called_with(other_file.file_id, False)

        self.page._render_system_log()
        self.assertFalse(other_row.isVisible())

    def test_file_decision_reports_a_closed_queue_without_removing_the_pending_file(self) -> None:
        """Keep Receiver state authoritative when forwarding a decision fails."""
        notice = PendingFileNotice(b'file-id', self.alice, self.timestamp, 'report.txt', '32 B')
        self.page.set_file_transfer_status([notice])
        self.page._decide_contact_file(notice.file_id, True)

        backend = Mock()
        backend.decide_contact_file.side_effect = ValueError('closed queue')
        self.page._backend = backend
        listener = Mock()
        self.page.system_alert_requested.connect(listener)
        self.page._decide_contact_file(notice.file_id, True)

        listener.assert_called_once_with('File reception', 'Unable to send the file decision to Receiver.')
        self.assertEqual(self.state.pending_files, [notice])

    def test_traffic_masking_snapshot_replaces_old_progress_and_renders_only_affected_active_uid(self) -> None:
        """Removing active progress needs a repaint; another profile's Alice cannot trigger it."""
        other = replace(self.masked, uid=self.family)
        with patch.object(ReceiverEphemeralMsgLogMixin, '_render_active_conversation') as render:
            self.page.set_file_transfer_status([other])
            render.assert_not_called()
            self.assertEqual(self.state.file_transfers, [other])
            self.page.set_file_transfer_status([self.masked, other])
            render.assert_called_once_with(preserve_scroll=True, auto_scroll_near_bottom=True)
            render.reset_mock()
            self.page.set_file_transfer_status([other])
            render.assert_called_once_with(preserve_scroll=True, auto_scroll_near_bottom=True)
            render.reset_mock()
            self.page.set_file_transfer_status([])
            self.assertEqual(self.state.file_transfers, [])
            render.assert_not_called()

    def test_new_multicast_transfer_prunes_only_same_contact_profile_and_keeps_current_transfer_id(self) -> None:
        """The first fragment resets obsolete progress without deleting another profile's same remote contact."""
        self.state.multicast_file_receptions = {p.transfer_id: p for p in (self.alice_progress, self.family_progress, self.bob_progress)}
        replacement = replace(self.alice_progress, transfer_id=f'multicast:{self.alice}:second', current=1, percent=0.125)
        with patch.object(ReceiverEphemeralMsgLogMixin, '_render_active_conversation') as render:
            self.page.apply_file_reception_progress([replacement])
            render.assert_called_once_with(preserve_scroll=True, auto_scroll_near_bottom=True)
            self.assertEqual(self.state.multicast_file_receptions,
                             {replacement.transfer_id: replacement, self.family_progress.transfer_id: self.family_progress,
                              self.bob_progress.transfer_id: self.bob_progress})
            render.reset_mock()
            self.page.apply_file_reception_progress([replacement])
            self.assertIs(self.state.multicast_file_receptions[replacement.transfer_id], replacement)
            render.assert_called_once_with(preserve_scroll=True, auto_scroll_near_bottom=True)

    def test_progress_batch_retains_latest_each_transfer_and_renders_active_once(self) -> None:
        """Updates for inactive identities are stored without rendering; an active batch renders only its final state."""
        advanced = replace(self.alice_progress, current=4, percent=0.5)
        with patch.object(ReceiverEphemeralMsgLogMixin, '_render_active_conversation') as render:
            self.page.apply_file_reception_progress([])
            self.page.apply_file_reception_progress([self.family_progress, self.bob_progress])
            render.assert_not_called()
            self.page.apply_file_reception_progress([self.alice_progress, advanced])
            render.assert_called_once_with(preserve_scroll=True, auto_scroll_near_bottom=True)
            self.assertEqual(self.state.multicast_file_receptions,
                             {self.family_progress.transfer_id: self.family_progress,
                              self.bob_progress.transfer_id: self.bob_progress, advanced.transfer_id: advanced})

    def test_receptions_merge_sources_in_timestamp_order_for_exact_profile_contact(self) -> None:
        """Traffic-masked metadata and multicast fragments remain attached to their own UID."""
        later = replace(self.alice_progress, transfer_id=f'multicast:{self.alice}:later', timestamp=self.timestamp + timedelta(seconds=1))
        self.state.file_transfers = [self.masked, replace(self.masked, uid=self.family, file_name='family.zip')]
        self.state.multicast_file_receptions = {p.transfer_id: p for p in (later, self.family_progress, self.alice_progress, self.bob_progress)}
        expected_masked = FileReceptionDisplay(f'traffic-masking:{self.alice}', self.alice, 'Alice', 'archive.zip',
                                                '2 MB', 0.25, 25, 100, source='traffic-masking')
        self.assertEqual(self.page.active_file_receptions(self.alice), [expected_masked, self.alice_progress, later])
        family = self.page.active_file_receptions(self.family)
        self.assertEqual([p.uid for p in family], [self.family, self.family])
        self.assertEqual(family[0].file_name, 'family.zip')
        self.assertEqual(self.page.active_file_receptions(self.bob), [self.bob_progress])
        self.assertEqual(self.page.active_file_receptions('absent'), [])

    def test_completion_prefers_exact_completed_timestamp_then_one_completed_fallback_for_same_uid(self) -> None:
        """Keep other in-progress files and another profile's transfer at the same timestamp."""
        first = replace(self.alice_progress, transfer_id=f'multicast:{self.alice}:old', percent=1.0, current=8,
                        timestamp=self.timestamp - timedelta(seconds=1))
        exact = replace(self.alice_progress, transfer_id=f'multicast:{self.alice}:exact', percent=1.0, current=8)
        family = replace(self.family_progress, percent=1.0, current=8)
        pending = replace(self.alice_progress, timestamp=self.timestamp + timedelta(seconds=1))
        self.state.multicast_file_receptions = {p.transfer_id: p for p in (first, pending, family, exact)}
        self.page.finish_file_reception(self.alice, self.timestamp)
        self.assertEqual(self.state.multicast_file_receptions,
                         {first.transfer_id: first, pending.transfer_id: pending, family.transfer_id: family})
        self.page.finish_file_reception(self.alice, self.timestamp + timedelta(seconds=2))
        self.assertEqual(self.state.multicast_file_receptions,
                         {pending.transfer_id: pending, family.transfer_id: family})
        self.page.finish_file_reception(self.alice, self.timestamp)
        self.page.finish_file_reception('absent', self.timestamp)
        self.assertEqual(self.state.multicast_file_receptions,
                         {pending.transfer_id: pending, family.transfer_id: family})

    def test_late_progress_cannot_restore_a_stored_file_or_remove_the_next_transfer(self) -> None:
        """Ignore late updates for a saved file without hiding the next file or another profile's progress."""
        saved = MessageDisplay(self.timestamp, 'Alice', 'Stored file from Alice', False, False, True,
                               file_name='archive.zip')
        self.state.live_messages_by_uid[self.alice] = [saved]
        pending = replace(self.alice_progress, transfer_id='next', timestamp=self.timestamp + timedelta(seconds=1))
        late    = replace(self.alice_progress, current=1, percent=0.125)
        with patch.object(ReceiverEphemeralMsgLogMixin, '_render_active_conversation') as render:
            self.page.apply_file_reception_progress([pending])
            render.assert_called_once_with(preserve_scroll=True, auto_scroll_near_bottom=True)
            render.reset_mock()
            self.page.apply_file_reception_progress([late, self.family_progress])
            render.assert_not_called()
            self.assertEqual(self.page.active_file_receptions(self.alice), [pending])
            self.assertEqual(self.page.active_file_receptions(self.family), [self.family_progress])


if __name__ == '__main__':
    unittest.main()
