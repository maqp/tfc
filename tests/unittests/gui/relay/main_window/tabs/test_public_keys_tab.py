"""Test Relay public-key ownership, encoding conversion and manual-input feedback."""

import os
import unittest

from datetime import datetime

os.environ.setdefault('QT_QPA_PLATFORM', 'offscreen')

from PySide6.QtCore import QCoreApplication, QEvent
from PySide6.QtTest import QSignalSpy
from PySide6.QtWidgets import QApplication, QLabel, QLayoutItem, QPushButton, QWidget

from src.backend.relay.entities import RelayPublicKey
from src.common.statics import CryptoVarLength, PublicKeyEncoding
from src.common.utils.encoding import decode_bound_public_key, encode_bound_public_key
from src.gui.common.theme.colors import STATUS_ONLINE, TEXT_ERROR, TEXT_MUTED
from src.gui.relay.main_window.tabs.public_keys_tab import (
    ensure_public_key_grid,
    INCORRECT_KEY_MARK,
    partial_public_key_chunks,
    public_key_chunk_identifier,
    PUBLIC_KEY_CHUNK_SIZE,
    public_key_chunks,
    public_key_for_encoding,
    PUBLIC_KEY_GRID_COLUMNS,
    PublicKeyCardPage,
    PublicKeysPage,
    set_public_key_chunk_feedback,
    truncated_address,
)
from src.gui.transmitter import statics as transmitter_statics


class TestPublicKeyFormatting(unittest.TestCase):
    """Keep encoding checks bound to the ordered owner/recipient pair."""

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                           Styling / presentation                          │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_chunks_and_identifiers_preserve_character_positions(self) -> None:
        """Chunking removes display whitespace but partial input retains positional blanks."""
        self.assertEqual(PUBLIC_KEY_CHUNK_SIZE, transmitter_statics.PUBLIC_KEY_CHUNK_SIZE)
        self.assertEqual(PUBLIC_KEY_GRID_COLUMNS, transmitter_statics.PUBLIC_KEY_GRID_COLUMNS)
        self.assertEqual((PUBLIC_KEY_CHUNK_SIZE, PUBLIC_KEY_GRID_COLUMNS), (7, 4))
        self.assertEqual(public_key_chunks(' ABCDEFG\nHIJ KLMN\tO'), ['ABCDEFG', 'HIJKLMN', 'O'])
        self.assertEqual(public_key_chunks(' \n'), [])
        self.assertEqual(partial_public_key_chunks('A C', 2), ['A C    ', '       '])
        self.assertEqual(partial_public_key_chunks('123456789', 1), ['1234567'])
        self.assertEqual(partial_public_key_chunks('', 0), [])
        for index, label in ((0, 'A'), (25, 'Z'), (26, 'AA'), (51, 'AZ'), (52, 'BA'), (701, 'ZZ'), (702, 'AAA')):
            # noinspection PyUnresolvedReferences
            with self.subTest(index=index):
                self.assertEqual(public_key_chunk_identifier(index), label)
        self.assertEqual(truncated_address('abcdef'), 'abcde')
        self.assertEqual(truncated_address('abc'), 'abc')
        self.assertEqual(truncated_address(''), '')

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                            Backend connection                             │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_reencoding_preserves_bytes_and_rejects_a_swapped_address_binding(self) -> None:
        """A key for one contact/profile pair cannot silently be displayed for another pair."""
        owner, recipient, other = 'a' * 56, 'b' * 56, 'c' * 56
        raw_key = b'k' * CryptoVarLength.HYBRID_PUBLIC_KEY
        encoded = encode_bound_public_key(raw_key, PublicKeyEncoding.BASE58, owner, recipient)
        spaced = encoded[:7] + '\n ' + encoded[7:]
        self.assertEqual(public_key_for_encoding(spaced, PublicKeyEncoding.BASE58, owner, recipient), spaced)
        converted = public_key_for_encoding(spaced, PublicKeyEncoding.BASE32, owner, recipient)
        self.assertEqual(decode_bound_public_key(converted, PublicKeyEncoding.BASE32, owner, recipient), raw_key)
        for wrong_owner, wrong_recipient in ((recipient, owner), (other, recipient), (owner, other)):
            with self.subTest(owner=wrong_owner, recipient=wrong_recipient), self.assertRaises(ValueError):
                public_key_for_encoding(encoded, PublicKeyEncoding.BASE32, wrong_owner, wrong_recipient)
        with self.assertRaises(ValueError):
            public_key_for_encoding('invalid!', PublicKeyEncoding.BASE32, owner, recipient)


class TestPublicKeySurfaces(unittest.TestCase):
    """Exercise real card grids, feedback labels and copy controls."""

    @classmethod
    def setUpClass(cls) -> None:
        """Retain a Qt application for the key surfaces."""
        cls.app = QApplication.instance() or QApplication([])

    def setUp(self) -> None:
        """Create a known identity-bound public-key card."""
        self.key = RelayPublicKey(datetime(2026, 10, 2), 'a' * 56, 'ABCDEFG',
                                  profile_address='b' * 56)
        self.card = PublicKeyCardPage(self.key, show_copy_action=True)
        self.addCleanup(self.delete_widget, self.card)

    @staticmethod
    def delete_widget(widget) -> None:
        """Flush deferred child deletion before another test creates its surfaces."""
        widget.deleteLater()
        QCoreApplication.sendPostedEvents(None, QEvent.Type.DeferredDelete)

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                           Styling / presentation                          │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_empty_page_and_card_keep_explicit_profile_contact_ownership(self) -> None:
        """Identical short contact labels in distinct profiles cannot replace full page identities."""
        page = PublicKeysPage()
        self.addCleanup(self.delete_widget, page)
        self.assertFalse(page.placeholder.isHidden())
        self.assertTrue(page.tabs.isHidden())
        self.assertEqual(page.tabs.count(), 0)
        other = PublicKeyCardPage(RelayPublicKey(self.key.timestamp, self.key.address, 'HIJKLMN',
                                                 profile_address='c' * 56), show_copy_action=False)
        self.addCleanup(self.delete_widget, other)
        self.assertEqual(self.card.property('contactAddress'), self.key.address)
        self.assertEqual(other.property('contactAddress'), self.key.address)
        self.assertEqual(self.card.property('profileAddress'), 'b' * 56)
        self.assertEqual(other.property('profileAddress'), 'c' * 56)
        self.assertEqual(other.findChildren(QPushButton), [])
        self.assertTrue(self.card.instruction_label.isHidden())
        container = self.card.key_scroll.widget()
        self.assertIsInstance(container, QWidget)
        self.assertIs(container.layout(), self.card.key_grid)
        self.assertTrue(self.card.key_scroll.widgetResizable())

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                  GUI interaction / state transitions                      │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_grid_resize_discards_old_feedback_and_preserves_unchanged_labels(self) -> None:
        """Switching encoding rebuilds different-sized grids without retaining stale key text."""
        grid, labels = self.card.key_grid, self.card.chunk_labels
        ensure_public_key_grid(grid, labels, 5)
        self.assertEqual(grid.count(), 10)
        self.assertEqual(len(labels), 5)
        for row, title in ((0, 'A'), (2, 'E')):
            item = grid.itemAtPosition(row, 0)
            self.assertIsInstance(item, QLayoutItem)
            label = item.widget()
            self.assertIsInstance(label, QLabel)
            self.assertEqual(label.text(), title)
        first = labels[0]
        first.setText('OLD KEY')
        ensure_public_key_grid(grid, labels, 5)
        self.assertIs(labels[0], first)
        self.assertEqual(first.text(), 'OLD KEY')
        ensure_public_key_grid(grid, labels, 2)
        self.assertEqual(grid.count(), 4)
        self.assertIsNot(labels[0], first)
        self.assertEqual([label.text() for label in labels], ['', ''])
        ensure_public_key_grid(grid, labels, 0)
        self.assertEqual(grid.count(), 0)
        self.assertEqual(labels, [])

    def test_feedback_marks_correct_wrong_missing_and_escaped_characters(self) -> None:
        """Only matching positions are green; incorrect glyphs have a visible combining error mark."""
        label = QLabel()
        self.addCleanup(self.delete_widget, label)
        set_public_key_chunk_feedback(label, 'A<&', '', False)
        self.assertEqual(label.text(), 'A&lt;&amp;')
        set_public_key_chunk_feedback(label, 'AB<&', 'AX ', True)
        self.assertEqual(label.text(), f'<span style="color:{STATUS_ONLINE};">A</span>'
                                     f'<span style="color:{TEXT_ERROR};">{INCORRECT_KEY_MARK}B</span>'
                                     f'<span style="color:{TEXT_MUTED};">&lt;</span>'
                                     f'<span style="color:{TEXT_MUTED};">&amp;</span>')
        set_public_key_chunk_feedback(label, 'B', 'B', True)
        self.assertNotIn(INCORRECT_KEY_MARK, label.text())
        self.assertNotIn(TEXT_ERROR, label.text())
        set_public_key_chunk_feedback(label, 'B', '', False)
        self.assertEqual(label.text(), 'B')

    def test_copy_emits_one_intent_and_grid_updates_emit_none(self) -> None:
        """Copy is explicit and forwards no stale key material from the presentation page."""
        copied = QSignalSpy(self.card.copy_requested)
        ensure_public_key_grid(self.card.key_grid, self.card.chunk_labels, 2)
        self.assertEqual(copied.count(), 0)
        next(button for button in self.card.findChildren(QPushButton) if button.text() == 'Copy').click()
        self.assertEqual(copied.count(), 1)
