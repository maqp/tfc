"""Test shared Receiver presentation and routing contracts.

Copyright (C) 2013-2027  Markus Ottela
Licensed under the GNU GPL v3 or later.
"""

import unittest

from urllib.parse import quote, unquote, urlsplit

from src.common.statics import CryptoVarLength, WinSelectHeader
from src.gui.common.theme.colors import STATUS_OFFLINE, STATUS_ONLINE, TEXT_CAUTION
from src.gui.common.theme.qss import status_label_qss
from src.gui.receiver import common


class TestReceiverCommon(unittest.TestCase):
    """Protect shared constants whose consumers must agree on encoding, feedback and timing."""

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                           Styling / presentation                          │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_local_key_field_layout_fits_decimal_lkpk_and_uses_zero_placeholders(self) -> None:
        """Provide a labeled field for every decimal LKPK chunk and matching zero placeholders."""
        labels = common.LOCAL_KEY_CHUNK_LETTERS
        self.assertEqual(len(labels), len(set(labels)))
        self.assertEqual(labels, 'ABCDEFGHIJKLMNOPQRSTUVWXYZ123')
        self.assertEqual(len(labels) * common.LOCAL_KEY_CHUNK_SIZE, CryptoVarLength.ENCODED_B10_LKPK)
        self.assertEqual(common.LOCAL_KEY_CHUNK_PLACEHOLDER, '0' * common.LOCAL_KEY_CHUNK_SIZE)

    def test_shared_feedback_uses_distinct_warning_and_presence_colors(self) -> None:
        """Security warnings and contact presence retain the theme's intended visual meaning."""
        self.assertEqual(common.WARNING_TEXT_COLOR, TEXT_CAUTION)
        self.assertEqual(common.WARNING_STATUS_STYLE, status_label_qss(TEXT_CAUTION))
        self.assertEqual(common.STATUS_STYLE, status_label_qss())
        self.assertNotEqual(common.STATUS_STYLE, common.WARNING_STATUS_STYLE)
        self.assertEqual(common.CONTACT_ONLINE_COLOR, STATUS_ONLINE)
        self.assertEqual(common.CONTACT_OFFLINE_COLOR, STATUS_OFFLINE)
        self.assertNotEqual(common.CONTACT_ONLINE_COLOR, common.CONTACT_OFFLINE_COLOR)

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                     GUI interaction / state transitions                   │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_notice_ticks_fit_lifetime_and_transcript_following_has_a_bounded_threshold(self) -> None:
        """Notification countdown always advances, and automatic following is confined to the transcript's end."""
        self.assertGreater(common.WHOIS_NOTIFICATION_TICK_MS, 0)
        self.assertGreaterEqual(common.WHOIS_NOTIFICATION_DURATION_MS, common.WHOIS_NOTIFICATION_TICK_MS)
        self.assertEqual(common.WHOIS_NOTIFICATION_DURATION_MS % common.WHOIS_NOTIFICATION_TICK_MS, 0)
        self.assertGreater(common.TRANSCRIPT_FOLLOW_BOTTOM_THRESHOLD, 0)
        self.assertLess(common.TRANSCRIPT_FOLLOW_BOTTOM_THRESHOLD, 1)

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                             Backend connection                            │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_system_log_route_round_trips_the_domain_header(self) -> None:
        """Shared system-log routing must identify the authenticated system-message window header."""
        self.assertEqual(bytes.fromhex(common.SYSTEM_LOG_UID), WinSelectHeader.SYSTEM_MESSAGES.value)
        self.assertEqual(common.SYSTEM_LOG_UID, common.SYSTEM_LOG_UID.lower())

    def test_received_file_links_have_a_local_action_scheme_and_preserve_encoded_paths(self) -> None:
        """The renderer and reveal action share a prefix that cannot become a network URL."""
        path = '/received/Alice #1/100% ready?.txt'
        link = common.RECEIVED_FILE_LINK_PREFIX + quote(path, safe='')
        parsed = urlsplit(link)
        self.assertEqual(parsed.scheme, 'rx-received-file')
        self.assertEqual((parsed.netloc, parsed.query, parsed.fragment), ('', '', ''))
        self.assertEqual(unquote(link[len(common.RECEIVED_FILE_LINK_PREFIX):]), path)


if __name__ == '__main__':
    unittest.main()
