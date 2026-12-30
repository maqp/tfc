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

from src.common.entities.group_id import GroupID
from src.common.exceptions import ValidationError
from src.common.statics import DatagramHeader, DatagramTypeHR, SettingLimitsInt
from src.datagrams.rp_rx.group_notification import (
    DatagramReceiverNotifyGroupAddMember,
    DatagramReceiverNotifyGroupExit,
    DatagramReceiverNotifyGroupJoin,
    DatagramReceiverNotifyGroupRemMember,
    GROUP_NOTIFICATION_TYPES,
)
from tests.unittests.datagrams.helpers import ALICE, BOB, TIMESTAMP, TIMESTAMP_BYTES, WORK, contact


GROUP   = GroupID(b'abcd')
PAYLOAD = WORK.public_bytes_raw + GROUP.raw_bytes + ALICE.public_bytes_raw
CAROL   = contact('Carol')


class TestGroupNotification(unittest.TestCase):
    """Test profile-scoped group announcements and their member bounds."""

    def test_group_announcements_preserve_identity_and_member_order(self) -> None:
        """Round-trip joins, exits, additions, and removals with their exact wire headers."""
        cases = (
            (DatagramReceiverNotifyGroupJoin,      DatagramHeader.NOTIFY_GROUP_JOIN,
             DatagramTypeHR.GROUP_JOIN, ()),
            (DatagramReceiverNotifyGroupExit,      DatagramHeader.NOTIFY_GROUP_EXIT,
             DatagramTypeHR.GROUP_EXIT, ()),
            (DatagramReceiverNotifyGroupAddMember, DatagramHeader.NOTIFY_GROUP_ADD_MEMBER,
             DatagramTypeHR.GROUP_ADD_MEMBER, (BOB, CAROL)),
            (DatagramReceiverNotifyGroupRemMember, DatagramHeader.NOTIFY_GROUP_REM_MEMBER,
             DatagramTypeHR.GROUP_REM_MEMBER, (CAROL, BOB)),
        )
        for notification, header, label, members in cases:
            with self.subTest(notification=label):
                payload  = PAYLOAD + b''.join(member.public_bytes_raw for member in members)
                datagram = notification(GROUP, WORK, ALICE, TIMESTAMP, members)

                parser = GROUP_NOTIFICATION_TYPES[bytes(header)]
                self.assertIs(parser, notification)
                self.assertIs(datagram.DATAGRAM_TYPE_HR, label)
                self.assertEqual(datagram.to_rep_rxp_bytes(), bytes(header) + TIMESTAMP_BYTES + payload)

                restored = parser.from_rep_rxp_bytes(TIMESTAMP, payload)
                self.assertEqual(restored, datagram)
                self.assertIs(restored.ts, TIMESTAMP)

    def test_member_change_accepts_the_maximum_member_count(self) -> None:
        """Accept a whole group of changed members at the supported size limit."""
        maximum  = SettingLimitsInt.MAX_NUMBER_OF_GROUP_MEMBERS_MAX
        payload  = PAYLOAD + BOB.public_bytes_raw * maximum
        restored = DatagramReceiverNotifyGroupAddMember.from_rep_rxp_bytes(TIMESTAMP, payload)

        self.assertEqual(restored.members, (BOB,) * maximum)

    def test_constructors_reject_missing_unexpected_and_excess_members(self) -> None:
        """Require a bounded member list only for additions and removals."""
        cases = (
            (DatagramReceiverNotifyGroupJoin,      (BOB,)),
            (DatagramReceiverNotifyGroupAddMember, ()),
            (DatagramReceiverNotifyGroupRemMember, (BOB,) * (SettingLimitsInt.MAX_NUMBER_OF_GROUP_MEMBERS_MAX + 1)),
        )
        for notification, members in cases:
            with self.subTest(notification=notification.__name__):
                with self.assertRaisesRegex(ValidationError, 'Invalid group notification member count'):
                    notification(GROUP, WORK, ALICE, TIMESTAMP, members)

    def test_parser_rejects_wrong_payload_lengths(self) -> None:
        """Reject truncated fields, partial member keys, and lists the notification cannot carry."""
        oversized = PAYLOAD + BOB.public_bytes_raw * (SettingLimitsInt.MAX_NUMBER_OF_GROUP_MEMBERS_MAX + 1)
        cases      = (
            (DatagramReceiverNotifyGroupJoin,      PAYLOAD[:-1],                        'truncated actor'),
            (DatagramReceiverNotifyGroupAddMember, PAYLOAD + BOB.public_bytes_raw[:-1], 'partial member'),
            (DatagramReceiverNotifyGroupAddMember, oversized,                          'too many members'),
            (DatagramReceiverNotifyGroupRemMember, PAYLOAD,                            'missing members'),
            (DatagramReceiverNotifyGroupExit,      PAYLOAD + BOB.public_bytes_raw,      'unexpected members'),
        )
        for notification, payload, reason in cases:
            with self.subTest(reason=reason):
                with self.assertRaisesRegex(ValidationError, 'Invalid group notification payload length'):
                    notification.from_rep_rxp_bytes(TIMESTAMP, payload)
