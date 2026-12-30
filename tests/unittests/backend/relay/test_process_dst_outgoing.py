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

import queue
import unittest

from datetime import datetime
from multiprocessing.queues import Queue
from types import SimpleNamespace
from typing import Any, cast, Optional as O
from unittest import mock

from src.backend.relay.classify_file import ClassifyFileUpload
from src.backend.relay.process_dst_outgoing import IncomingMessageRoundRobin, process_dst_outgoing
from src.common.crypto.keys.keys_asymmetric_onion_service import OnionPublicKeyContact
from src.common.crypto.pt_ct import LocalKeySetCT
from src.common.entities.group_id import GroupID
from src.common.gateway.gateway import Gateway
from src.common.queues import RelayQueue
from src.common.statics import CompoundFieldLength, DatagramTypeHR, RelayLimits, TFCSettingKey
from src.common.types_compound import ReplaySettingUpdate
from src.common.types_custom import BoolUnitTesting, IntAutoreplayTimes
from src.datagrams.rp_rx.classify_file import DatagramClassifyCommit, DatagramClassifyFileCancel, DatagramClassifyFileFragment
from src.datagrams.rp_rx.group_notification import DatagramReceiverNotifyGroupJoin
from src.datagrams.rp_rx.online_status_contact import DatagramContactOnlineStatus
from src.datagrams.rp_rx.online_status_profile import DatagramProfileOnlineStatus
from src.datagrams.rp_rx.whois_group_id import DatagramWhoisGroupID
from src.datagrams.rp_rx.whois_group_member import DatagramWhoisGroupMember
from src.datagrams.tx_rx.command import DatagramReceiverCommand
from src.datagrams.tx_rx.local_key import DatagramReceiverLocalKey
from src.datagrams.tx_rx.message import DatagramIncomingMessage, DatagramOutgoingMessage
from tests.factories import nick_to_contact_pub_key, nick_to_profile_pub_key


NOW = datetime(2026, 4, 5, 6, 7, 8)


def relay_queues() -> RelayQueue:
    """Return Relay queues backed by deterministic in-process queues."""
    with mock.patch('src.common.queues.Queue', queue.Queue):
        return RelayQueue()


def incoming(name: str, contact: OnionPublicKeyContact) -> Any:
    """Create a lightweight incoming-message projection for scheduling tests."""
    return SimpleNamespace(name=name, pub_key_contact=contact, ts=NOW)


class TestIncomingMessageRoundRobin(unittest.TestCase):
    """Test per-contact FIFO ordering and fair turns."""

    def test_loads_snapshot_and_rotates_contacts_without_profile_weighting(self) -> None:
        """Preserve each contact's order while alternating available senders."""
        alice = nick_to_contact_pub_key('Alice')
        bob   = nick_to_contact_pub_key('Bob')

        source: queue.Queue[Any] = queue.Queue()
        for item in (incoming('a1', alice),
                     incoming('a2', alice),
                     incoming('b1', bob),
                     incoming('b2', bob)):
            source.put(item)

        scheduler = IncomingMessageRoundRobin()
        scheduler.load_from_queue(cast(Queue[DatagramIncomingMessage], cast(object, source)))
        scheduled = [scheduler.get_next() for _ in range(4)]

        self.assertEqual([cast(SimpleNamespace, cast(object, item)).name for item in scheduled if item is not None],
                         ['a1', 'b1', 'a2', 'b2'])
        self.assertIsNone(scheduler.get_next())
        self.assertTrue(source.empty())

    def test_same_contact_across_profiles_retains_one_turn(self) -> None:
        """Use the remote contact identity rather than local profile scope for fairness."""
        alice     = nick_to_contact_pub_key('Alice')
        bob       = nick_to_contact_pub_key('Bob')
        scheduler = IncomingMessageRoundRobin()
        scheduler.add(incoming('alice-work',     alice))
        scheduler.add(incoming('alice-personal', alice))
        scheduler.add(incoming('bob-work',       bob))

        scheduled = [scheduler.get_next() for _ in range(3)]
        self.assertTrue(all(item is not None for item in scheduled))
        self.assertEqual([cast(SimpleNamespace, cast(object, item)).name for item in scheduled],
                         ['alice-work', 'bob-work', 'alice-personal'])

    def test_queue_loading_is_bounded_to_one_hundred_messages(self) -> None:
        """Leave excess contact traffic queued so control checks can run."""
        source: queue.Queue[Any] = queue.Queue()
        alice = nick_to_contact_pub_key('Alice')
        for index in range(101):
            source.put(incoming(str(index), alice))
        scheduler = IncomingMessageRoundRobin()
        scheduler.load_from_queue(cast(Queue[DatagramIncomingMessage], cast(object, source)))
        self.assertEqual(source.qsize(), 1)
        self.assertEqual([cast(SimpleNamespace, cast(object, scheduler.get_next())).name for _ in range(100)],
                         [str(index) for index in range(100)])
        self.assertIsNone(scheduler.get_next())


class TestDestinationOutgoing(unittest.TestCase):
    """Test packet priority, settings, file fragments, and idle waiting."""

    def setUp(self) -> None:
        """Create queues and a gateway with a stable program identifier."""
        self.queues  = relay_queues()
        self.gateway = SimpleNamespace(settings=SimpleNamespace(program_id='NC'), buffer_key=mock.sentinel.buffer_key)

    def test_history_clear_follows_commands_without_replaying_while_idle(self) -> None:
        """Send pending commands before clearing history, then wait without replaying."""
        command = SimpleNamespace(ts=NOW, DATAGRAM_TYPE_HR=DatagramTypeHR.COMMAND)
        self.queues.from_txp_to_rxp_datagram_command.put(cast(DatagramReceiverCommand, cast(object, command)))
        self.queues.packet_tracking_history_clear_requests.put(True)
        self.queues.unit_test.put(BoolUnitTesting(True))
        effects: list[str] = []

        with (mock.patch('src.backend.relay.process_dst_outgoing.clear_packet_cache',
                         side_effect=lambda _program_id: effects.append('clear')) as clear,
              mock.patch('src.backend.relay.process_dst_outgoing.write_rxp_datagram_with_tracking',
                         side_effect=lambda *_args, **_kwargs: effects.append('command')) as write,
              mock.patch('src.backend.relay.process_dst_outgoing.queue_relay_gui_log'),
              mock.patch('src.backend.relay.process_dst_outgoing.time.sleep') as sleep):
            process_dst_outgoing(self.queues, cast(Gateway, cast(object, self.gateway)), BoolUnitTesting(True))

        self.assertEqual(effects, ['command', 'clear'])
        clear.assert_called_once_with(self.gateway.settings.program_id)
        write.assert_called_once_with(self.queues.packet_tracking_events, self.gateway, command, 1)
        sleep.assert_called_once_with(0.01)
        self.assertTrue(self.queues.packet_tracking_history_clear_requests.empty())
        self.assertIs(self.queues.replay_cache_clear.get_nowait(), True)
        self.assertIs(self.queues.packet_tracking_history_clear.get_nowait(), True)

    def test_waits_for_buffer_key_before_sending_queued_traffic(self) -> None:
        """Consume a newly delivered key before forwarding waiting messages."""
        self.gateway.buffer_key = None
        self.queues.from_sxy_to_rxp_datagram_messages.put(mock.sentinel.message)
        self.queues.unit_test.put(BoolUnitTesting(True))

        def deliver_key(_seconds: float) -> None:
            """Supply the bootstrap key after the first idle wait."""
            self.queues.from_gwd_to_dst_buffer_key.put(mock.sentinel.buffer_key)

        with (mock.patch('src.backend.relay.process_dst_outgoing.time.sleep', side_effect=deliver_key) as sleep,
              mock.patch('src.backend.relay.process_dst_outgoing.write_rxp_datagram_with_tracking') as write):
            process_dst_outgoing(self.queues, cast(Gateway, cast(object, self.gateway)), BoolUnitTesting(True))
        self.assertIs(self.gateway.buffer_key, mock.sentinel.buffer_key)
        write.assert_called_once_with(self.queues.packet_tracking_events, self.gateway,
                                      mock.sentinel.message, 1)
        self.assertEqual(sleep.call_count, 2)

    def test_rechecks_command_priority_after_loading_incoming_messages(self) -> None:
        """Send a command arriving during queue loading before a buffered message."""
        message = incoming('message', nick_to_contact_pub_key('Alice'))
        command = SimpleNamespace(ts=NOW, DATAGRAM_TYPE_HR=DatagramTypeHR.COMMAND)
        self.queues.unit_test.put(BoolUnitTesting(True))
        load = IncomingMessageRoundRobin.load_from_queue
        self.queues.from_cli_to_rxp_datagram_messages.put(message)

        def load_with_command(scheduler: IncomingMessageRoundRobin, source: Any) -> None:
            """Simulate control traffic arriving during the first message snapshot."""
            if source.qsize():
                self.queues.from_txp_to_rxp_datagram_command.put(cast(DatagramReceiverCommand, cast(object, command)))
            load(scheduler, source)

        with (mock.patch.object(IncomingMessageRoundRobin, 'load_from_queue', autospec=True,
                                side_effect=load_with_command),
              mock.patch('src.backend.relay.process_dst_outgoing.write_rxp_datagram_with_tracking') as write,
              mock.patch('src.backend.relay.process_dst_outgoing.time.sleep', side_effect=RuntimeError('stop'))):
            with self.assertRaisesRegex(RuntimeError, 'stop'):
                process_dst_outgoing(self.queues, cast(Gateway, cast(object, self.gateway)), BoolUnitTesting(True))
        self.assertIs(write.call_args_list[0].args[2], command)
        self.assertIs(write.call_args_list[1].args[2], message)

    def test_local_key_is_sent_once_without_packet_tracking_or_autoreplay(self) -> None:
        """Keep bootstrap delivery outside cached, numbered destination traffic."""
        datagram = DatagramReceiverLocalKey(LocalKeySetCT(b'k' * CompoundFieldLength.LOCAL_KEY_CT), NOW)
        self.gateway.write_local_key = mock.Mock()
        self.queues.from_txp_to_rxp_datagram_local_key.put(datagram)
        self.queues.relay_runtime_settings_to_dst.put((TFCSettingKey.AUTOREPLAY_TIMES, IntAutoreplayTimes(3)))
        self.queues.unit_test.put(BoolUnitTesting(True))

        with (mock.patch('src.backend.relay.process_dst_outgoing.write_rxp_datagram_with_tracking') as tracked,
              mock.patch('src.backend.relay.process_dst_outgoing.queue_relay_gui_log'),
              mock.patch('src.backend.relay.process_dst_outgoing.time.sleep')):
            process_dst_outgoing(self.queues, cast(Gateway, cast(object, self.gateway)), BoolUnitTesting(True))

        self.gateway.write_local_key.assert_called_once_with(datagram)
        tracked.assert_not_called()
        self.assertTrue(self.queues.packet_tracking_events.empty())

    def test_sends_every_queue_family_in_priority_order_with_round_robin_messages(self) -> None:
        """Send control data, fair messages, file fragments, then group notifications."""
        alice = nick_to_contact_pub_key('Alice')
        bob   = nick_to_contact_pub_key('Bob')

        local_key      = SimpleNamespace(name='local-key',      ts=NOW)
        command        = SimpleNamespace(name='command', ts=NOW, DATAGRAM_TYPE_HR=DatagramTypeHR.COMMAND)
        contact_status = SimpleNamespace(name='contact-status', ts=NOW)
        profile_status = SimpleNamespace(name='profile-status', ts=NOW)
        whois          = SimpleNamespace(name='whois',          ts=NOW)
        outgoing       = SimpleNamespace(name='outgoing',       ts=NOW)
        fragment1      = SimpleNamespace(name='fragment-1',     ts=NOW)
        fragment2      = SimpleNamespace(name='fragment-2',     ts=NOW)
        multicast      = mock.Mock()

        notification = DatagramReceiverNotifyGroupJoin(GroupID(b'abcd'), nick_to_profile_pub_key('Work'), alice, NOW)
        multicast.to_fragments.return_value = (fragment1, fragment2)

        settings = ((TFCSettingKey.REQUIRE_RESENDS,  True),
                    (TFCSettingKey.AUTOREPLAY_TIMES, 3),
                    (b'unknown',                     True))
        for setting in settings:
            self.queues.relay_runtime_settings_to_dst.put(cast(ReplaySettingUpdate, cast(object, setting)))
        self.queues.from_txp_to_rxp_datagram_local_key     .put(cast(DatagramReceiverLocalKey, cast(object, local_key)))
        self.queues.from_txp_to_rxp_datagram_command       .put(cast(DatagramReceiverCommand, cast(object, command)))
        self.queues.from_cli_to_rxp_contact_online_statuses.put(cast(DatagramContactOnlineStatus, cast(object, contact_status)))
        self.queues.from_onion_to_rxp_profile_statuses     .put(cast(DatagramProfileOnlineStatus, cast(object, profile_status)))
        self.queues.from_gui_to_rxp_whois_group_members    .put(cast(DatagramWhoisGroupMember, cast(object, whois)))

        for message in (incoming('alice-1', alice), incoming('alice-2', alice), incoming('bob-1', bob)):
            self.queues.from_cli_to_rxp_datagram_messages.put(message)

        self.queues.from_sxy_to_rxp_datagram_messages.put(cast(DatagramOutgoingMessage, cast(object, outgoing)))
        self.queues.from_cli_to_rxp_datagram_file_mcast.put(multicast)
        self.queues.from_gmm_to_rxp_group_notifications.put(notification)
        self.queues.unit_test.put(BoolUnitTesting(True))

        sent: list[Any] = []

        def capture_write(_tracking        : Any,
                          _gateway         : Gateway,
                          datagram         : Any,
                          autoreplay_times : IntAutoreplayTimes,
                          ) -> None:
            """Record exact send arguments without touching a Gateway."""
            sent.append((datagram, int(autoreplay_times)))

        def capture_local_key(datagram: Any) -> None:
            """Record the untracked bootstrap send alongside the numbered sends."""
            sent.append((datagram, 1))

        self.gateway.write_local_key = mock.Mock(side_effect=capture_local_key)

        with mock.patch('src.backend.relay.process_dst_outgoing.write_rxp_datagram_with_tracking', side_effect=capture_write), \
             mock.patch('src.backend.relay.process_dst_outgoing.queue_relay_gui_log') as log, \
             mock.patch('src.backend.relay.process_dst_outgoing.time.sleep'):
            process_dst_outgoing(self.queues, cast(Gateway, cast(object, self.gateway)), BoolUnitTesting(True))

        self.assertEqual([item[0].name for item in sent[:-1]],
                         ['local-key', 'command', 'contact-status', 'profile-status', 'whois',
                          'alice-1', 'bob-1', 'alice-2', 'outgoing', 'fragment-1', 'fragment-2'])
        self.assertEqual(sent[0], (local_key, 1))
        self.assertEqual(sent[-1], (notification, 3))
        self.assertTrue(self.queues.from_gmm_to_rxp_group_notifications.empty())
        self.assertTrue(all(replay_count == 3 for _item, replay_count in sent[1:]))
        self.assertEqual(log.call_args_list,
                         [mock.call(self.queues, f"{DatagramTypeHR.LOCAL_KEY:<9} {'to':<4} Receiver Program", NOW),
                          mock.call(self.queues, f"{DatagramTypeHR.COMMAND:<9} {'to':<4} Receiver Program", NOW),
                          mock.call(self.queues, f"{DatagramTypeHR.WHOIS:<9} {'to':<4} Receiver Program", NOW)])
        multicast.to_fragments.assert_called_once_with()

    def test_group_id_whois_precedes_messages_and_uses_replay_settings(self) -> None:
        """Forward the exact lookup before messages and log it as Receiver WHOIS traffic."""
        profile  = nick_to_profile_pub_key('Work')
        datagram = DatagramWhoisGroupID(GroupID(b'abcd'), NOW, profile)

        for replay_count in (1, 3):
            with self.subTest(replay_count=replay_count):
                queues = relay_queues()
                queues.relay_runtime_settings_to_dst.put(
                    (TFCSettingKey.AUTOREPLAY_TIMES, IntAutoreplayTimes(replay_count)))
                queues.from_gui_to_rxp_whois_group_ids.put(datagram)
                queues.from_sxy_to_rxp_datagram_messages.put(mock.sentinel.message)
                queues.unit_test.put(BoolUnitTesting(True))

                with (mock.patch('src.backend.relay.process_dst_outgoing.write_rxp_datagram_with_tracking') as write,
                      mock.patch('src.backend.relay.process_dst_outgoing.queue_relay_gui_log') as log,
                      mock.patch('src.backend.relay.process_dst_outgoing.time.sleep')):
                    process_dst_outgoing(queues, cast(Gateway, cast(object, self.gateway)), BoolUnitTesting(True))

                self.assertEqual(write.call_args_list,
                                 [mock.call(queues.packet_tracking_events, self.gateway, datagram, replay_count),
                                  mock.call(queues.packet_tracking_events, self.gateway, mock.sentinel.message,
                                             replay_count)])
                log.assert_called_once_with(queues, f"{DatagramTypeHR.WHOIS:<9} {'to':<4} Receiver Program", NOW)
                self.assertTrue(queues.from_gui_to_rxp_whois_group_ids.empty())

    def test_classified_upload_precedes_multicast_and_uses_replay_settings(self) -> None:
        """Send the commitment and all file fragments before normal file traffic."""
        upload    = ClassifyFileUpload(b't' * 32, 'report.txt', b'd' * RelayLimits.FILE_FRAGMENT_SIZE)
        multicast = mock.Mock()
        multicast.to_fragments.return_value = (mock.sentinel.multicast_fragment,)
        self.queues.classify_uploads.put(upload)
        self.queues.from_cli_to_rxp_datagram_file_mcast.put(multicast)
        self.queues.relay_runtime_settings_to_dst.put(
            (TFCSettingKey.AUTOREPLAY_TIMES, IntAutoreplayTimes(3)))
        self.queues.unit_test.put(BoolUnitTesting(True))

        with (mock.patch('src.backend.relay.process_dst_outgoing.write_rxp_datagram_with_tracking') as write,
              mock.patch('src.backend.relay.process_dst_outgoing.time.sleep')):
            process_dst_outgoing(self.queues, cast(Gateway, cast(object, self.gateway)), BoolUnitTesting(True))

        sent = [call.args[2] for call in write.call_args_list]
        self.assertEqual(len(sent), 4)
        self.assertIsInstance(sent[0], DatagramClassifyCommit)
        self.assertTrue(all(isinstance(fragment, DatagramClassifyFileFragment) for fragment in sent[1:3]))
        self.assertEqual([fragment.packet_number for fragment in sent[1:3]], [1, 2])
        self.assertIs(sent[3], mock.sentinel.multicast_fragment)
        for call in write.call_args_list:
            self.assertEqual(call.args[3], 3)
            self.assertNotIn('cache_packet', call.kwargs)

    def test_new_upload_or_cancel_replaces_pending_classified_fragments(self) -> None:
        """Drop old fragments when a prompt is replaced or canceled mid-upload."""
        old    = ClassifyFileUpload(b'o' * 32, 'old.txt', b'd' * RelayLimits.FILE_FRAGMENT_SIZE)
        new    = ClassifyFileUpload(b'n' * 32, 'new.txt', b'new')
        cancel = DatagramClassifyFileCancel(old.token, NOW)

        for replacement in (new, cancel):
            with self.subTest(replacement=replacement):
                queues = relay_queues()
                queues.classify_uploads.put(old)
                queues.unit_test.put(BoolUnitTesting(True))
                sent: list[Any] = []

                def capture_write(_tracking        : Any,
                                  _gateway         : Any,
                                  datagram         : Any,
                                  _autoreplay_times : Any,
                                  ) -> None:
                    """Replace the prompt immediately after its commitment is sent."""
                    sent.append(datagram)
                    if len(sent) == 1:
                        queues.classify_uploads.put(replacement)

                with (mock.patch('src.backend.relay.process_dst_outgoing.write_rxp_datagram_with_tracking',
                                 side_effect=capture_write),
                      mock.patch('src.backend.relay.process_dst_outgoing.time.sleep')):
                    process_dst_outgoing(queues, cast(Gateway, cast(object, self.gateway)), BoolUnitTesting(True))

                self.assertIsInstance(sent[0], DatagramClassifyCommit)
                self.assertEqual(sent[0].classify_file_token, old.token)
                if replacement is cancel:
                    self.assertEqual(sent[1:], [cancel])
                else:
                    self.assertEqual(len(sent), 3)
                    self.assertIsInstance(sent[1], DatagramClassifyCommit)
                    self.assertIsInstance(sent[2], DatagramClassifyFileFragment)
                    self.assertTrue(all(packet.classify_file_token == new.token for packet in sent[1:]))

    def test_default_and_replay_count_settings_need_no_cache(self) -> None:
        """Forward the repeat count without requesting disk caching."""
        cases: tuple[tuple[O[ReplaySettingUpdate], int], ...] = (
            (None, 1),
            ((TFCSettingKey.AUTOREPLAY_TIMES, IntAutoreplayTimes(2)), 2))
        for setting, expected_count in cases:
            with self.subTest(setting=setting):
                queues = relay_queues()
                if setting is not None:
                    queues.relay_runtime_settings_to_dst.put(setting)
                queues.from_sxy_to_rxp_datagram_messages.put(cast(DatagramOutgoingMessage, cast(object, SimpleNamespace(name='outgoing'))))
                queues.unit_test.put(BoolUnitTesting(True))

                with mock.patch('src.backend.relay.process_dst_outgoing.write_rxp_datagram_with_tracking') as write, \
                     mock.patch('src.backend.relay.process_dst_outgoing.time.sleep'):
                    process_dst_outgoing(queues, cast(Gateway, cast(object, self.gateway)), BoolUnitTesting(True))

                self.assertEqual(int(write.call_args.args[3]), expected_count)
                self.assertNotIn('cache_packet', write.call_args.kwargs)

    def test_file_trace_reports_queue_and_fragment_handoffs(self) -> None:
        """Report multicast queue pickup and first-fragment delivery in trace mode."""
        first = SimpleNamespace(name='first')
        second = SimpleNamespace(name='second')
        multicast = mock.Mock()
        multicast.to_fragments.return_value = (first, second)
        self.queues.from_cli_to_rxp_datagram_file_mcast.put(multicast)
        self.queues.unit_test.put(BoolUnitTesting(True))

        with (mock.patch.dict('os.environ', {'TFC_E2E_FILE_TRACE': '1'}),
              mock.patch('src.backend.relay.process_dst_outgoing.write_rxp_datagram_with_tracking') as write,
              mock.patch('src.backend.relay.process_dst_outgoing.queue_relay_gui_log') as log,
              mock.patch('src.backend.relay.process_dst_outgoing.time.sleep')):
            process_dst_outgoing(self.queues, cast(Gateway, cast(object, self.gateway)), BoolUnitTesting(True))

        self.assertEqual([call.args[2] for call in write.call_args_list], [first, second])
        self.assertEqual(log.call_args_list, [
            mock.call(self.queues, 'E2E file found in Receiver queue'),
            mock.call(self.queues, 'E2E file sending 2 fragments'),
            mock.call(self.queues, 'E2E first file fragment sent to Receiver'),
        ])
        multicast.to_fragments.assert_called_once_with()

    def test_local_security_intercept_holds_then_releases_through_normal_write(self) -> None:
        """Let a live security test replay ciphertext with a newly numbered outer packet."""
        self.gateway.settings.local_testing_mode = True
        message = incoming('captured', nick_to_contact_pub_key('Alice'))
        self.queues.e2e_security_hold_next_incoming.put(True)
        self.queues.from_cli_to_rxp_datagram_messages.put(message)
        self.queues.unit_test.put(BoolUnitTesting(True))

        with mock.patch.dict('os.environ', {'TFC_E2E_SECURITY_INTERCEPT': '1'}), \
             mock.patch('src.backend.relay.process_dst_outgoing.write_rxp_datagram_with_tracking') as write, \
             mock.patch('src.backend.relay.process_dst_outgoing.time.sleep'):
            process_dst_outgoing(self.queues, cast(Gateway, cast(object, self.gateway)), BoolUnitTesting(True))

        write.assert_not_called()
        self.assertIs(self.queues.e2e_security_captured_incoming.get_nowait(), message)

        self.queues.from_cli_to_rxp_datagram_messages.put(message)
        self.queues.unit_test.put(BoolUnitTesting(True))
        with mock.patch.dict('os.environ', {'TFC_E2E_SECURITY_INTERCEPT': '1'}), \
             mock.patch('src.backend.relay.process_dst_outgoing.write_rxp_datagram_with_tracking') as write, \
             mock.patch('src.backend.relay.process_dst_outgoing.time.sleep'):
            process_dst_outgoing(self.queues, cast(Gateway, cast(object, self.gateway)), BoolUnitTesting(True))

        self.assertIs(write.call_args.args[2], message)
        write.assert_called_once()

    def test_interrupt_is_retried_and_production_mode_continues_idle_polling(self) -> None:
        """Ignore terminal interrupts and keep looping without the unit-test stop switch."""
        self.queues.unit_test.put(BoolUnitTesting(True))
        with mock.patch('src.backend.relay.process_dst_outgoing.time.sleep',
                        side_effect=(KeyboardInterrupt, None)) as sleep:
            process_dst_outgoing(self.queues, cast(Gateway, cast(object, self.gateway)), BoolUnitTesting(True))
        self.assertEqual(sleep.call_count, 2)

        queues = relay_queues()
        with mock.patch('src.backend.relay.process_dst_outgoing.time.sleep',
                        side_effect=(None, RuntimeError('stop'))):
            with self.assertRaisesRegex(RuntimeError, 'stop'):
                process_dst_outgoing(queues, cast(Gateway, cast(object, self.gateway)), BoolUnitTesting(False))


if __name__ == '__main__':
    unittest.main()
