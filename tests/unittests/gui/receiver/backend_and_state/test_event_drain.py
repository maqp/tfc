"""Test Receiver queue conversion, exact identity routing and stale observation filtering.

Copyright (C) 2013-2027  Markus Ottela
Licensed under the GNU GPL v3 or later.
"""

import unittest

from dataclasses import replace
from datetime import datetime, timedelta
from queue import Queue
from types import SimpleNamespace
from typing import cast
from unittest.mock import call, Mock, patch

from src.common.crypto.keys.lkpk_hash import LKPKHash
from src.common.entities.group import Group
from src.common.entities.group_id import GroupID
from src.common.entities.group_name import GroupName
from src.backend.receiver.messages.ratchet_catchup import RatchetCatchupProgress, RatchetCatchupRequest
from src.common.entities.window_uid import WindowUID
from src.common.packet_tracking import PacketDirection, PacketStatus, PacketTrackingEvent, PacketTrackingMetadata, PacketTrafficDirection, PacketType
from src.common.queues import RxQueue
from src.backend.receiver.files.contact_file_reception import PendingFileNotice
from src.common.statics import FileReceptionMode, MonitorQueueSignal, ProgramID
from src.common.types_custom import BoolIsOnline
from src.database.db_contacts import ContactList
from src.database.db_groups import GroupList
from src.database.db_profiles import ProfileDirectory
from src.database.db_settings import Settings
from src.datagrams.rp_rx.file_multicast_fragment import DatagramFileMulticastFragment
from src.datagrams.rp_rx.group_notification import (
    DatagramReceiverNotifyGroupAddMember,
    DatagramReceiverNotifyGroupExit,
    DatagramReceiverNotifyGroupJoin,
    DatagramReceiverNotifyGroupRemMember,
)
from src.datagrams.rp_rx.online_status_contact import DatagramContactOnlineStatus
from src.datagrams.rp_rx.online_status_profile import DatagramProfileOnlineStatus
from src.datagrams.rp_rx.whois_group_id import DatagramWhoisGroupID
from src.datagrams.rp_rx.whois_group_member import DatagramWhoisGroupMember
from src.gui.receiver.backend_and_state.display_models import FileTransferDisplay, MessageDisplay
from src.gui.receiver.backend_and_state.event_drain import ReceiverEventDrain
from src.gui.receiver.backend_and_state.event_models import (
    ReceiverContactStatusEvent,
    ReceiverConversationEvent,
    ReceiverEmptyLogEvent,
    ReceiverHistoryLoadEvent,
    ReceiverMessageSearchEvent,
    ReceiverProfileStatusEvent,
    ReceiverWhoisGroupIDEvent,
    ReceiverWhoisGroupMemberEvent,
)
from tests.factories import create_contact, nick_to_profile_pub_key


class TestReceiverEventDrain(unittest.TestCase):
    """Use typed datagrams and actual FIFO queues, isolating database and disk-persistence boundaries."""

    def setUp(self) -> None:
        """Prepare independent streams and contacts, including the same remote key under two profiles."""
        self.drain = ReceiverEventDrain()
        self.queues = SimpleNamespace(to_process_monitor                       = Queue(),
                                      receiver_profile_selection               = Queue(),
                                      receiver_window_selection                = Queue(),
                                      receiver_local_key_setup_done            = Queue(),
                                      receiver_lock_screen                     = Queue(),
                                      receiver_screen_clear                    = Queue(),
                                      receiver_screen_resets                   = Queue(),
                                      receiver_confirmation_code_clears        = Queue(),
                                      receiver_conversation_moves              = Queue(),
                                      receiver_master_password_change_requests = Queue(),
                                      receiver_system_messages                 = Queue(),
                                      receiver_passthrough_directories         = Queue(),
                                      receiver_gui_messages                    = Queue(),
                                      receiver_message_history_loads           = Queue(),
                                      receiver_message_searches                = Queue(),
                                      receiver_empty_log_accesses              = Queue(),
                                      receiver_gui_accent_colors               = Queue(),
                                      receiver_gui_contact_address_scopes      = Queue(),
                                      receiver_gui_group_id_scopes             = Queue(),
                                      receiver_gui_profile_address_scopes      = Queue(),
                                      packet_tracking_events                   = Queue(),
                                      packet_tracking_history_clear            = Queue(),
                                      receiver_file_transfers                  = Queue(),
                                      receiver_file_decisions                  = Queue(),
                                      receiver_file_reception_progress         = Queue(),
                                      receiver_contact_psk_imports             = Queue(),
                                      receiver_psk_import_warnings             = Queue(),
                                      datagram_contact_online_statuses         = Queue(),
                                      receiver_ratchet_events                  = Queue(),
                                      receiver_ratchet_decisions               = Queue(),
                                      datagram_profile_online_statuses         = Queue(),
                                      datagram_whois_group_members             = Queue(),
                                      datagram_whois_group_ids                 = Queue(),
                                      datagram_group_notifications             = Queue())
        self.drain.queues = cast(RxQueue, cast(object, self.queues))
        self.drain.settings = Mock(spec=Settings)
        self.drain.settings.program_id = ProgramID.RX
        self.contacts = Mock(spec=ContactList)
        self.drain.contact_list = self.contacts
        self.profiles = Mock(spec=ProfileDirectory)
        self.drain.profiles = self.profiles
        self.alice = create_contact()
        self.family_alice = create_contact(profile_name='Family')
        self.bob = create_contact('Bob')
        self.alice_uid = WindowUID.for_contact(self.alice)
        self.family_uid = WindowUID.for_contact(self.family_alice)
        self.bob_uid = WindowUID.for_contact(self.bob)
        self.timestamp = datetime(2026, 1, 2, 12)

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                             Backend connection                            │
    # └───────────────────────────────────────────────────────────────────────────┘

    def test_ratchet_catchup_drains_ordered_events_and_sends_request_scoped_decisions(self) -> None:
        """Preserve each prompt, progress update, and cancellation on its own channel."""
        request  = RatchetCatchupRequest(b'request', self.alice_uid.raw_bytes, 'Alice', 50_000, 1, False)
        progress = RatchetCatchupProgress(request.request_id, 20)
        self.queues.receiver_ratchet_events.put(request)
        self.queues.receiver_ratchet_events.put(progress)
        self.assertEqual(self.drain.drain_ratchet_catchup_events(), [request, progress])
        self.assertEqual(self.drain.drain_ratchet_catchup_events(), [])

        self.drain.reply_to_ratchet_catchup(request.request_id, True)
        self.drain.reply_to_ratchet_catchup(request.request_id, False)
        self.assertEqual(self.queues.receiver_ratchet_decisions.get_nowait(), (request.request_id, True))
        self.assertEqual(self.queues.receiver_ratchet_decisions.get_nowait(), (request.request_id, False))

    def test_message_searches_preserve_fifo_scope_full_query_and_history_flags(self) -> None:
        """Drain repeated searches without mixing profiles or consuming another event stream."""
        self.assertEqual(self.drain.drain_message_search_events(), [])
        self.queues.receiver_message_history_loads.put((self.bob_uid.raw_bytes, 7, None))
        query = '  Straße <tag> & onion 🧅\n' + 'long query ' * 400 + '\t '
        requests = ((self.alice_uid, query, False),
                    (self.family_uid, query, True),
                    (self.alice_uid, '', True))
        for uid, term, include_history in requests:
            self.queues.receiver_message_searches.put((uid.raw_bytes, term, include_history))

        self.assertEqual(self.drain.drain_message_search_events(),
                         [ReceiverMessageSearchEvent(str(uid), term, include_history)
                          for uid, term, include_history in requests])
        self.assertEqual(self.drain.drain_message_search_events(), [])
        self.assertEqual(self.drain.drain_message_history_load_events(), [ReceiverHistoryLoadEvent(str(self.bob_uid), 7)])

    def test_monitor_consumes_one_signal_while_selection_drains_keep_only_latest_exact_identity(self) -> None:
        """Read exit and wipe in order and keep the latest selection for each profile."""
        self.assertIsNone(self.drain.drain_process_monitor_signal())
        self.queues.to_process_monitor.put(MonitorQueueSignal.EXIT)
        self.queues.to_process_monitor.put(MonitorQueueSignal.WIPE)
        self.assertIs(self.drain.drain_process_monitor_signal(), MonitorQueueSignal.EXIT)
        self.assertIs(self.drain.drain_process_monitor_signal(), MonitorQueueSignal.WIPE)
        for queue, method, first, latest in ((self.queues.receiver_profile_selection, self.drain.drain_latest_profile_selection,
                                             self.alice.profile_pub_key.public_bytes_raw, self.family_alice.profile_pub_key.public_bytes_raw),
                                            (self.queues.receiver_window_selection, self.drain.drain_latest_window_selection,
                                             self.alice_uid.raw_bytes, self.family_uid.raw_bytes)):
            with self.subTest(drain=method.__name__):
                self.assertIsNone(method())
                queue.put(first)
                queue.put(latest)
                self.assertEqual(method(), latest)
                self.assertIsNone(method())

    def test_command_notifications_are_coalesced_and_consumed_without_affecting_other_streams(self) -> None:
        """Bind local-key completion to its import; coalesce the other command notifications."""
        imported_hash = LKPKHash(b'L' * 32)
        self.assertFalse(self.drain.has_local_key_setup_completion(imported_hash))
        self.queues.receiver_local_key_setup_done.put(LKPKHash(b'O' * 32))
        self.assertFalse(self.drain.has_local_key_setup_completion(imported_hash))
        self.queues.receiver_local_key_setup_done.put(imported_hash)
        self.assertFalse(self.drain.has_local_key_setup_completion(None))
        self.queues.receiver_local_key_setup_done.put(imported_hash)
        self.assertTrue(self.drain.has_local_key_setup_completion(imported_hash))
        self.assertFalse(self.drain.has_local_key_setup_completion(imported_hash))

        streams = ((self.queues.receiver_lock_screen, self.drain.has_lock_screen_request),
                   (self.queues.receiver_screen_clear, self.drain.has_screen_clear_request),
                   (self.queues.receiver_master_password_change_requests, self.drain.drain_master_password_change_requests))
        for queue, method in streams:
            with self.subTest(drain=method.__name__):
                self.assertFalse(method())
                queue.put(False)
                queue.put(True)
                self.assertTrue(method())
                self.assertFalse(method())
        self.queues.receiver_screen_resets.put(self.alice_uid.raw_bytes)
        self.queues.receiver_screen_resets.put(self.family_uid.raw_bytes)
        self.assertEqual(self.drain.drain_screen_reset_events(), [str(self.alice_uid), str(self.family_uid)])
        self.assertEqual(self.drain.drain_screen_reset_events(), [])

    def test_confirmation_code_clears_preserve_exact_profile_uids_and_leave_other_streams_queued(self) -> None:
        """Drain all code removals in FIFO order without coalescing different profiles."""
        self.assertEqual(self.drain.drain_confirmation_code_clears(), [])
        self.queues.receiver_screen_resets.put(self.bob_uid.raw_bytes)
        for uid in (self.alice_uid, self.family_uid, self.alice_uid):
            self.queues.receiver_confirmation_code_clears.put(uid.raw_bytes)
        self.assertEqual(self.drain.drain_confirmation_code_clears(),
                         [str(self.alice_uid), str(self.family_uid), str(self.alice_uid)])
        self.assertEqual(self.drain.drain_confirmation_code_clears(), [])
        self.assertEqual(self.drain.drain_screen_reset_events(), [str(self.bob_uid)])

    def test_conversation_moves_preserve_fifo_identity_pairs_and_leave_other_streams_queued(self) -> None:
        """Keep chained and repeated moves in order without confusing owning profiles."""
        self.assertEqual(self.drain.drain_conversation_moves(), [])
        self.queues.receiver_window_selection.put(self.bob_uid.raw_bytes)
        self.queues.receiver_confirmation_code_clears.put(self.alice_uid.raw_bytes)
        moves = ((self.alice_uid, self.family_uid),
                 (self.family_uid, self.bob_uid),
                 (self.alice_uid, self.family_uid))
        for old_uid, new_uid in moves:
            self.queues.receiver_conversation_moves.put((old_uid.raw_bytes, new_uid.raw_bytes))

        self.assertEqual(self.drain.drain_conversation_moves(),
                         [(str(old_uid), str(new_uid)) for old_uid, new_uid in moves])
        self.assertEqual(self.drain.drain_conversation_moves(), [])
        self.assertEqual(self.drain.drain_latest_window_selection(), self.bob_uid.raw_bytes)
        self.assertEqual(self.drain.drain_confirmation_code_clears(), [str(self.alice_uid)])

    def test_passthrough_directories_are_consumed_once(self) -> None:
        """Forward successful storage notifications to one GUI refresh."""
        directory = '/home/receiver/tfc/from_source_computer'
        self.queues.receiver_passthrough_directories.put(directory)
        self.assertEqual(self.drain.drain_passthrough_directories(), [directory])
        self.assertEqual(self.drain.drain_passthrough_directories(), [])

    def test_system_and_live_messages_preserve_order_direction_flags_and_complete_file_metadata(self) -> None:
        """Queued sender/content/file values remain attached to their exact profile-specific target."""
        self.queues.receiver_system_messages.put((self.timestamp, 'System warning'))
        self.assertEqual(self.drain.drain_system_events(), [MessageDisplay(self.timestamp, 'System', 'System warning', False, True, False)])
        self.assertEqual(self.drain.drain_system_events(), [])
        self.queues.receiver_gui_messages.put((self.alice_uid.raw_bytes, self.timestamp, 'You', 'Outgoing', False, False, False, True, None, None, None, 0, b'', ()))
        self.queues.receiver_gui_messages.put((self.family_uid.raw_bytes, self.timestamp, 'Alice', 'Stored file', True, False, True, False,
                                               'family.zip', '2 MB', '/received_files/Family/family.zip', 0, b'', ()))
        events = self.drain.drain_conversation_events()
        self.assertEqual([e.uid for e in events], [str(self.alice_uid), str(self.family_uid)])
        self.assertEqual(events[0].message, MessageDisplay(self.timestamp, 'You', 'Outgoing', False, False, False, True))
        self.assertEqual(events[1].message, MessageDisplay(self.timestamp, 'Alice', 'Stored file', True, False, True, False,
                                                           'family.zip', '2 MB', '/received_files/Family/family.zip'))
        self.assertEqual(self.drain.drain_conversation_events(), [])

    def test_history_empty_export_and_psk_requests_keep_each_target_and_payload(self) -> None:
        """History count and export intent cannot be copied to a neighboring contact's window."""
        self.queues.receiver_message_history_loads.put((self.alice_uid.raw_bytes, 17, None))
        self.queues.receiver_message_history_loads.put((self.bob_uid.raw_bytes, 0, 1_767_225_600))
        self.assertEqual(self.drain.drain_message_history_load_events(),
                         [ReceiverHistoryLoadEvent(str(self.alice_uid), 17),
                          ReceiverHistoryLoadEvent(str(self.bob_uid), 0, 1_767_225_600)])
        self.queues.receiver_empty_log_accesses.put((self.alice_uid.raw_bytes, False))
        self.queues.receiver_empty_log_accesses.put((self.family_uid.raw_bytes, True))
        self.assertEqual(self.drain.drain_empty_log_events(),
                         [ReceiverEmptyLogEvent(str(self.alice_uid), False), ReceiverEmptyLogEvent(str(self.family_uid), True)])
        self.queues.receiver_contact_psk_imports.put(self.bob_uid.raw_bytes)
        self.assertEqual(self.drain.drain_contact_psk_import_requests(), [str(self.bob_uid)])
        self.queues.receiver_psk_import_warnings.put(self.timestamp)
        self.assertEqual(self.drain.drain_psk_import_warnings(), [self.timestamp])

    def test_group_notifications_use_the_owning_profile_and_fall_back_to_short_addresses(self) -> None:
        """Show ordered membership notices only for groups present in their addressed profile."""
        groups = Mock(spec=GroupList)
        self.drain.group_list = groups
        groups.has_group_id.side_effect = [False, True, True, True, True]
        self.contacts.get_contact_by_pub_key.side_effect = [
            self.family_alice, self.family_alice, self.family_alice, self.bob, KeyError('unknown'),
            self.family_alice, self.bob,
        ]

        group_id = GroupID(b'abcd')
        work     = self.alice.profile_pub_key
        family   = self.family_alice.profile_pub_key
        actor    = self.family_alice.onion_pub_key
        bob      = self.bob.onion_pub_key
        unknown  = create_contact('Carol').onion_pub_key
        for notification in (
                DatagramReceiverNotifyGroupJoin(group_id, work, actor, self.timestamp),
                DatagramReceiverNotifyGroupJoin(group_id, family, actor, self.timestamp),
                DatagramReceiverNotifyGroupExit(group_id, family, actor, self.timestamp),
                DatagramReceiverNotifyGroupAddMember(group_id, family, actor, self.timestamp, (bob, unknown)),
                DatagramReceiverNotifyGroupRemMember(group_id, family, actor, self.timestamp, (bob,))):
            self.queues.datagram_group_notifications.put(notification)

        uid = str(WindowUID.for_profile_group(family, group_id))
        notices = [
            'Alice joined the group.',
            'Alice has left the group. Warning: Until you remove Alice from the group '
            'your messages to this group will still be sent to them.',
            'Alice added Bob to the group.',
            f'Alice added {unknown.short_address} to the group.',
            'Alice removed Bob from their group.',
        ]
        self.assertEqual(self.drain.drain_group_notifications(), [
            ReceiverConversationEvent(uid, MessageDisplay(self.timestamp, '', notice, False, False, True,
                                                          group_membership=True))
            for notice in notices
        ])
        self.assertEqual(groups.has_group_id.call_args_list, [call(group_id, work)] + [call(group_id, family)] * 4)
        self.assertEqual(self.contacts.get_contact_by_pub_key.call_args_list,
                         [call(key, family) for key in (actor, actor, actor, bob, unknown, actor, bob)])
        self.assertEqual(self.drain.drain_group_notifications(), [])

    def test_replicated_display_preferences_keep_order_and_drain_only_their_own_queue(self) -> None:
        """Polling preserves every preference update until the shell applies its own last-value policy."""
        streams = ((self.queues.receiver_gui_accent_colors, self.drain.drain_accent_colors, ['#123456', '#abcdef']),
                   (self.queues.receiver_gui_contact_address_scopes, self.drain.drain_contact_address_scopes, ['both', 'nowhere']),
                   (self.queues.receiver_gui_group_id_scopes, self.drain.drain_group_id_scopes, ['contact_list', 'both']),
                   (self.queues.receiver_gui_profile_address_scopes, self.drain.drain_profile_address_scopes, ['profile_list', 'nowhere']))
        for queue, method, values in streams:
            for value in values:
                queue.put(value)
        for _, method, values in streams:
            with self.subTest(drain=method.__name__):
                self.assertEqual(method(), values)
                self.assertEqual(method(), [])

    def test_packet_nickname_enrichment_matches_real_address_without_mutating_original_event(self) -> None:
        """Receiver-local nickname enrichment uses the account's validated key and preserves other metadata."""
        metadata = PacketTrackingMetadata(PacketType.MESSAGE, PacketTrafficDirection.FROM, src_dst='A:aaaaa', src_dst_full=self.alice.onion_address)
        event = PacketTrackingEvent(PacketDirection.RECEIVER_FROM_RELAY, PacketStatus.RECEIVED, self.timestamp, 7, metadata)
        self.contacts.has_pub_key.return_value = True
        self.contacts.get_nick_by_pub_key.return_value = self.alice.nick
        enriched = self.drain._with_receiver_packet_nick(event)
        self.assertEqual(enriched, replace(event, metadata=replace(metadata, nick='Alice')))
        self.assertIsInstance(event.metadata, PacketTrackingMetadata)
        self.assertIs(event.metadata, metadata)
        self.assertEqual(metadata.nick, '')
        key = self.contacts.get_nick_by_pub_key.call_args.args[0]
        self.assertEqual(key.public_bytes_raw, self.alice.onion_pub_key.public_bytes_raw)
        self.contacts.has_pub_key.assert_called_once_with(key)

    def test_packet_events_without_resolvable_receiver_contact_keep_their_original_metadata(self) -> None:
        """Wrong direction, unavailable account, existing nick, malformed address and contact removal leave events unchanged."""
        metadata = PacketTrackingMetadata(PacketType.MESSAGE, PacketTrafficDirection.FROM, src_dst_full=self.bob.onion_address)
        event = PacketTrackingEvent(PacketDirection.RECEIVER_FROM_RELAY, PacketStatus.RECEIVED, self.timestamp, 8, metadata)
        for candidate in (replace(event, direction=PacketDirection.TX_TO_RELAY), replace(event, metadata=None),
                          replace(event, metadata=replace(metadata, nick='Known Bob')),
                          replace(event, metadata=replace(metadata, src_dst_full='')),
                          replace(event, metadata=replace(metadata, src_dst_full='invalid onion address'))):
            with self.subTest(event=candidate):
                self.assertIs(self.drain._with_receiver_packet_nick(candidate), candidate)
        self.contacts.has_pub_key.return_value = False
        self.assertIs(self.drain._with_receiver_packet_nick(event), event)
        self.contacts.has_pub_key.return_value = True
        self.contacts.get_nick_by_pub_key.side_effect = KeyError('contact removed during refresh')
        self.assertIs(self.drain._with_receiver_packet_nick(event), event)

    def test_packet_persistence_receives_enriched_events_once_and_history_clear_is_coalesced(self) -> None:
        """Disk persistence uses Receiver program identity and exactly the returned enriched event batch."""
        event = PacketTrackingEvent(PacketDirection.RECEIVER_FROM_RELAY, PacketStatus.MISSED, self.timestamp, 1)
        self.queues.packet_tracking_events.put(event)
        with patch('src.gui.receiver.backend_and_state.event_drain.persist_packet_tracking_event') as persist:
            self.assertEqual(self.drain.drain_packet_tracking_events(), [event])
            persist.assert_called_once_with(ProgramID.RX, event)
            self.assertEqual(self.drain.drain_packet_tracking_events(), [])
        with patch('src.gui.receiver.backend_and_state.event_drain.clear_packet_history') as clear:
            self.assertFalse(self.drain.drain_packet_tracking_history_clear())
            clear.assert_not_called()
            self.queues.packet_tracking_history_clear.put(True)
            self.queues.packet_tracking_history_clear.put(True)
            self.assertTrue(self.drain.drain_packet_tracking_history_clear())
            clear.assert_called_once_with(ProgramID.RX)
            self.assertFalse(self.drain.drain_packet_tracking_history_clear())

    def test_traffic_masking_snapshot_keeps_only_latest_batch_including_explicit_empty_replacement(self) -> None:
        """No update differs from a new empty snapshot that removes previous transfer rows."""
        self.assertIsNone(self.drain.drain_file_transfer_updates())
        self.queues.receiver_file_transfers.put([('alice.zip', '1 MB', 'Alice', '10%', 0.1, str(self.alice_uid))])
        self.queues.receiver_file_transfers.put([('family.zip', '2 MB', 'Alice', '50%', 0.5, str(self.family_uid))])
        self.assertEqual(self.drain.drain_file_transfer_updates(),
                         [FileTransferDisplay('family.zip', '2 MB', 'Alice', '50%', 0.5, str(self.family_uid))])
        self.queues.receiver_file_transfers.put([])
        self.assertEqual(self.drain.drain_file_transfer_updates(), [])

    def test_pending_file_snapshot_and_decision_cross_the_queue_without_file_contents(self) -> None:
        """Drain approval metadata and send the choice for that file back to Receiver."""
        file = PendingFileNotice(b'file-id', str(self.alice_uid), self.timestamp, 'report.txt', '32 B')
        self.queues.receiver_file_transfers.put([file])
        self.assertEqual(self.drain.drain_file_transfer_updates(), [file])

        self.drain.decide_contact_file(file.file_id, False)
        self.assertEqual(self.queues.receiver_file_decisions.get_nowait(), (file.file_id, False))

    def test_multicast_progress_resolves_owning_profile_clamps_counts_and_skips_unknown_or_disabled_contacts(self) -> None:
        """Same remote Alice key under Family gets a distinct transfer ID and exact profile lookup."""
        fragment = DatagramFileMulticastFragment(self.alice.onion_pub_key, 2, 8, b'fragment', timestamp=self.timestamp,
                                                 profile_pub_key=self.alice.profile_pub_key)
        family = DatagramFileMulticastFragment(self.family_alice.onion_pub_key, 2, 8, b'fragment', timestamp=self.timestamp,
                                               profile_pub_key=self.family_alice.profile_pub_key)
        self.contacts.has_onion_pub_key.side_effect = [True, True, False, True, True]
        disabled = create_contact('Bob', file_reception=FileReceptionMode.REJECT_AUTOMATICALLY)
        self.contacts.get_contact_by_pub_key.side_effect = [self.alice, self.family_alice, KeyError('removed'), disabled]
        for datagram, current in ((fragment, -2), (family, 20), (fragment, 2), (fragment, 3), (fragment, 4)):
            self.queues.receiver_file_reception_progress.put((datagram, current))
        updates = self.drain.drain_file_reception_progress()
        self.assertEqual([u.uid for u in updates], [str(self.alice_uid), str(self.family_uid)])
        self.assertEqual([(u.current, u.total, u.percent) for u in updates], [(0, 8, 0.0), (8, 8, 1.0)])
        self.assertEqual([u.sender for u in updates], ['Alice', 'Alice'])
        self.assertEqual(updates[0].transfer_id, f'multicast:{self.alice_uid}:{self.timestamp.isoformat()}:8')
        self.assertNotEqual(updates[0].transfer_id, updates[1].transfer_id)
        self.assertEqual(self.contacts.get_contact_by_pub_key.call_args_list[1].args, (family.pub_key_contact, family.profile_pub_key))

    def test_multicast_progress_preserves_counts_without_printing_contact_details(self) -> None:
        """Keep file progress available without printing contact details."""
        fragment = DatagramFileMulticastFragment(self.bob.onion_pub_key, 2, 8, b'fragment', timestamp=self.timestamp,
                                                 profile_pub_key=self.bob.profile_pub_key)
        self.contacts.has_onion_pub_key.return_value = True
        self.contacts.get_contact_by_pub_key.return_value = self.bob
        self.queues.receiver_file_reception_progress.put((fragment, 3))
        with patch.dict('os.environ', {'TFC_E2E_FILE_TRACE': '1'}), patch('builtins.print') as output:
            updates = self.drain.drain_file_reception_progress()
        output.assert_not_called()
        self.assertEqual((updates[0].uid, updates[0].percent), (str(self.bob_uid), 0.375))
        self.assertEqual((updates[0].current, updates[0].total), (3, 8))

    def test_contact_status_datagrams_keep_composite_uid_and_profile_generation_filter_rejects_stale_unknown(self) -> None:
        """Relay observation acceptance remains owned by the profile database, never by queue order alone."""
        for contact, online in ((self.alice, True), (self.family_alice, False)):
            self.queues.datagram_contact_online_statuses.put(DatagramContactOnlineStatus(contact.onion_pub_key, BoolIsOnline(online),
                                                                                         self.timestamp, contact.profile_pub_key))
        self.assertEqual(self.drain.drain_contact_status_events(),
                         [ReceiverContactStatusEvent(self.timestamp, str(self.alice_uid), True),
                          ReceiverContactStatusEvent(self.timestamp, str(self.family_uid), False)])
        work, family = self.alice.profile_pub_key, self.family_alice.profile_pub_key
        unknown = nick_to_profile_pub_key('Unknown')
        self.profiles.apply_observed_status.side_effect = [False, KeyError('unknown'), True, True]
        for key, online, generation in ((work, True, 4), (unknown, True, 9), (family, False, 5), (work, True, 6)):
            self.queues.datagram_profile_online_statuses.put(DatagramProfileOnlineStatus(key, online, generation, reason_code=3, timestamp=self.timestamp))
        self.assertEqual(self.drain.drain_profile_status_events(),
                         [ReceiverProfileStatusEvent(self.timestamp, family.onion_address, False, 5, 3),
                          ReceiverProfileStatusEvent(self.timestamp, work.onion_address, True, 6, 3)])
        self.assertEqual(self.profiles.apply_observed_status.call_args_list[2].args, (family, False, 5))

    def test_whois_lookup_uses_profile_owner_and_discards_unknown_members(self) -> None:
        """The same account can resolve to different profile-local nicknames without borrowing another lookup's result."""
        self.contacts.get_contact_by_address_or_nick.side_effect = [self.alice, KeyError('unknown'), self.family_alice]
        for contact in (self.alice, self.bob, self.family_alice):
            self.queues.datagram_whois_group_members.put(DatagramWhoisGroupMember(contact.onion_pub_key, self.timestamp, contact.profile_pub_key))
        self.assertEqual(self.drain.drain_whois_group_member_events(),
                         [ReceiverWhoisGroupMemberEvent(self.timestamp, self.alice.onion_address, 'Alice'),
                          ReceiverWhoisGroupMemberEvent(self.timestamp, self.family_alice.onion_address, 'Alice')])
        self.assertEqual(self.contacts.get_contact_by_address_or_nick.call_args_list[2].args,
                         (self.family_alice.onion_address, self.family_alice.profile_pub_key))

    def test_group_id_whois_keeps_profile_names_and_reports_missing_groups_in_request_order(self) -> None:
        """Resolve profile-owned groups and report missing lookups without draining member requests."""
        groups = Mock(spec=GroupList)
        self.drain.group_list = groups

        group_id = GroupID(b'abcd')
        work     = self.alice.profile_pub_key
        family   = self.family_alice.profile_pub_key
        groups.get_group_by_id.side_effect = [
            Mock(spec=Group, group_id=group_id, group_name=GroupName('Work group')),
            KeyError('missing group'),
            Mock(spec=Group, group_id=group_id, group_name=GroupName('Family group')),
            KeyError('unknown profile'),
        ]
        self.assertEqual(self.drain.drain_whois_group_id_events(), [])
        groups.get_group_by_id.assert_not_called()
        member = DatagramWhoisGroupMember(self.alice.onion_pub_key, self.timestamp, work)
        self.queues.datagram_whois_group_members.put(member)
        requests = ((group_id, work), (GroupID(b'wxyz'), family),
                    (group_id, family), (group_id, nick_to_profile_pub_key('Unknown')))
        for index, (requested_id, profile) in enumerate(requests):
            timestamp = self.timestamp + timedelta(seconds=index)
            self.queues.datagram_whois_group_ids.put(DatagramWhoisGroupID(requested_id, timestamp, profile))

        self.assertEqual(self.drain.drain_whois_group_id_events(),
                         [ReceiverWhoisGroupIDEvent(self.timestamp, str(group_id), 'Work group'),
                          ReceiverWhoisGroupIDEvent(self.timestamp + timedelta(seconds=1), str(requests[1][0]), None),
                          ReceiverWhoisGroupIDEvent(self.timestamp + timedelta(seconds=2), str(group_id), 'Family group'),
                          ReceiverWhoisGroupIDEvent(self.timestamp + timedelta(seconds=3), str(group_id), None)])
        self.assertEqual(groups.get_group_by_id.call_args_list,
                         [call(requested_id, profile) for requested_id, profile in requests])
        self.assertEqual(self.drain.drain_whois_group_id_events(), [])
        self.assertIs(self.queues.datagram_whois_group_members.get_nowait(), member)


if __name__ == '__main__':
    unittest.main()
