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

from datetime import datetime
from queue import Queue
from types import SimpleNamespace
from typing import cast

from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from src.common.crypto.keys.keys_asymmetric_onion_service import (
    OnionPublicKeyContact,
    OnionPublicKeyProfile,
    OnionServicePrivateKey,
)
from src.common.entities.contact import Contact
from src.common.entities.window_uid import WindowUID
from src.common.statics import FileReceptionMode, Origin
from src.common.types_custom import BoolIsWhisperedMessage
from src.datagrams.rp_rx.file_multicast_fragment import DatagramFileMulticastFragment
from src.gui.receiver.backend_and_state.display_models import FileReceptionDisplay
from src.gui.receiver.backend_and_state.event_drain import ReceiverEventDrain
from src.gui.receiver.backend_and_state.window_state import Message, ReceiverGUIMessageQueueData, RxWindow
from src.gui.receiver.main_window.conversation_pane.conversation_state import ReceiverConversationState
from src.gui.receiver.main_window.conversation_pane.file_transfers_view import ReceiverFileReceptionMixin

TIMESTAMP = datetime(2026, 7, 16, 14, 2, 31)


class TestFileReceptionProgress(unittest.TestCase):
    """Preserve GUI progress and stored-file integration regressions."""

    def test_progress_is_resolved_to_contact_conversation(self) -> None:
        """Map a profile-scoped fragment update to its contact window."""
        contact_key     = OnionPublicKeyContact(Ed25519PublicKey.from_public_bytes(     b'\x22' * 32))
        profile_pub_key = OnionPublicKeyProfile.from_private_key(OnionServicePrivateKey(b'\x23' * 32))

        contact = cast(Contact, cast(object, SimpleNamespace(profile_pub_key = profile_pub_key,
                                                             onion_pub_key   = contact_key,
                                                             file_reception  = FileReceptionMode.ACCEPT_AUTOMATICALLY,
                                                             is_blocked      = False,
                                                             nick            = SimpleNamespace(value='Alice'))))

        contact_list = SimpleNamespace(has_onion_pub_key      = lambda key, owner: key == contact_key and owner == profile_pub_key,
                                       get_contact_by_pub_key = lambda key, owner: contact)

        fragment = DatagramFileMulticastFragment(contact_key, 2, 8, b'fragment',
                                                 timestamp=TIMESTAMP,
                                                 profile_pub_key=profile_pub_key)
        progress_queue: Queue[tuple[DatagramFileMulticastFragment, int]] = Queue()
        progress_queue.put((fragment, 3))

        drain = SimpleNamespace(queues=SimpleNamespace(receiver_file_reception_progress=progress_queue),
                                contact_list=contact_list)
        updates = ReceiverEventDrain.drain_file_reception_progress(cast(ReceiverEventDrain, cast(object, drain)))

        self.assertEqual(len(updates), 1)
        self.assertEqual(updates[0].uid, str(WindowUID.for_contact(contact)))
        self.assertEqual(updates[0].sender, 'Alice')
        self.assertEqual((updates[0].current, updates[0].total), (3, 8))
        self.assertEqual(updates[0].percent, 0.375)

    def test_completed_progress_is_removed_by_matching_stored_file(self) -> None:
        """Remove a completed transfer when its stored-file event arrives."""
        reception = FileReceptionDisplay(transfer_id = 'transfer-1',
                                         uid         = 'contact-uid',
                                         sender      = 'Alice',
                                         file_name   = 'Receiving file',
                                         size        = '',
                                         percent     = 1.0,
                                         current     = 8,
                                         total       = 8,
                                         timestamp   = TIMESTAMP)

        state   = ReceiverConversationState(multicast_file_receptions={'transfer-1': reception})
        harness = cast(ReceiverFileReceptionMixin, cast(object, SimpleNamespace(_conversation_state=state)))

        ReceiverFileReceptionMixin.finish_file_reception(harness, 'contact-uid', TIMESTAMP)

        self.assertEqual(state.multicast_file_receptions, {})

    def test_stored_file_event_includes_metadata_and_contact_sender(self) -> None:
        """Queue structured stored-file fields for the Receiver GUI."""
        contact = cast(Contact, cast(object, SimpleNamespace(nick=SimpleNamespace(value='Alice'))))
        message = Message(TIMESTAMP,
                          contact,
                          Origin.CONTACT,
                          "Stored file from Alice as 'archive.zip.0'.",
                          BoolIsWhisperedMessage(False),
                          True,
                          'archive.zip.0',
                          '2.0MB',
                          '/received_files/Alice/archive.zip.0')

        gui_queue: Queue[ReceiverGUIMessageQueueData] = Queue()

        window = cast(RxWindow, cast(object, SimpleNamespace(gui_message_queue = gui_queue,
                                                            window_uid        = WindowUID(b'\x33' * 32))))

        RxWindow.queue_gui_message(window, message)

        queue_data = gui_queue.get_nowait()
        self.assertEqual(queue_data[2], 'Alice')
        self.assertEqual(queue_data[8:],
                         ('archive.zip.0', '2.0MB', '/received_files/Alice/archive.zip.0', 0, b'', ()))


if __name__ == '__main__':
    unittest.main()
