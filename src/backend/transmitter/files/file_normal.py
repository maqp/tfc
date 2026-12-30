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

import base64
import os
import zlib

from pathlib import Path
from typing import TYPE_CHECKING

from src.backend.transmitter.files.attachment import read_attachment
from src.backend.transmitter.queue_packet.queue_packet import GeneratedMessageWindow, MessageRequest, PacketWindow, queue_message
from src.backend.transmitter.sender.packet_tracking import queue_relay_datagram
from src.common.crypto.keys.keys_symmetric import MulticastFileKey
from src.common.crypto.pt_ct import MulticastFilePT
from src.common.entities.window_uid import WindowUID
from src.common.exceptions import raise_if_traffic_masking, SoftError
from src.common.statics import CompressionLiterals, MessageHeader
from src.common.types_custom import BoolLogAsPlaceHolder, StrPlaintextMessage
from src.common.utils.encoding import str_to_padded_bytes
from src.datagrams.tx_rp.file_multicast import DatagramFileMulticast

if TYPE_CHECKING:
    from src.common.queues import TxQueue
    from src.database.db_settings import Settings


# Leave room for Receiver's initial '.0' suffix in a 255-byte component.
MAX_NORMAL_FILE_NAME_BYTES = 253


def queue_normal_file(path     : Path,
                      settings : 'Settings',
                      queues   : 'TxQueue',
                      window   : PacketWindow,
                      ) -> None:
    """Send file to window members in a single transmission.

    This is the default mode for file transmission, used when traffic
    masking is not enabled. The file is loaded and compressed before it
    is encrypted. The encrypted file is then exported to Networked
    Computer along with a list of Onion Service public keys (members in
    window) of all recipients to whom the Relay Program will multicast
    the file to.

    Once the file ciphertext has been exported, this function will
    multicast the file decryption key to each recipient inside an
    automated key delivery message that uses a special FILE_KEY_HEADER
    in place of standard PRIVATE_MESSAGE_HEADER. To know for which file
    ciphertext the key is for, an identifier must be added to the key
    delivery message. The identifier in this case is the BLAKE2b digest
    of the ciphertext itself. The reason of using the digest as the
    identifier is, it authenticates both the ciphertext and its origin.
    To understand this, consider the following attack scenario:

    Let the file ciphertext identifier be just a random 32-byte value 'ID'.

    1) Alice sends Bob and Chuck (a malicious common peer) a file
       ciphertext and identifier CT|ID (where | denotes concatenation).

    2) Chuck who has compromised Bob's Networked Computer interdicts the
       CT|ID from Alice.

    3) Chuck decrypts CT in his end, makes edits to the plaintext PT to
       create PT'.

    4) Chuck re-encrypts PT' with the same symmetric key to produce CT'.

    5) Chuck re-uses the ID and produces CT'|ID.

    6) Chuck uploads the CT'|ID to Bob's Networked Computer and replaces
       the interdicted CT|ID with it.

    7) When Bob's Receiver Program receives the automated key delivery
       message from Alice, his Receiver program uses the bundled ID to
       identify the key is for CT'.

    8) Bob's Receiver decrypts CT' using the newly received key and
       obtains Chuck's PT', that appears to come from Alice.

    Now, consider a situation where the ID is instead calculated
    ID = BLAKE2b(CT), if Chuck edits the PT, the CT' will by definition
    be different from CT, and the BLAKE2b digest will also be different.
    In order to make Bob decrypt CT', Chuck needs to also change the
    hash in Alice's key delivery message, which means Chuck needs to
    create an existential forgery of the TFC message. Since the Poly1305
    tag prevents this, the calculated ID is enough to authenticate the
    ciphertext.

    If Chuck attempts to send their own key delivery message, Chuck's
    own Onion Service public key used to identify the TFC message key
    (decryption key for the key delivery message) will be permanently
    associated with the file hash, so if they inject a file CT, and Bob
    has decided to enable file reception for Chuck, the file CT will
    appear to come from Chuck, and not from Alice. From the perspective
    of Bob, it's as if Chuck had dropped Alice's file and sent him
    another file instead.

    This function makes an exception to key encapsulation as the security
    of the key isn't being protected in ways other than delivering it in
    the last assembly packet -- again for sender-based control over
    partial transmission.
    """
    raise_if_traffic_masking(settings)

    name = os.path.basename(path)
    if not name.isprintable():
        raise SoftError('Error: File name is invalid.', clear_before=True)
    if len(name.encode()) > MAX_NORMAL_FILE_NAME_BYTES:
        raise SoftError('Error: File name is too long.', clear_before=True)

    data = bytearray()
    data.extend(str_to_padded_bytes(name))

    if not os.path.isfile(path):
        raise SoftError('Error: File not found.', clear_before=True)

    if os.path.getsize(path) == 0:
        raise SoftError('Error: Target file is empty.', clear_before=True)

    if any(contact.is_blocked for contact in window):
        raise SoftError('Contact is currently blocked, no messages can be sent.', output=False)

    data.extend(read_attachment(path))

    file_pt  = MulticastFilePT(bytes(zlib.compress(bytes(data), level=CompressionLiterals.COMPRESSION_LEVEL)))
    file_key = MulticastFileKey()
    file_ct  = file_key.encrypt_and_sign(file_pt)

    recipient_pub_keys = [contact.onion_pub_key for contact in window.window_contacts]
    profile_pub_keys   = {contact.profile_pub_key for contact in window.window_contacts}

    if None in profile_pub_keys or len(profile_pub_keys) != 1:
        raise SoftError('Error: File recipients must belong to one profile.')

    profile_pub_key = next(iter(profile_pub_keys))

    queue_relay_datagram(queues, DatagramFileMulticast(file_ct, recipient_pub_keys, profile_pub_key=profile_pub_key))

    key_delivery_msg = StrPlaintextMessage(base64.b85encode(file_ct.ct_hash + file_key.raw_bytes).decode())
    for contact in window:
        queue_message(message    = MessageRequest(key_delivery_msg),
                      window     = GeneratedMessageWindow(WindowUID.for_contact(contact), [contact]),
                      settings   = settings,
                      queues     = queues,
                      msg_header = MessageHeader.FILE_KEY,
                      log_as_ph  = BoolLogAsPlaceHolder(True))
