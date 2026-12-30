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

from collections.abc import Iterator
from datetime import datetime
from typing import Callable, Optional as O, TYPE_CHECKING

import requests

from requests import Session

from src.backend.relay.client.get_files import check_for_files, load_bounded_response_bytes
from src.backend.relay.delivery_receipt import DELIVERY_OVERHEAD, DELIVERY_TIMEOUT, FIRST_DELETE_TOKEN, verify_delivery_response
from src.backend.relay.entities import RelayMigrationRequest, RelayMigrationResponse
from src.backend.relay.gui_events import (public_key_rotation_accepted_instruction, PUBLIC_KEY_ROTATION_INSTRUCTION,
                                          queue_relay_gui_contact_card, queue_relay_gui_log, queue_relay_gui_public_key)
from src.backend.relay.response_padding import is_response_padding_packet
from src.common.exceptions import CheckInputError, LowOrderX448PublicKeyError, SoftError, ValidationError
from src.common.statics import DatagramHeader, FieldLength, MLKEMKeyMaterialType, ProgramID, PublicKeyEncoding, SettingLimitsInt
from src.common.types_custom import BytesServerB85Payload, StrURLToken
from src.common.utils.encoding import b58encode, encode_bound_public_key
from src.common.utils.strings import separate_header
from src.database.db_pending_keys import PendingKeys
from src.database.db_relay_migration_responses import RelayMigrationInbox
from src.datagrams.tx_rp.contact_card import DatagramRelayContactCard
from src.datagrams.tx_rp.migration_request import DatagramMigrationRequest
from src.datagrams.tx_rp.migration_response import DatagramMigrationResponse
from src.datagrams.tx_rp.public_key import DatagramHybridPublicKey
from src.datagrams.tx_rx.message import DatagramIncomingMessage, DatagramIncomingNoiseMessage

if TYPE_CHECKING:
    from src.common.crypto.keys.keys_asymmetric_onion_service import OnionPublicKeyContact, OnionPublicKeyProfile
    from src.common.crypto.keys.keys_symmetric import BufferKey
    from src.common.gateway.gateway import Gateway
    from src.common.queues import RelayQueue


# Group-member lists are the largest records served by the message endpoint.
MAX_MESSAGE_RECORD_SIZE = (FieldLength.DATAGRAM_HEADER
                            + (FieldLength.GROUP_ID
                               + SettingLimitsInt.MAX_NUMBER_OF_GROUP_MEMBERS_MAX * FieldLength.ONION_ADDRESS) * 5 // 4)

# Both protected endpoints serve at most 50 datagrams plus a final padding record.
MAX_MESSAGE_BATCH_RECORDS = 51
MAX_MESSAGE_BATCH_SIZE    = MAX_MESSAGE_BATCH_RECORDS * (MAX_MESSAGE_RECORD_SIZE + 1)


def _iter_message_records(response: requests.Response | bytes) -> Iterator[bytes]:
    """Yield bounded records under per-fetch byte and record limits, counting empty lines."""
    if isinstance(response, bytes):
        records = response.split(b'\n')
        if records[-1] == b'':
            records.pop()
        if (         len(response) > MAX_MESSAGE_BATCH_SIZE
              or     len(records ) > MAX_MESSAGE_BATCH_RECORDS
              or any(len(record  ) > MAX_MESSAGE_RECORD_SIZE for record in records)):
            raise SoftError('Discarded oversized message batch', output=False)
        yield from records
        return

    record = bytearray()

    response_bytes = 0
    record_count   = 0

    for chunk in response.iter_content(chunk_size=4096):
        response_bytes += len(chunk)
        if response_bytes > MAX_MESSAGE_BATCH_SIZE:
            return

        parts = chunk.split(b'\n')
        for index, part in enumerate(parts):
            if len(record) + len(part) > MAX_MESSAGE_RECORD_SIZE:
                return
            record.extend(part)
            if index < len(parts) - 1:
                yield bytes(record)
                record.clear()
                record_count += 1
                if record_count >= MAX_MESSAGE_BATCH_RECORDS:
                    return

    # The final response-padding record has no terminating newline.
    if record:
        yield bytes(record)


def load_message_batch(queues                         : 'RelayQueue',
                       gateway                        : 'Gateway',
                       session                        : Session,
                       onion_pub_key_contact          : 'OnionPublicKeyContact',
                       url_token                      : StrURLToken,
                       buffer_key                     : 'BufferKey',
                       local_profile_id               : 'OnionPublicKeyProfile',
                       use_user_pubkey_and_contact_ct : O[bool]               = None,
                       accept_public_keys             : bool                  = True,
                       on_url_token_authenticated     : O[Callable[[], None]] = None,
                       migration_only                 : bool                  = False,
                       delete_tokens                  : O[dict[str, bytes]]   = None,
                       ) -> None:
    """\
    Verify the batch before advancing the acknowledgement sent on the next poll.

    A migration response must already be in the receiving profile's encrypted
    inbox when the new delete token becomes eligible to send. If that write
    fails, keep the previous token so the contact can serve this batch again.
    """
    response : O[requests.Response] = None
    tokens = {} if delete_tokens is None else delete_tokens

    accepted_datagram_headers = (DatagramHeader.MESSAGE,
                                 DatagramHeader.FILE,
                                 DatagramHeader.HYBRID_PUBLIC_KEY,
                                 DatagramHeader.GROUP_INVITE,
                                 DatagramHeader.GROUP_JOIN,
                                 DatagramHeader.GROUP_ADD_MEMBER,
                                 DatagramHeader.GROUP_REM_MEMBER,
                                 DatagramHeader.GROUP_EXIT_GROUP,
                                 DatagramHeader.CONTACT_CARD,
                                 DatagramHeader.MIGRATION_REQUEST,
                                 DatagramHeader.MIGRATION_RESPONSE,
                                 DatagramHeader.TRAFFIC_MASKING,
                                 DatagramHeader.RESPONSE_PADDING)

    try:
        if not migration_only:
            check_for_files(queues, session, onion_pub_key_contact, url_token, local_profile_id, tokens)

        endpoint       = 'migration_responses' if migration_only else 'messages'
        previous_token = tokens.get(endpoint, FIRST_DELETE_TOKEN)
        # noinspection HttpUrlsUsage
        response = session.get(f'http://{onion_pub_key_contact.onion_address}.onion'
                               f'/{url_token}'
                               f'/{endpoint}'
                               f'/{previous_token.hex()}',
                               stream          = True,
                               timeout         = DELIVERY_TIMEOUT,
                               allow_redirects = False)

        if response is None or not hasattr(response, 'iter_content'):
            return None

        received             = load_bounded_response_bytes(response, max_bytes=MAX_MESSAGE_BATCH_SIZE + DELIVERY_OVERHEAD)
        packet, delete_token = verify_delivery_response(received)
        if delete_token == previous_token:
            if on_url_token_authenticated is not None:
                on_url_token_authenticated()
            return None
        records = list(_iter_message_records(packet))

        url_token_authenticated = False

        def mark_url_token_authenticated() -> None:
            """Signal the first valid record returned from the protected URL."""
            nonlocal url_token_authenticated
            if url_token_authenticated:
                # noinspection unreachable-code
                return
            url_token_authenticated = True
            if on_url_token_authenticated is not None:
                on_url_token_authenticated()

        for line in records:

            if not line:
                continue

            try:
                header_bytes, payload_b85_bytes = separate_header(line, FieldLength.DATAGRAM_HEADER)

                if header_bytes not in DatagramHeader:
                    raise SoftError('Invalid datagram header', output=False)

                header = DatagramHeader(header_bytes)
                if header not in accepted_datagram_headers:
                    raise SoftError('Disallowed datagram header', output=False)
                if migration_only and header not in (DatagramHeader.MIGRATION_RESPONSE, DatagramHeader.RESPONSE_PADDING):
                    raise SoftError('Disallowed migration confirmation header', output=False)

                if header == DatagramHeader.RESPONSE_PADDING:
                    # The padding record ends the response. Ignore any
                    # trailing bytes once the padding record is validated.
                    if is_response_padding_packet(line):
                        mark_url_token_authenticated()
                        break
                    raise SoftError('Invalid response padding', output=False)

                payload_b85 = BytesServerB85Payload(payload_b85_bytes)

            except (SoftError, UnicodeError, ValueError):
                continue

            mark_url_token_authenticated()
            ts = datetime.now()

            process_received_packet(queues,
                                    gateway,
                                    ts,
                                    header,
                                    payload_b85,
                                    onion_pub_key_contact,
                                    buffer_key,
                                    local_profile_id,
                                    use_user_pubkey_and_contact_ct,
                                    accept_public_keys)

        tokens[endpoint] = delete_token

    except (requests.exceptions.RequestException, SoftError):
        return None

    finally:
        if response is not None and hasattr(response, 'close'):
            response.close()


def process_received_packet(queues                         : 'RelayQueue',
                            gateway                        : 'Gateway',
                            ts                             : datetime,
                            header                         : DatagramHeader | DatagramHeader,
                            payload_b85                    : BytesServerB85Payload,
                            onion_pub_key                  : 'OnionPublicKeyContact',
                            buffer_key                     : 'BufferKey',
                            local_profile_id               : 'OnionPublicKeyProfile',
                            use_user_pubkey_and_contact_ct : O[bool] = None,
                            accept_public_keys             : bool    = True,
                            ) -> None:
    """Process received packet."""
    if header == DatagramHeader.HYBRID_PUBLIC_KEY:
        try:
            datagram_pub_key       = DatagramHybridPublicKey.from_server_b85(ts, payload_b85)
            expected_material_type = _expected_hybrid_key_material_type(use_user_pubkey_and_contact_ct)
            key_label              = _hybrid_public_key_log_label(datagram_pub_key.ml_kem_key_material)
            material_matches_role  = (expected_material_type is None
                                      or datagram_pub_key.ml_kem_key_material[:1] == expected_material_type.value)
            public_key_bytes = datagram_pub_key.hybrid_public_key_bytes
            b58_pub_key      = _format_received_public_key(public_key_bytes, onion_pub_key, local_profile_id)
            b58_x448_pub_key = b58encode(datagram_pub_key.x448_public_key.x448_public_key.public_bytes_raw(),
                                         public_key=True)
        except LowOrderX448PublicKeyError:
            warning = 'Warning: Received a potentially malicious low-order X448 public key'
            queue_relay_gui_public_key(queues,
                                       local_profile_id.onion_address,
                                       onion_pub_key.onion_address,
                                       '',
                                       ts,
                                       key_label   = 'invalid public key',
                                       instruction = warning)
            return
        except (CheckInputError, ValidationError, ValueError):
            if accept_public_keys:
                message = f'Received invalid packet from {onion_pub_key.short_address}'
                queue_relay_gui_log(queues, message, ts)
            return

        if not accept_public_keys:
            if not datagram_pub_key.is_new_key_exchange:
                _cache_received_public_key(queues, gateway, ts, onion_pub_key.onion_address, buffer_key,
                                           datagram_pub_key, b58_x448_pub_key, key_label, local_profile_id)
                _queue_rotation_public_key_notice(queues, onion_pub_key.onion_address, ts, local_profile_id)
            return

        if not material_matches_role:
            if not datagram_pub_key.is_new_key_exchange:
                _queue_rotation_accepted_notice(queues, onion_pub_key.onion_address, ts, local_profile_id)
            return

        _cache_received_public_key(queues, gateway, ts, onion_pub_key.onion_address, buffer_key,
                                   datagram_pub_key, b58_x448_pub_key, key_label, local_profile_id)

        queue_relay_gui_public_key(queues, local_profile_id.onion_address,
                                   onion_pub_key.onion_address, b58_pub_key, ts, key_label)

        queues.from_cli_to_diff_comp_received_x448_public_keys.put((onion_pub_key,
                                                                    datagram_pub_key.x448_public_key,
                                                                    local_profile_id))

    elif header in {DatagramHeader.MESSAGE, DatagramHeader.TRAFFIC_MASKING}:

        if header == DatagramHeader.MESSAGE:
            try:
                datagram_msg = DatagramIncomingMessage.from_server_b85(ts, payload_b85)
                datagram     = DatagramIncomingMessage(onion_pub_key,
                                                       datagram_msg.ct_header,
                                                       datagram_msg.ct_packet,
                                                       ts,
                                                       local_profile_id)
                queues.from_cli_to_rxp_datagram_messages.put(datagram)
                message = f'Message   from contact {onion_pub_key.short_address}'
                queue_relay_gui_log(queues, message, ts)
            except (CheckInputError, ValidationError, ValueError):
                message = f'Received invalid packet from {onion_pub_key.short_address}'
                queue_relay_gui_log(queues, message, ts)
                return

        else:
            try:
                datagram_msg = DatagramIncomingNoiseMessage.from_server_b85(ts, payload_b85)
                datagram     = DatagramIncomingNoiseMessage(onion_pub_key, datagram_msg.ct_header, datagram_msg.ct_packet,
                                                            ts, local_profile_id)
                queues.from_cli_to_npv_datagram_messages.put(datagram)
            except (CheckInputError, ValidationError, ValueError):
                message = f'Received invalid packet from {onion_pub_key.short_address}'
                queue_relay_gui_log(queues, message, ts)
                return

    elif header in [DatagramHeader.GROUP_INVITE,
                    DatagramHeader.GROUP_JOIN,
                    DatagramHeader.GROUP_ADD_MEMBER,
                    DatagramHeader.GROUP_REM_MEMBER,
                    DatagramHeader.GROUP_EXIT_GROUP]:
        try:
            payload_bytes = base64.b85decode(payload_b85)
        except ValueError:
            message = f'Received invalid packet from {onion_pub_key.short_address}'
            queue_relay_gui_log(queues, message, ts)
            return

        queues.from_cli_to_gmm_group_mgmt_messages.put((header,
                                                        payload_bytes,
                                                        onion_pub_key,
                                                        local_profile_id,
                                                        ts))

    elif header == DatagramHeader.CONTACT_CARD:
        try:
            contact_card = DatagramRelayContactCard.from_server_b85(ts, payload_b85)
        except (ValidationError, ValueError):
            message = f'Received invalid packet from {onion_pub_key.short_address}'
            queue_relay_gui_log(queues, message, ts)
            return

        queue_relay_gui_contact_card(queues,
                                     local_profile_id.onion_address,
                                     onion_pub_key.onion_address,
                                     contact_card.shared_pub_key.onion_address,
                                     ts)

        queues.from_crm_to_diff_comp_received_addresses.put((local_profile_id, contact_card.shared_pub_key))

    elif header == DatagramHeader.MIGRATION_REQUEST:
        try:
            request = DatagramMigrationRequest.from_server_b85(ts, payload_b85).migration_request
            if request.existing_profile.onion_address != onion_pub_key.onion_address:
                raise ValidationError('Migration source did not match the contact server.')
        except (ValidationError, ValueError):
            message = f'Received invalid packet from {onion_pub_key.short_address}'
            queue_relay_gui_log(queues, message, ts)
            return

        queues.relay_gui_migration_requests.put(RelayMigrationRequest(ts,
                                                                      onion_pub_key.onion_address,
                                                                      request.new_profile.onion_address,
                                                                      local_profile_id.onion_address))
        queue_relay_gui_log(queues, f'Migration request from contact {onion_pub_key.short_address}', ts)

    elif header == DatagramHeader.MIGRATION_RESPONSE:
        try:
            response = DatagramMigrationResponse.from_server_b85(ts, payload_b85)
            if response.profile_pub_key.onion_address != onion_pub_key.onion_address:
                raise ValidationError('Migration responder did not match the contact server.')
            addressed_addresses = (response.existing_address.onion_address, response.new_address.onion_address)
            if local_profile_id.onion_address not in addressed_addresses:
                raise ValidationError('Migration response did not address the receiving profile.')
        except (ValidationError, ValueError) as error:
            message = f'Received invalid migration response from {onion_pub_key.short_address}: {error}'
            queue_relay_gui_log(queues, message, ts)
            return

        received = RelayMigrationResponse(ts,
                                          onion_pub_key.onion_address,
                                          response.new_address.onion_address,
                                          local_profile_id.onion_address,
                                          source_address=response.existing_address.onion_address)
        try:
            inbox    = RelayMigrationInbox(buffer_key, ProgramID.RP, local_profile_id)
            received = inbox.store(received)
        except (CheckInputError, OSError, ValidationError) as error:
            queue_relay_gui_log(queues, f'Could not save migration response from {onion_pub_key.short_address}', ts)
            raise SoftError('Migration response has not reached disk.', output=False) from error

        queues.relay_gui_migration_responses.put(received)
        queue_relay_gui_log(queues, f'Migration response from contact {onion_pub_key.short_address}', ts)

    else:
        message = f'Received invalid packet from {onion_pub_key.short_address}'
        queue_relay_gui_log(queues, message, ts)


def _format_received_public_key(public_key_bytes : bytes,
                                key_owner        : 'OnionPublicKeyContact',
                                local_profile_id : 'OnionPublicKeyProfile',
                                ) -> str:
    """Bind displayed manual key material to its sender and local recipient profiles."""
    return encode_bound_public_key(public_key_bytes,
                                   PublicKeyEncoding.BASE58,
                                   key_owner.onion_address,
                                   local_profile_id.onion_address)


def _expected_hybrid_key_material_type(use_user_pubkey_and_contact_ct: O[bool]) -> O[MLKEMKeyMaterialType]:
    """Return the contact key material type Relay should display for this contact."""
    if use_user_pubkey_and_contact_ct is None:
        return None

    if use_user_pubkey_and_contact_ct:
        return MLKEMKeyMaterialType.CIPHERTEXT

    return MLKEMKeyMaterialType.PUBLIC_KEY


def _queue_rotation_public_key_notice(queues          : 'RelayQueue',
                                      onion_address   : str,
                                      ts              : datetime,
                                      profile_pub_key : 'OnionPublicKeyProfile',
                                      ) -> None:
    """Queue a rotation notice without public-key material."""
    queue_relay_gui_public_key(queues,
                               profile_pub_key.onion_address,
                               onion_address,
                               '',
                               ts,
                               'key rotation notice',
                               PUBLIC_KEY_ROTATION_INSTRUCTION)


def _queue_rotation_accepted_notice(queues          : 'RelayQueue',
                                    onion_address   : str,
                                    ts              : datetime,
                                    profile_pub_key : 'OnionPublicKeyProfile',
                                    ) -> None:
    """Queue a key-rotation acceptance notice without public-key material."""
    queue_relay_gui_public_key(queues,
                               profile_pub_key.onion_address,
                               onion_address,
                               '',
                               ts,
                               'key rotation acceptance',
                               public_key_rotation_accepted_instruction(onion_address))


def _cache_received_public_key(queues           : 'RelayQueue',
                               gateway          : 'Gateway',
                               ts               : datetime,
                               onion_address    : str,
                               buffer_key       : 'BufferKey',
                               datagram_pub_key : DatagramHybridPublicKey,
                               b58_x448_pub_key : str,
                               key_label        : str,
                               profile_pub_key  : 'OnionPublicKeyProfile',
                               ) -> None:
    """Cache received public-key material for the Relay GUI and later manual entry."""
    try:
        pending_keys = PendingKeys(buffer_key,
                                   gateway.settings.program_id,
                                   profile_pub_key=profile_pub_key)
        pending_keys.add_hybrid_public_key(onion_address,
                                           b58_x448_pub_key,
                                           datagram_pub_key.ml_kem_key_material,
                                           datagram_pub_key.is_new_key_exchange)
    except Exception as e:
        queue_relay_gui_log(queues, f'Failed to cache {key_label} from {onion_address[:5]}: {e}', ts)


def _hybrid_public_key_log_label(ml_kem_key_material: bytes) -> str:
    """Return the user-facing name for hybrid key-exchange material."""
    material_type = MLKEMKeyMaterialType(ml_kem_key_material[:1])
    if material_type == MLKEMKeyMaterialType.PUBLIC_KEY:
        return 'request public key'

    return 'response public key'
