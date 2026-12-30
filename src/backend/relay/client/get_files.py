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

import os

from datetime import datetime
from typing import Optional as O, TYPE_CHECKING

import requests

from requests import Session

from src.backend.relay.delivery_receipt import DELIVERY_OVERHEAD, DELIVERY_TIMEOUT, FIRST_DELETE_TOKEN, verify_delivery_response
from src.backend.relay.gui_events import queue_relay_gui_log
from src.common.exceptions import SoftError, ValidationError
from src.common.statics import DatagramHeader, DatagramTypeHR, FieldLength, RelayLimits
from src.common.types_custom import StrURLToken
from src.common.utils.strings import separate_header
from src.datagrams.tx_rp.file_multicast import DatagramFileMulticast

if TYPE_CHECKING:
    from requests.models import Response

    from src.common.crypto.keys.keys_asymmetric_onion_service import OnionPublicKeyContact, OnionPublicKeyProfile
    from src.common.queues import RelayQueue


def check_for_files(queues                : 'RelayQueue',
                    session               : Session,
                    onion_pub_key_contact : 'OnionPublicKeyContact',
                    url_token             : StrURLToken,
                    local_profile_id      : 'OnionPublicKeyProfile',
                    delete_tokens         : O[dict[str, bytes]] = None,
                    ) -> None:
    """Queue checksum-verified files for delivery to Receiver."""
    response: O[Response] = None
    tokens = {} if delete_tokens is None else delete_tokens
    try:
        previous_token = tokens.get('files', FIRST_DELETE_TOKEN)
        # noinspection HttpUrlsUsage
        received_response = session.get(f'http://{onion_pub_key_contact.onion_address}.onion'
                                        f'/{url_token}'
                                        f'/files'
                                        f'/{previous_token.hex()}',
                                        stream          = True,
                                        timeout         = DELIVERY_TIMEOUT,
                                        allow_redirects = False)

        response = received_response
        received = load_bounded_response_bytes(received_response, max_bytes=RelayLimits.MAX_FILE_SIZE + DELIVERY_OVERHEAD)
        try:
            packet, delete_token = verify_delivery_response(received)
        except SoftError:
            # Retain the acknowledgement so the next poll retries this delivery quietly.
            return

        if delete_token == previous_token:
            return
        if not packet:
            tokens['files'] = delete_token
            return

        header_bytes, payload_b85 = separate_header(packet, FieldLength.DATAGRAM_HEADER)
        if header_bytes != DatagramHeader.FILE:
            raise SoftError('Received invalid file packet', output=False)

        ts              = datetime.now()
        server_datagram = DatagramFileMulticast.from_server_b85(ts, payload_b85)
        datagram        = DatagramFileMulticast(server_datagram.file_ct,
                                                pub_key_contact = onion_pub_key_contact,
                                                timestamp       = ts,
                                                profile_pub_key = local_profile_id)

        queues.from_cli_to_rxp_datagram_file_mcast.put(datagram)
        tokens['files'] = delete_token
        if os.environ.get('TFC_E2E_FILE_TRACE') == '1':
            queue_relay_gui_log(queues, 'E2E file queued for Receiver')
        message = f'{DatagramTypeHR.FILE:<9}      from contact {onion_pub_key_contact.short_address}'
        queue_relay_gui_log(queues, message, ts)

    except SoftError as exc:
        message = f'{exc.message} from {onion_pub_key_contact.short_address}'
        queue_relay_gui_log(queues, message)
    except (ValidationError, ValueError):
        message = f'Received invalid file packet from {onion_pub_key_contact.short_address}'
        queue_relay_gui_log(queues, message)
    except requests.exceptions.RequestException:
        pass
    finally:
        if response is not None and hasattr(response, 'close'):
            response.close()


def load_bounded_response_bytes(response  : 'Response',
                                *,
                                max_bytes : int = RelayLimits.MAX_FILE_SIZE,
                                ) -> bytes:
    """Read the server response with a hard size cap."""
    content_length = response.headers.get('Content-Length') if hasattr(response, 'headers') else None
    if isinstance(content_length, str):
        try:
            if int(content_length) > max_bytes:
                raise SoftError('Discarded oversized file', output=False)
        except ValueError:
            pass

    file_data = bytearray()

    for chunk in response.iter_content(chunk_size=RelayLimits.FILE_FETCH_CHUNK_SIZE):
        if not chunk:
            continue

        if len(file_data) + len(chunk) > max_bytes:
            raise SoftError('Discarded oversized file', output=False)
        file_data.extend(chunk)

    return bytes(file_data)
