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

from datetime import datetime
from typing import Optional as O, TYPE_CHECKING

import requests

from requests import Session
from requests.models import Response

from src.backend.relay.delivery_receipt import DELIVERY_TIMEOUT
from src.backend.relay.gui_events import queue_relay_gui_group_refresh_event, queue_relay_gui_log
from src.common.crypto.keys.keys_asymmetric_onion_service import OnionPublicKeyContact, OnionPublicKeyProfile
from src.common.entities.group_id import GroupID
from src.common.exceptions import CheckInputError, ValidationError
from src.common.statics import DatagramHeader, FieldLength
from src.common.types_custom import StrURLToken

if TYPE_CHECKING:
    from src.common.queues import RelayQueue


MAX_GROUP_MEMBER_LIST_BYTES = (FieldLength.ONION_ADDRESS + 1) * 1_000


def fetch_group_member_list(queues                : 'RelayQueue',
                            session               : Session,
                            onion_pub_key_contact : OnionPublicKeyContact,
                            url_token             : StrURLToken,
                            group_id              : str,
                            local_profile_id      : OnionPublicKeyProfile,
                            ) -> None:
    """Fetch one contact's cached member list for a common group."""
    response: O[Response] = None
    completion_group_id   = str(group_id)
    try:
        group_id_obj        = GroupID.from_string(group_id)
        completion_group_id = group_id_obj.hr_value

        # noinspection HttpUrlsUsage
        received_response = session.get(f'http://{onion_pub_key_contact.onion_address}.onion'
                                        f'/{url_token}'
                                        f'/group_member_list'
                                        f'/{group_id_obj.hr_value}',
                                        stream          = True,
                                        timeout         = DELIVERY_TIMEOUT,
                                        allow_redirects = False)

        response = received_response
        if received_response.status_code != 200:
            return

        response_bytes   = load_bounded_group_member_list_response(received_response)
        member_addresses = parse_group_member_list(response_bytes)
        queues.from_any_to_gmm_group_structures.put((datetime.now(),
                                                     local_profile_id,
                                                     group_id_obj.hr_value,
                                                     onion_pub_key_contact.onion_address,
                                                     member_addresses,
                                                     DatagramHeader.GROUP_STRUCTURE))
        queue_relay_gui_log(queues,
                            f'Refreshed members for group {group_id_obj.hr_value} from '
                            f'{onion_pub_key_contact.short_address}')
    except requests.exceptions.RequestException:
        return
    except (CheckInputError, UnicodeDecodeError, ValidationError, ValueError):
        queue_relay_gui_log(queues,
                            f'Received invalid group member list from {onion_pub_key_contact.short_address}')
    finally:
        queue_relay_gui_group_refresh_event(queues,
                                            local_profile_id.onion_address,
                                            completion_group_id,
                                            onion_pub_key_contact.onion_address)
        if response is not None:
            response.close()


def load_bounded_group_member_list_response(response: Response) -> bytes:
    """Read a group-member-list response with a strict size cap."""
    response_bytes = bytearray()
    for chunk in response.iter_content(chunk_size=1024):
        if not chunk:
            continue

        response_bytes.extend(chunk)
        if len(response_bytes) > MAX_GROUP_MEMBER_LIST_BYTES:
            raise ValueError('Group member list response was too large.')

    return bytes(response_bytes)


def parse_group_member_list(response_bytes: bytes) -> tuple[str, ...]:
    """Parse and validate a newline-separated list of TFC addresses."""
    member_addresses = []
    for line in response_bytes.decode().splitlines():
        address = line.strip()
        if not address:
            continue

        member_addresses.append(OnionPublicKeyContact.from_onion_address(address).onion_address)

    return tuple(member_addresses)
