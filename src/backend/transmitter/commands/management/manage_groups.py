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

from typing import Optional as O, TYPE_CHECKING

from src.backend.transmitter.commands.profile_group import serialize_group_create_payload
from src.backend.transmitter.queue_packet.queue_packet import queue_command
from src.common.crypto.keys.keys_asymmetric_onion_service import OnionPublicKeyContact
from src.common.entities.group_id import GroupID
from src.common.entities.group_name import GroupName
from src.common.entities.serialized_command import SerializedCommand
from src.common.exceptions import SoftError, ValidationError
from src.common.statics import RxCommand
from src.common.utils.validators import validate_group_name

if TYPE_CHECKING:
    from src.common.queues import TxQueue
    from src.database.db_contacts import ContactList
    from src.database.db_groups import GroupList
    from src.database.db_masterkey import MasterKey
    from src.database.db_settings import Settings


def group_create(group_name   : GroupName,
                 purp_members : list[OnionPublicKeyContact],
                 contact_list : 'ContactList',
                 group_list   : 'GroupList',
                 settings     : 'Settings',
                 queues       : 'TxQueue',
                 _            : 'MasterKey',
                 group_id     : O[GroupID] = None
                 ) -> None:
    """Create a new group.

    Validate the group name and determine what members can be added.
    """
    try:
        validate_group_name(group_name.value, contact_list, group_list)
    except ValidationError as e:
        raise SoftError(e.args[0], clear_before=True)

    purported_addresses = {pk.onion_address for pk in purp_members}
    elgible_addresses   = {pk.onion_address for pk in contact_list.get_list_of_group_eligible_pub_keys()}
    accepted_addresses  = list(purported_addresses & elgible_addresses)

    if len(accepted_addresses) > settings.max_number_of_group_members:
        raise SoftError(f'Error: TFC settings only allow {settings.max_number_of_group_members} members per group.',
                        clear_before=True)

    if group_list.size_for_profile() >= settings.max_number_of_groups:
        raise SoftError(f'Error: TFC settings only allow {settings.max_number_of_groups} groups.',
                        clear_before=True)

    group_id = group_list.new_group_id() if group_id is None else group_id

    o_accepted = [contact_list.get_contact_by_address_or_nick(addr).onion_pub_key for addr in accepted_addresses]

    group_list.add_group(group_name,
                         group_id,
                         settings.log_messages_by_default,
                         settings.show_notifications_by_default,
                         members=[contact_list.get_contact_by_pub_key(pub_key) for pub_key in o_accepted])
    group = group_list.get_group_by_id(group_id)
    serialized_fields = serialize_group_create_payload(group.profile_pub_key,
                                                       group.group_id,
                                                       group_name,
                                                       o_accepted)

    queue_command(settings, queues, SerializedCommand(RxCommand.GROUP_CREATE, serialized_fields))
