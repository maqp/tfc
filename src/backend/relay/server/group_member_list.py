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

from flask import Response

from src.backend.relay.gui_events import queue_relay_gui_log
from src.backend.relay.server.url_token import validate_url_token
from src.common.exceptions import CheckInputError, ValidationError
from src.common.statics import ProgramID
from src.common.types_custom import StrURLToken
from src.database.db_relay_groups import RelayGroupStructures

if TYPE_CHECKING:
    import multiprocessing.connection

    from src.backend.relay.process_server_flask import PubKeyDict
    from src.common.crypto.keys.keys_asymmetric_onion_service import OnionPublicKeyProfile
    from src.common.crypto.keys.keys_symmetric import BufferKey
    from src.common.queues import RelayQueue


def load_group_member_list(purp_url_token         : StrURLToken,
                           group_id               : str,
                           queues                 : 'RelayQueue',
                           pub_key_dict           : 'PubKeyDict',
                           buffer_key             : 'BufferKey',
                           profile_pub_key        : 'OnionPublicKeyProfile',
                           profile_token_receiver : O['multiprocessing.connection.Connection'] = None,
                           ) -> Response | tuple[str, int]:
    """Return local group members to a contact that belongs to the group."""
    if not validate_url_token(purp_url_token, queues, pub_key_dict, profile_token_receiver):
        return '', 403

    identified_onion_pub_key = pub_key_dict[purp_url_token]

    try:
        group_cache = RelayGroupStructures(buffer_key,
                                           ProgramID.RP,
                                           create          = False,
                                           profile_pub_key = profile_pub_key)
        if not group_cache.requester_is_local_group_member(group_id, identified_onion_pub_key.onion_address):
            return '', 403
        members = group_cache.local_members(group_id)
    except (CheckInputError, OSError, ValueError, ValidationError):
        return '', 404

    queue_relay_gui_log(
        queues,
        f'{identified_onion_pub_key.short_address} fetched members for common group {group_id}',
    )

    return Response('\n'.join(members), mimetype='text/plain')
