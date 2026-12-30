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

import logging
import signal

from queue import Full
from types import TracebackType
from typing import Optional as O, TYPE_CHECKING

import flask.cli

from flask import Flask, request

from src.backend.relay.entities import RelayProfileContactRequest
from src.backend.relay.server.group_member_list import load_group_member_list
from src.backend.relay.server.read_from_server_buffer_file import load_file_from_server_buffer_file, load_messages_from_server_buffer_file
from src.common.crypto.keys.keys_asymmetric_hybrid_x448 import X448PubKey
from src.common.crypto.keys.keys_asymmetric_onion_service import OnionPublicKeyProfile
from src.common.statics import FieldLength, OnionAddress
from src.common.types_custom import BoolUnitTesting, IntPortNumberFlask, StrURLToken
from src.common.utils.validators import validate_onion_addr

if TYPE_CHECKING:
    import multiprocessing.connection

    from flask.wrappers import Response

    from src.common.crypto.keys.keys_asymmetric_onion_service import OnionPublicKeyContact
    from src.common.crypto.keys.keys_symmetric import BufferKey
    from src.common.queues import RelayQueue
    PubKeyDict  = dict[str, OnionPublicKeyContact]
    MessageDict = dict[bytes, list[str]]
    FileDict    = dict[bytes, list[bytes]]


class RelayFlask(Flask):
    """Keep bearer tokens out of Flask's unhandled-request error logs."""

    def log_exception(self, exc_info: tuple[type[BaseException], BaseException, TracebackType] | tuple[None, None, None]) -> None:
        """Log only the endpoint, status, and exception category.

        Request paths contain bearer tokens. Exception messages and tracebacks
        can repeat those paths or other secrets, so omit them as well.
        """
        self.logger.error('Request failed: endpoint=%s status=500 error=%s',
                          request.endpoint, type(exc_info[1]).__name__)


def process_flask_server(queues                 : 'RelayQueue',
                         url_token_public_key   : X448PubKey,
                         flask_port             : IntPortNumberFlask,
                         unit_testing           : BoolUnitTesting,
                         local_onion_address    : str,
                         buffer_key             : 'BufferKey',
                         profile_token_receiver : O['multiprocessing.connection.Connection'] = None,
                         ) -> O[Flask]:
    """Run Flask web server for outgoing messages.

    This process runs Flask web server from where clients of contacts
    can load messages sent to them. Making such requests requires the
    clients know the secret path (i.e. URL token), derived from the X448
    shared key and both parties' Onion identities. The shared
    key uses Relay Program's private key and the public key obtained
    from the Onion Service of the contact.

    Note that this private key is not part of E2EE of messages, it only
    manages E2EE sessions between Relay Programs of conversing parties.
    It prevents anyone without the Relay Program's ephemeral private key
    from requesting ciphertexts from contact that do not belong to the
    user.

    The connection between the requests client and Flask server is
    end-to-end encrypted by the Tor Onion Service protocol: No Tor relay
    between them can see the content of the traffic; With Onion
    Services, there is no exit node. The connection is strongly
    authenticated by the Onion Service domain name, that is, the TFC
    address pinned by the user.

    Each server receives its local Onion Address and buffer key at construction
    and attaches the profile identity to every asynchronous ingress event.
    """
    if not unit_testing:
        # These servers are forked by the Onion Service worker. Do not inherit
        # its SIGTERM handler, which owns Tor and the other profile servers.
        signal.signal(signal.SIGTERM, signal.SIG_DFL)

    validate_onion_addr(local_onion_address)
    local_profile_id = OnionPublicKeyProfile.from_onion_address(local_onion_address)

    # ┌───────────────┐
    # │ Launch Server │
    # └───────────────┘
    app          = RelayFlask(__name__)
    pub_key_dict = dict()  # type: PubKeyDict

    @app.route('/')
    def index() -> str:
        """Return the URL token public key to contacts that know the .onion address."""
        return url_token_public_key.x448_public_key.public_bytes_raw().hex()

    @app.route('/contact_request/<string:purp_onion_address>')
    def contact_request(purp_onion_address: str) -> tuple[str, int]:
        """Pass contact request to `c_req_manager`."""
        # Quick validation to limit what gets queued
        if (len(purp_onion_address) != FieldLength.ONION_ADDRESS
                or any(c not in OnionAddress.CHARSET for c in purp_onion_address)):
            return '', 400
        try:
            queues.from_srv_to_crm_contact_request_addresses.put_nowait(
                RelayProfileContactRequest(local_onion_address, purp_onion_address))
        except Full:
            return '', 400
        return 'OK', 200

    @app.route('/<purp_url_token>/files/<delete_token>')
    def file_get(purp_url_token: str, delete_token: str) -> 'Response | str':
        """Authenticate the contact, confirm its previous file, and serve the next."""
        result = load_file_from_server_buffer_file(StrURLToken(purp_url_token),
                                                   queues,
                                                   pub_key_dict,
                                                   buffer_key,
                                                   local_profile_id,
                                                   profile_token_receiver,
                                                   delete_token=delete_token)
        _record_contact_circuit_activity(queues,
                                         local_onion_address,
                                         pub_key_dict,
                                         purp_url_token)
        return result

    @app.route('/<purp_url_token>/messages/<delete_token>')
    def message_get(purp_url_token: str, delete_token: str) -> 'Response | str':
        """Authenticate the contact, confirm its previous batch, and serve the next."""
        result = load_messages_from_server_buffer_file(StrURLToken(purp_url_token),
                                                       queues,
                                                       pub_key_dict,
                                                       buffer_key,
                                                       local_profile_id,
                                                       profile_token_receiver,
                                                       delete_token=delete_token)
        _record_contact_circuit_activity(queues,
                                         local_onion_address,
                                         pub_key_dict,
                                         purp_url_token)
        return result

    @app.route('/<purp_url_token>/migration_responses/<delete_token>')
    def migration_response_get(purp_url_token: str, delete_token: str) -> 'Response | str':
        """Confirm and serve only migration records while confirmation is pending."""
        return load_messages_from_server_buffer_file(StrURLToken(purp_url_token),
                                                     queues,
                                                     pub_key_dict,
                                                     buffer_key,
                                                     local_profile_id,
                                                     profile_token_receiver,
                                                     migration_only = True,
                                                     delete_token   = delete_token)

    @app.route('/<purp_url_token>/group_member_list/<group_id>')
    def group_member_list_get(purp_url_token: str, group_id: str) -> 'Response | tuple[str, int]':
        """Validate the URL token and return cached local members for one common group."""
        result = load_group_member_list(StrURLToken(purp_url_token),
                                        group_id,
                                        queues,
                                        pub_key_dict,
                                        buffer_key,
                                        local_profile_id,
                                        profile_token_receiver)

        _record_contact_circuit_activity(queues,
                                         local_onion_address,
                                         pub_key_dict,
                                         purp_url_token)
        return result

    # --------------------------------------------------------------------------

    def hide_flask_banner(debug: bool, app_import_path: O[str]) -> None:
        """Silence Flask's startup banner."""
        _ = debug, app_import_path
        return None

    flask.cli.show_server_banner = hide_flask_banner

    log = logging.getLogger('werkzeug')
    log.setLevel(logging.ERROR)

    if unit_testing:
        return app
    else:  # pragma: no cover
        app.run(host='127.0.0.1', port=flask_port, use_reloader=False)
        return None


def _record_contact_circuit_activity(queues              : 'RelayQueue',
                                     local_onion_address : str,
                                     pub_key_dict        : 'PubKeyDict',
                                     url_token           : str,
                                     ) -> None:
    """Tell the local Tor observer which contact just used a profile service.

    The HTTP request does not expose Tor's circuit id, so the circuit monitor
    correlates this event with the newest joined service circuit for the same
    local Onion Service. This deliberately remains a replaceable prototype
    boundary until the ingress proxy can export Tor circuit ids directly.
    """
    contact = pub_key_dict.get(url_token)
    if contact is None:
        return
    try:
        queues.from_srv_to_onion_contact_activity.put_nowait((local_onion_address, contact.onion_address))
    except Full:
        # Circuit attribution is display-only; never delay an authenticated request.
        pass
