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

from src.common.statics import DatagramHeader, FieldLength, QueueSignal

if TYPE_CHECKING:
    from src.common.crypto.keys.keys_asymmetric_onion_service import OnionPublicKeyContact
    from src.common.entities.group_id import GroupID
    from src.common.queues import RelayQueue


PUBLIC_KEY_ROTATION_INSTRUCTION = (
    'Your contact has rotated the encryption keys. You need to start new key exchange from Contact details on '
    'Transmitter Program.'
)

ONION_SERVICE_LAUNCHING  = 'Setup  75% - Launching Onion Service...'
ONION_SERVICES_LAUNCHING = 'Setup  75% - Launching Onion Services...'
ONION_SERVICE_RUNNING    = 'Setup 100% - Onion Service is now running.'
ONION_SERVICES_RUNNING   = 'Setup 100% - Onion Services are now running.'


def onion_service_setup_status(percent: int, service_count: int) -> str:
    """Return a singular or plural Onion Service setup status."""
    multiple = service_count > 1
    if percent == 75:
        return ONION_SERVICES_LAUNCHING if multiple else ONION_SERVICE_LAUNCHING
    if percent == 100:
        return ONION_SERVICES_RUNNING if multiple else ONION_SERVICE_RUNNING
    raise ValueError(f'Unsupported Onion Service setup percentage: {percent}')


def _profile_log_prefix(profile_address: str) -> str:
    """Use a short local account address to identify the profile in the shared log."""
    return (f'for U:{profile_address[:FieldLength.ONION_ADDRESS_TRUNC]} '
            if profile_address else '')


def public_key_rotation_accepted_instruction(onion_address: str) -> str:
    """Return Relay GUI instruction shown after contact accepts a key rotation."""
    address = onion_address[:FieldLength.ONION_ADDRESS_TRUNC]
    return (f"{address} has accepted key rotation request. Their public key will appear below when it's your turn "
            f'to type it.')


def queue_relay_gui_log(queues  : 'RelayQueue',
                        message : str,
                        ts      : O[datetime] = None
                        ) -> None:
    """Queue a Relay event for the GUI log tab."""
    queues.relay_gui_log_messages.put((ts or datetime.now(), str(message)))


def queue_relay_gui_status(queues  : 'RelayQueue',
                           message : str,
                           ts      : O[datetime] = None
                           ) -> None:
    """Queue a Relay status-setting event for the GUI."""
    timestamp = ts or datetime.now()
    queues.relay_gui_status_messages.put((timestamp, str(message)))
    queue_relay_gui_log(queues, message, timestamp)


def queue_relay_gui_tor_status(queues  : 'RelayQueue',
                               message : str,
                               ts      : O[datetime] = None
                               ) -> None:
    """Queue a Tor setup/status event for the GUI."""
    timestamp = ts or datetime.now()
    queues.relay_gui_tor_status.put((timestamp, str(message)))
    queue_relay_gui_log(queues, message, timestamp)


def queue_relay_gui_address(queues            : 'RelayQueue',
                            onion_address     : str,
                            confirmation_code : str
                            ) -> None:
    """Queue the published TFC address for the GUI."""
    queues.relay_gui_address.put((str(onion_address), str(confirmation_code)))


def queue_relay_gui_profiles(queues   : 'RelayQueue',
                             profiles : tuple[tuple[str, str, bool], ...],
                             ) -> None:
    """Queue one atomic Relay-safe profile projection for the GUI."""
    queues.relay_gui_profiles.put(tuple((str(address), str(code), bool(online))
                                        for address, code, online in profiles))


def queue_relay_gui_profile_status(queues  : 'RelayQueue',
                                   address : str,
                                   online  : bool,
                                   message : str,
                                   ts      : O[datetime] = None,
                                   ) -> None:
    """Queue an explicitly attributed Relay profile status observation."""
    queues.relay_gui_profile_statuses.put((ts or datetime.now(), str(address), bool(online), str(message)))


def queue_relay_gui_confirmation_code_consumed(queues : 'RelayQueue',
                                               ts     : O[datetime] = None
                                               ) -> None:
    """Queue an event that hides the Relay confirmation code."""
    queues.relay_gui_confirmation_code_consumed.put(ts or datetime.now())


def queue_relay_gui_setup_completed(queues : 'RelayQueue',
                                    ts     : O[datetime] = None,
                                    ) -> None:
    """Reveal setup confirmation only after the ordered setup batch marker."""
    queues.relay_gui_setup_completed.put(ts or datetime.now())


def queue_relay_gui_contact_request(queues          : 'RelayQueue',
                                    profile_address : str,
                                    onion_address   : str,
                                    ts              : O[datetime] = None,
                                    ) -> None:
    """Queue a contact request for the GUI."""
    timestamp = ts or datetime.now()
    queues.relay_gui_contact_requests.put((timestamp, str(profile_address), str(onion_address), ''))
    queue_relay_gui_log(queues,
                        (f'New contact request {_profile_log_prefix(profile_address)}'
                         f'from {onion_address[:FieldLength.ONION_ADDRESS_TRUNC]}'),
                        timestamp)


def queue_relay_gui_contact_card(queues               : 'RelayQueue',
                                 profile_address      : str,
                                 sender_onion_address : str,
                                 shared_onion_address : str,
                                 ts                   : O[datetime] = None,
                                 ) -> None:
    """Queue a Relay-visible shared-contact-card notice for the GUI."""
    timestamp = ts or datetime.now()
    sender    = str(sender_onion_address)
    shared    = str(shared_onion_address)

    queues.relay_gui_contact_requests.put((timestamp, str(profile_address), sender, shared))
    queue_relay_gui_log(
        queues,
        (f'{_profile_log_prefix(profile_address)}'
         f'{sender[:FieldLength.ONION_ADDRESS_TRUNC]} shared contact '
         f'{shared[:FieldLength.ONION_ADDRESS_TRUNC]}'),
        timestamp,
    )


def queue_relay_gui_partial_tfc_address(queues          : 'RelayQueue',
                                        profile_address : str,
                                        partial_address : str,
                                        ts              : O[datetime] = None,
                                        ) -> None:
    """Queue partial TFC address input for GUI feedback."""
    timestamp = ts or datetime.now()
    queues.relay_gui_partial_tfc_addresses.put((timestamp, str(partial_address), str(profile_address)))


def queue_relay_gui_public_key(queues          : 'RelayQueue',
                               profile_address : str,
                               onion_address   : str,
                               public_key      : str,
                               ts              : O[datetime] = None,
                               key_label       : str         = 'public key',
                               instruction     : str         = '',
                               ) -> None:
    """Queue a received public key for the GUI."""
    timestamp = ts or datetime.now()
    queues.relay_gui_public_keys.put((timestamp, str(onion_address), str(public_key),
                                      str(instruction), str(profile_address)))
    queue_relay_gui_log(queues,
                        f'Received {key_label} {_profile_log_prefix(profile_address)}from {onion_address[:5]}',
                        timestamp)


def queue_relay_gui_deleted_public_key(queues          : 'RelayQueue',
                                       profile_address : str,
                                       onion_address   : str,
                                       ts              : O[datetime] = None,
                                       key_label       : str         = 'public key',
                                       ) -> None:
    """Queue a completed public-key deletion for GUI cleanup."""
    timestamp = ts or datetime.now()
    queues.relay_gui_deleted_public_keys.put((timestamp, str(onion_address), str(profile_address)))
    queue_relay_gui_log(queues,
                        (f'Deleted cached {key_label} {_profile_log_prefix(profile_address)}'
                         f'for contact {onion_address[:5]}'),
                        timestamp)


def queue_relay_gui_fingerprints(queues              : 'RelayQueue',
                                 user_fingerprint    : bytes,
                                 contact_fingerprint : bytes,
                                 ts                  : O[datetime] = None
                                 ) -> None:
    """Queue exported fingerprints for Relay GUI printing."""
    timestamp = ts or datetime.now()
    queues.relay_gui_fingerprints.put((timestamp,
                                       bytes(user_fingerprint),
                                       bytes(contact_fingerprint)))
    queue_relay_gui_log(queues, 'Exported fingerprint pair', timestamp)


def queue_relay_gui_group_event(queues          : 'RelayQueue',
                                profile_address : str,
                                header          : DatagramHeader,
                                group_id        : 'GroupID',
                                actor           : str,
                                members         : list['OnionPublicKeyContact'],
                                ts              : O[datetime] = None,
                                ) -> None:
    """Queue one local or contact-originated group-structure update for the GUI."""
    timestamp = ts or datetime.now()
    queues.relay_gui_group_events.put((timestamp,
                                       header,
                                       group_id.hr_value,
                                       str(actor),
                                       tuple(member.onion_address for member in members),
                                       str(profile_address)))


def queue_relay_gui_group_refresh_event(queues          : 'RelayQueue',
                                        profile_address : str,
                                        group_id        : str,
                                        address         : str,
                                        ts              : O[datetime] = None,
                                        ) -> None:
    """Queue one completed group-member-list refresh attempt for GUI progress."""
    timestamp = ts or datetime.now()
    queues.relay_gui_group_refresh_events.put((timestamp, str(group_id), str(address), str(profile_address)))


def queue_relay_gui_contact_update(queues          : 'RelayQueue',
                                   profile_address : str,
                                   command         : QueueSignal,
                                   onion_address   : str,
                                   ) -> None:
    """Queue a Relay contact-list update for group-node coloring."""
    queues.relay_gui_contact_updates.put((command, str(onion_address), str(profile_address)))
