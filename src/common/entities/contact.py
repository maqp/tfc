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

from src.backend.transmitter.key_exchanges.key_trust_level import GROUP_ELIGIBLE_KEX_STATUSES, PSK_KEX_STATUSES
from src.common.crypto.keys.keys_asymmetric_onion_service import OnionPublicKeyProfile
from src.common.entities.confirm_code import ConfirmationCodeMigration
from src.common.exceptions import ValidationError
from src.common.statics import CompoundFieldLength, CryptoVarLength, FileReceptionMode, KexStatus, KexType
from src.common.types_custom import (
    BoolContactIsBlocked,
    BoolRespectSelfDestructMsg,
    BoolRespectMsgDelReq,
    BoolRespectWhisperMsg,
    BoolShowMessagePreview,
    IntSelfDestructMsgTimer,
    IntOrderNo,
    IntOrderNoPinned,
)
from src.common.utils.encoding import bool_to_bytes, int_to_bytes, str_to_padded_bytes
from src.common.utils.validators import validate_bytes

if TYPE_CHECKING:
    from src.common.crypto.fingerprint import FingerprintContact, FingerprintUser
    from src.common.crypto.keys.keys_asymmetric_hybrid_x448 import X448PrivKey
    from src.common.crypto.keys.keys_asymmetric_onion_service import OnionPublicKeyContact
    from src.common.entities.nick import Nick
    from src.common.types_custom import BoolLogMessages, BoolShowNotifications


class Contact:
    """\
    Contact object contains contact data not related to key management
    and hash ratchet state:

      onion_pub_key: The public key of the contact's v3 Tor
                     Onion Service. The Relay Program on user's Networked
                     Computer uses this public key to anonymously
                     discover the Onion Service and to authenticate the
                     end-to-end encryption used between Relay Computers.
                     Since Relay Program might run on an amnesic distro
                     like Tails, the Transmitter and Receiver Programs
                     handle long-term storage of the contact's Onion
                     Service public key.

               nick: As per Zooko's triangle and Stiegler's Petname
                     Systems, .onion names (i.e., TFC addresses) cannot
                     be global, secure and memorable at the same time*.
                     To deal with hard to remember addresses, in TFC
                     contacts (and groups) are managed mostly with
                     nicknames assigned by the user. The nickname must
                     be unique among both contacts and groups so that
                     single command `/msg <selection>` can select a
                     specific contact or group. Some nicknames are
                     reserved so that messages from contacts cannot be
                     confused with system messages of Receiver Program.
                     Nicknames also have a length limit of 254 chars.

    * https://gitlab.torproject.org/legacy/trac/-/wikis/doc/HiddenServiceNames#why-are-onion-names-created-that-way

    TFC stores the 32-byte fingerprints of the hybrid ML-KEM-1024/X448
    key exchange in the contact database. These values allow the user to
    verify at any time no MITM attack took place during the key
    exchange. When PSKs are used, a null-byte string is used as a
    placeholder value.

     tx_fingerprint: The user's fingerprint. This fingerprint is derived
                     from the user's public key which means it's
                     automatically authentic. During verification over
                     an authenticated channel, the user reads this value
                     to the contact out loud.

     rx_fingerprint: The purported fingerprint for the contact. This
                     fingerprint depends on the public key received from
                     the insecure network and therefore, it shouldn't be
                     trusted implicitly. During verification over an
                     authenticated channel, the contact reads their
                     `tx_fingerprint` to the user out loud, and the user
                     then compares it to this purported value.

         kex_status: This byte remembers the key exchange status of the
                     contact.

           kex_type: This byte records hybrid exchange or the selected PSK
                     delivery medium.

    TFC stores the contact-specific settings to the contact database:

       log_messages: This setting defines whether the Receiver Program
                     on Destination Computer writes the assembly packets
                     of a successfully received message into a log file.
                     When logging is enabled, Transmitter Program will
                     also log assembly packets of sent messages to its
                     log file.

     file_reception: Controls whether Receiver accepts files automatically,
                     asks for approval, or rejects them automatically.

      notifications: This setting defines whether, in situations where
                     some other window is active, the Receiver Program
                     displays a notification about the contact sending
                     a new message to their window. The setting has no
                     effect on user's Transmitter Program.

    show_message_preview: Allow message preview popups for this contact.

    respect_whisper_msg / respect_self_destruct_msg / respect_msg_del_req:
                     Honor this sender's no-log, expiry, and deletion requests
                     across direct messages and groups.

    self_destruct_msg_timer: Store the self-destruct timer in seconds.
                            Zero disables message self-destruction.

    order_no / order_no_pinned: Store independent normal and pinned positions
                               within the owning profile's contact list.

    tfc_private_key: This value is an ephemerally stored private key
                     for situations where the user interrupts the key
                     exchange. The purpose of the value is to prevent
                     the user from generating different hybrid public keys
                     when re-selecting the contact to continue the key
                     exchange. Note that once a shared key is derived
                     from this private key (and contact's public key),
                     it is discarded. New private key will thus be
                     generated if the users decide to exchange new keys
                     with each other.

    Keep the owning profile unchanged while migration is pending. Store
    the destination and both confirmation stages in the encrypted contact
    record, then clear the pending state when ownership is promoted.

    Retain the previous contact address after Receiver confirms its replacement.
    Clear that address only after the replacement reaches Relay and its delivery
    code is confirmed. The retained address identifies the pending Relay stage.
    """

    def __init__(self,
                 onion_pub_key             : 'OnionPublicKeyContact',
                 nick                      : 'Nick',
                 tx_fingerprint            : 'FingerprintUser',
                 rx_fingerprint            : 'FingerprintContact',
                 kex_status                : KexStatus,
                 log_messages              : 'BoolLogMessages',
                 file_reception            : FileReceptionMode,
                 notifications             : 'BoolShowNotifications',
                 profile_pub_key           : OnionPublicKeyProfile,
                 self_destruct_msg_timer   : IntSelfDestructMsgTimer    = IntSelfDestructMsgTimer(0),
                 order_no                  : IntOrderNo                 = IntOrderNo(0),
                 order_no_pinned           : IntOrderNoPinned           = IntOrderNoPinned(0),
                 is_blocked                : BoolContactIsBlocked       = BoolContactIsBlocked(False),
                 *,
                 show_message_preview      : BoolShowMessagePreview     = BoolShowMessagePreview(False),
                 respect_whisper_msg       : BoolRespectWhisperMsg      = BoolRespectWhisperMsg(True),
                 respect_self_destruct_msg : BoolRespectSelfDestructMsg = BoolRespectSelfDestructMsg(True),
                 respect_msg_del_req       : BoolRespectMsgDelReq       = BoolRespectMsgDelReq(True),
                 kex_type                  : KexType                    = KexType.HYBRID,
                 ) -> None:
        """Create a new Contact object.

        `self.short_address` is the truncated version of the Onion
        address used to identify the contact in printed messages.
        """
        self.__onion_pub_key           = onion_pub_key
        self.nick                      = nick
        self.tx_fingerprint            = tx_fingerprint
        self.rx_fingerprint            = rx_fingerprint
        self.kex_status                = kex_status
        self.kex_type                  = kex_type
        self.log_messages              = log_messages
        self.file_reception            = file_reception
        self.notifications             = notifications
        self.is_blocked                = is_blocked
        self.show_message_preview      = show_message_preview
        self.respect_whisper_msg       = respect_whisper_msg
        self.respect_self_destruct_msg = respect_self_destruct_msg
        self.respect_msg_del_req       = respect_msg_del_req
        self.self_destruct_msg_timer   = self_destruct_msg_timer
        self.order_no                  = order_no
        self.order_no_pinned           = order_no_pinned

        if not isinstance(kex_type, KexType):
            raise ValidationError('Contact had an invalid key-exchange type.')

        for field_name, value in (('order', order_no), ('pinned order', order_no_pinned)):
            if not isinstance(value, int) or isinstance(value, bool) or value < 0:
                raise ValidationError(f'Contact {field_name} must be a non-negative integer.')

        if not isinstance(profile_pub_key, OnionPublicKeyProfile):
            raise ValidationError('Contact owner had an invalid profile public key.')
        self.__cached_x448_private_key = None  # type: O[X448PrivKey]
        self.__profile_pub_key         = profile_pub_key

        self.__onion_pub_key_migration = None  # type: O[OnionPublicKeyContact]

        self.__profile_pub_key_migration   : O[OnionPublicKeyProfile]     = None
        self.__migration_confirmation_code : O[ConfirmationCodeMigration] = None
        self.__receiver_migration_code     : O[ConfirmationCodeMigration] = None

    def __eq__(self, other: object) -> bool:
        """Return True if two contact objects are equal."""
        if not isinstance(other, Contact):
            return False
        return (self.onion_pub_key == other.onion_pub_key
                and self.profile_pub_key == other.profile_pub_key)

    @property
    def onion_address(self) -> str:
        """Return the onion address of the contact."""
        return self.__onion_pub_key.onion_address

    @property
    def short_address(self) -> str:
        """Return the short address of the contact."""
        return self.__onion_pub_key.short_address

    @property
    def onion_pub_key(self) -> 'OnionPublicKeyContact':
        """Return onion public key."""
        return self.__onion_pub_key

    @property
    def onion_pub_key_migration(self) -> O['OnionPublicKeyContact']:
        """Return the previous address retained until Relay delivery is confirmed."""
        return self.__onion_pub_key_migration

    def retain_previous_address(self, onion_pub_key: 'OnionPublicKeyContact') -> None:
        """Retain the old routing identity while the installed address awaits Relay."""
        if onion_pub_key == self.__onion_pub_key:
            raise ValidationError('Previous address must differ from the installed address.')
        self.__onion_pub_key_migration = onion_pub_key

    def confirm_address_change(self) -> None:
        """Clear the retained address after confirming Relay delivery."""
        self.__onion_pub_key_migration = None

    def change_address(self, onion_pub_key: 'OnionPublicKeyContact') -> None:
        """Replace the routing address while retaining contact preferences and trust."""
        self.__onion_pub_key = onion_pub_key

    @property
    def profile_pub_key(self) -> OnionPublicKeyProfile:
        """Return the local profile that owns this contact."""
        return self.__profile_pub_key

    @property
    def profile_pub_key_migration(self) -> O[OnionPublicKeyProfile]:
        """Return the destination profile while migration is pending."""
        return self.__profile_pub_key_migration

    @property
    def migration_confirmation_code(self) -> O[ConfirmationCodeMigration]:
        """Return the Relay confirmation code for this pending migration."""
        return self.__migration_confirmation_code

    @property
    def receiver_migration_code(self) -> O[ConfirmationCodeMigration]:
        """Return the Receiver confirmation code once its stage has started."""
        return self.__receiver_migration_code

    def set_migration(self,
                       profile_pub_key   : O[OnionPublicKeyProfile],
                       confirmation_code : O[ConfirmationCodeMigration],
                       receiver_code     : O[ConfirmationCodeMigration] = None,
                       ) -> None:
        """Set or clear the destination profile and its known confirmation stages."""
        for code in (confirmation_code, receiver_code):
            if code is not None and not isinstance(code, ConfirmationCodeMigration):
                raise ValidationError('Migration had an invalid confirmation code.')
        if profile_pub_key is None:
            if confirmation_code is not None or receiver_code is not None:
                raise ValidationError('Migration code required a destination profile.')
        else:
            if not isinstance(profile_pub_key, OnionPublicKeyProfile):
                raise ValidationError('Migration destination had an invalid profile public key.')
            if profile_pub_key == self.__profile_pub_key:
                raise ValidationError('Migration required a different destination profile.')
            if confirmation_code is None and receiver_code is None:
                raise ValidationError('Migration required a confirmation code.')
            if confirmation_code is not None and confirmation_code == receiver_code:
                raise ValidationError('Relay and Receiver must use different migration codes for this contact.')

        self.__profile_pub_key_migration   = profile_pub_key
        self.__migration_confirmation_code = confirmation_code
        self.__receiver_migration_code     = receiver_code

    def complete_migration(self) -> None:
        """Promote the pending profile and clear its migration state."""
        if self.__profile_pub_key_migration is None:
            raise ValidationError('Contact had no pending migration.')
        self.__profile_pub_key             = self.__profile_pub_key_migration
        self.__profile_pub_key_migration   = None
        self.__migration_confirmation_code = None
        self.__receiver_migration_code     = None

    @property
    def cached_x448_private_key(self) -> O['X448PrivKey']:
        """Return the cached x448 private key, if one exists."""
        return self.__cached_x448_private_key

    @cached_x448_private_key.setter
    def cached_x448_private_key(self, private_key: O['X448PrivKey']) -> None:
        """Cache or clear the x448 private key."""
        self.__cached_x448_private_key = private_key

    def serialize(self) -> bytes:
        """Return contact data as a constant length byte string.

        This function serializes the contact's data into a byte string
        that has the exact length of
              56         The v3 Onion Service address, encoded with UTF-8
            + 2*32       The two 32-byte fingerprints
            + 2          The key exchange status and type
            + 8*1        The eight per-contact settings
            + 1024       The PKCS #7 padded, UTF-32 encoded nickname
            + 2*8        The normal and pinned contact positions
            + 8          The self-destruct timer in seconds
            = 1178 bytes

        The length is guaranteed regardless of nickname.

        The purpose of the constant length serialization is to hide any
        metadata about the contact the ciphertext length of the contact
        database would reveal.
        """
        serialized = (self.__onion_pub_key.serialize()
                      + self.tx_fingerprint.to_bytes()
                      + self.rx_fingerprint.to_bytes()
                      + self.kex_status
                      + self.kex_type
                      + bool_to_bytes(self.log_messages)
                      + self.file_reception.to_byte()
                      + bool_to_bytes(self.notifications)
                      + bool_to_bytes(self.is_blocked)
                      + bool_to_bytes(self.show_message_preview)
                      + str_to_padded_bytes(str(self.nick))
                      + int_to_bytes(self.order_no)
                      + int_to_bytes(self.order_no_pinned)
                      + int_to_bytes(self.self_destruct_msg_timer)
                      + bool_to_bytes(self.respect_whisper_msg)
                      + bool_to_bytes(self.respect_self_destruct_msg)
                      + bool_to_bytes(self.respect_msg_del_req))

        validate_bytes(serialized, is_length=CompoundFieldLength.CONTACT)
        return serialized

    def serialize_profiled(self) -> bytes:
        """\
        Serialize ownership, contact fields, and fixed-size migration state.

        A saved Receiver code makes the Relay code a reservation. Record both
        changes in the same contact write so a restart resumes at Receiver
        while this contact still owns its Relay code's 12-bit value.
        """
        migration_profile = bytes(CryptoVarLength.ONION_SERVICE_PUBLIC_KEY)
        if self.__profile_pub_key_migration is not None:
            migration_profile = self.__profile_pub_key_migration.public_bytes_raw

        relay_code    = self.__migration_confirmation_code
        receiver_code = self.__receiver_migration_code
        if self.__profile_pub_key_migration is not None and relay_code is None and receiver_code is None:
            raise ValidationError('Pending migration had no confirmation code.')

        relay_bytes    = relay_code.raw_bytes if relay_code is not None else ConfirmationCodeMigration.ABSENT
        receiver_bytes = receiver_code.raw_bytes if receiver_code is not None else ConfirmationCodeMigration.ABSENT
        if relay_code is not None and receiver_code is not None:
            relay_bytes = relay_code.reserved_bytes()

        previous_address = bytes(CryptoVarLength.ONION_SERVICE_PUBLIC_KEY)
        if self.__onion_pub_key_migration is not None:
            previous_address = self.__onion_pub_key_migration.public_bytes_raw

        serialized = (self.__profile_pub_key.serialize() + self.serialize()
                      + migration_profile + relay_bytes + receiver_bytes + previous_address)
        validate_bytes(serialized, is_length=CompoundFieldLength.PROFILE_CONTACT)
        return serialized

    def uses_psk(self) -> bool:
        """\
        Return True if the user and the contact are using pre-shared
        keys (PSKs), else False.

        When the user sets up pre-shared keys with the contact, the key
        exchange status is one of the PSK-specific authentication
        states. That fact can be used to determine whether the keys with
        contact were pre-shared.
        """
        return self.kex_status in PSK_KEX_STATUSES

    @property
    def can_be_group_member(self) -> bool:
        """Return True when the contact's key-exchange status allows group membership."""
        return self.kex_status in GROUP_ELIGIBLE_KEX_STATUSES
