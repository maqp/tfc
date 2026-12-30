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

import enum
import hashlib
import os

from enum import Enum, IntEnum, IntFlag, StrEnum

from src.common.types_custom import IntSelfDestructMsgTimer


@enum.unique
class ProgramLiterals(StrEnum):
    """Program literals"""
    NAME       = 'TFC'
    FULL_NAME  = 'Tinfoil Chat'
    VERSION    = '3.27.01'
    AUTHOR     = 'Markus Ottela'
    START_YEAR = '2013'


@enum.unique
class ASCIIArt(StrEnum):
    """ASCII art."""
    LOGO = """\
        ****                     ****        
     ********                   ********     
    ***********               ***********    
  **************             **************  
 ****************           **************** 
 ******************       ****************** 
********************     ********************
*******                               *******
*******                               *******
*********************   *********************
 ********************   ******************** 
 ********************   ******************** 
  *******************   *******************  
    *****************   *****************    
     ****************   ****************     
        *************   *************        
           **********   **********           
               ******   ******               
"""


# ┌───────────────────────────────────────────────────────────────────────────┐
# │                          Low Level Packet Headers                         │
# └───────────────────────────────────────────────────────────────────────────┘

@enum.unique
class Origin(bytes, Enum):
    """Origin headers

    This one-byte header tells the Relay and Receiver Programs whether the
    address included in the packet is the source or the destination of the
    transmission. The user origin header is used when the Relay Program
    forwards the message packets from user's Source Computer to user's
    Destination Computer. The contact origin header is used when the program
    forwards packets that are loaded from servers of contacts to the user's
    Destination Computer.

    On Destination Computer, the Receiver Program uses the origin header to
    determine which unidirectional keys it should load to decrypt the
    datagram payload.
    """
    USER    = b'o'
    CONTACT = b'i'


@enum.unique
class DatagramHeader(bytes, Enum):
    """Datagram headers

    These headers are prepended to datagrams that are transmitted over
    serial or over the network. They tell the receiving device what type of
    datagram is in question.

    Datagrams with local key header contain the encrypted local key, used to
    encrypt commands and data transferred between local Source and
    Destination computers. Packets with the header are only accepted by the
    Relay Program when they originate from the user's Source Computer. Even
    if the Networked Computer is compromised and the local key datagram is
    injected to the Destination Computer, the injected key could not be
    accepted by the user as they don't know the decryption key for it. The
    worst case scenario is a DoS attack where the Receiver Program receives
    new local keys continuously. Such an attack would, however, reveal the
    user they are under a sophisticated attack, and that their Networked
    Computer has been compromised.

    Datagrams with Public key header contain TCB-level public keys that
    originate from the sender's Source Computer, and are displayed by the
    recipient's Networked Computer, from where they are manually typed to
    recipient's Destination Computer.

    Message and command type datagrams tell the Receiver Program whether to
    parse the trailing fields that determine which XChaCha20-Poly1305
    decryption keys it should load. Contacts can of course try to alter
    their datagrams to contain a COMMAND_DATAGRAM_HEADER header, but Relay
    Program will by design drop them. Even if a compromised Networked
    Computer injects such a datagram to Destination Computer, the Receiver
    Program will drop the datagram when the MAC verification of the
    encrypted hash ratchet counter value fails.

    File type datagram contains an encrypted file that the Receiver Program
    caches until its decryption key arrives from the sender inside a
    special, automated key delivery message.

    Unencrypted type datagrams contain commands intended for the Relay
    Program. These commands are in some cases preceded by an encrypted
    version of the command, that the Relay Program forwards to Receiver
    Program on Destination Computer. The unencrypted Relay commands are
    disabled during traffic masking to hide the quantity and schedule of
    communication even from the Networked Computer (in case it's compromised
    and monitoring the user). The fact these commands are unencrypted, do
    not cause security issues. This is because if an adversary can compromise
    the Networked Computer to the point it can issue commands to the Relay
    Program, they could DoS the Relay Program, and thus TFC, anyway.

    Group management datagrams are are automatic messages that the
    Transmitter Program recommends the user to send when they make changes
    to the member list of a group, or when they add or remove groups. These
    messages are displayed by the Relay Program.

    Traffic masking header is for noise data the server sends whenever
    it has no real data to send to someone requesting data. The client
    ignores these packets. This hides when communication takes place from
    all adversaries except those that compromise the Networked Computer of
    the user to see what the server is actually doing. Note that this is
    completely separate from the user-controlled traffic masking that
    makes the Transmitter Program output noise messages to selected window.

    Response padding marks the optional final, variable-length record in a
    Relay-to-Relay message response. It exists only to break the otherwise
    fixed Base85 message-record length and is never forwarded to Receiver.
    """
    # Receiver Program
    LOCAL_KEY          = b'K'
    COMMAND            = b'C'
    PASSTHROUGH_FILE   = b'P'
    MESSAGE            = b'M'
    FILE               = b'F'
    CONTACT_STATUS     = b'S'
    PROFILE_STATUS     = b'O'
    WHOIS_GROUP_MEMBER = b'W'
    WHOIS_GROUP_ID     = b'H'

    NOTIFY_GROUP_JOIN       = b'j'
    NOTIFY_GROUP_EXIT       = b'e'
    NOTIFY_GROUP_ADD_MEMBER = b'a'
    NOTIFY_GROUP_REM_MEMBER = b'r'

    CLASSIFY_COMMIT        = b'c'
    CLASSIFY_FILE_FRAGMENT = b'f'
    CLASSIFY_FILE_CANCEL   = b'x'

    # Relay Program
    CLASSIFY_FILE_TOKEN = b't'

    DECLASSIFY_FILE    = b'D'
    RELAY_BUFFER_KEY   = b'L'
    HYBRID_PUBLIC_KEY  = b'Y'
    CONTACT_CARD       = b'V'
    MIGRATION_REQUEST  = b'A'
    MIGRATION_RESPONSE = b'B'
    RELAY_COMMAND      = b'U'

    # Group management
    GROUP_INVITE     = b'I'
    GROUP_JOIN       = b'J'
    GROUP_ADD_MEMBER = b'N'
    GROUP_REM_MEMBER = b'R'
    GROUP_EXIT_GROUP = b'X'
    GROUP_STRUCTURE  = b'G'

    # Traffic masking
    TRAFFIC_MASKING  = b'T'
    RESPONSE_PADDING = b'Z'


@enum.unique
class AsmPacket(bytes, Enum):
    """Assembly packet headers

    These one-byte assembly packet headers are not part of the padded
    message parsed from assembly packets. They are however the very first
    plaintext byte, prepended to every padded assembly packet that is
    delivered to the recipient/local Destination Computer. The header
    delivers the information about if and when to assemble the packet,
    as well as when to drop any previously collected assembly packets.
    """
    M_S_HEADER = b'a'  #                   single-packet message
    M_L_HEADER = b'b'  # First    packet of multi-packet message
    M_A_HEADER = b'c'  # Appended packet of multi-packet message
    M_E_HEADER = b'd'  # Last     packet of multi-packet message
    M_C_HEADER = b'e'  # Canceled           multi-packet message
    P_N_HEADER = b'f'  # Noise message packet

    F_S_HEADER = b'A'  #                   single-packet file
    F_L_HEADER = b'B'  # First    packet of multi-packet file
    F_A_HEADER = b'C'  # Appended packet of multi-packet file
    F_E_HEADER = b'D'  # Last     packet of multi-packet file
    F_C_HEADER = b'E'  # Canceled           multi-packet file

    C_S_HEADER = b'0'  #                   single-packet command
    C_L_HEADER = b'1'  # First    packet of multi-packet command
    C_A_HEADER = b'2'  # Appended packet of multi-packet command
    C_E_HEADER = b'3'  # Last     packet of multi-packet command
    C_C_HEADER = b'4'  # Canceled           multi-packet command (reserved but not in use)
    C_N_HEADER = b'5'  # Noise command packet


@enum.unique
class RelayCommand(bytes, Enum):
    """Unencrypted command headers that control Relay Program.

    These two-byte headers are only used to control the Relay Program on
    Networked Computer. These commands will not be used during traffic
    masking, as they would reveal when TFC is being used. These commands do
    not require encryption, because if an attacker can compromise the
    Networked Computer to the point it could inject commands to Relay
    Program, it could most likely also access any decryption keys used by
    the Relay Program.
    """
    ADD_EXISTING_CONTACT         = b'UA'
    ADD_NEW_CONTACT              = b'UN'
    BLOCK_CONTACT                = b'Ub'
    CHANGE_CONTACT_ACCOUNT       = b'Uc'
    CHECK_ACCOUNT_CHANGE_INPUT   = b'Uv'
    CHECK_ACCOUNT_INPUT          = b'UT'
    CHECK_PUBLIC_KEY_INPUT       = b'UP'
    CLEAR_CIPHERTEXT_CACHE       = b'UZ'
    CLEAR_PACKET_HISTORY         = b'UV'
    CLEAR_PUBLIC_KEY_INPUT       = b'Uk'
    CLOSE_MIGRATION_REQUEST      = b'Uq'
    CLOSE_MIGRATION_RESPONSE     = b'Um'
    DELETE_PUBLIC_KEY            = b'UK'
    EXIT_TFC                     = b'UX'
    EXPORT_FINGERPRINTS          = b'UI'
    GROUP_STRUCTURE              = b'Ug'
    HIDE_MIGRATION_CCODE         = b'Uh'
    MANAGE_CONTACT_REQUESTS      = b'UM'
    ONION_SERVICE_SETUP_PROFILES = b'Up'
    PARTIAL_ACCOUNT_INPUT        = b'UG'
    PARTIAL_PUBLIC_KEY_INPUT     = b'UQ'
    PROFILE_OFFLINE              = b'Uf'
    PROFILE_ONLINE               = b'Un'
    PUBLIC_KEY_EDIT              = b'Ue'
    RELAY_SETUP_COMPLETE         = b'Uz'
    RELAY_SETUP_CONFIRMATION     = b'US'
    REMOVE_CONTACT               = b'UD'
    RESET_SCREEN                 = b'UR'
    SET_ACCENT_COLOR             = b'Ua'
    SET_AUTOREPLAY_TIMES         = b'UY'
    SET_BAUDRATE                 = b'UB'
    SET_DEAD_INTERFACE_DELAY     = b'U0'
    SET_DEAD_INTERFACE_THRESHOLD = b'U1'
    SET_ERROR_CORRECTION         = b'UE'
    SET_REQUIRE_RESENDS          = b'UH'
    SET_RUNTIME_SETTINGS         = b'UJ'
    WIPE_SYSTEM                  = b'UW'


@enum.unique
class RxCommand(bytes, Enum):
    """Encrypted command headers that control Receiver Program.

    These two-byte headers determine the type of command for Receiver
    Program on local Destination Computer. The header is evaluated after the
    Receiver Program has received all assembly packets and assembled the
    command. These headers tell the Receiver Program to which function the
    provided parameters (if any) must be redirected.
    """
    LOCAL_KEY_RDY              = b'LI'
    CLASSIFY_FILE              = b'CI'
    PASSTHROUGH_FILE           = b'PF'
    WIN_SELECT                 = b'WS'
    CLEAR_PACKET_HISTORY       = b'PH'
    CLEAR_SCREEN               = b'SC'
    RESET_SCREEN               = b'SR'
    LOCK_SCREEN                = b'LK'
    EXIT_PROGRAM               = b'EX'
    LOG_DISPLAY                = b'LD'
    LOG_DISPLAY_SINCE          = b'LF'
    LOG_EXPORT                 = b'LE'
    LOG_REMOVE                 = b'LR'
    LOG_SEARCH                 = b'LS'
    CH_MASTER_KEY              = b'MK'
    CH_NICKNAME                = b'NC'
    CH_CONTACT_ACCOUNT         = b'CA'
    CH_ACCOUNT_CLOSE_CCODE     = b'Cc'
    MIGRATE_CONTACT            = b'MC'
    CH_SETTING                 = b'CS'
    CH_LOGGING                 = b'CL'
    CH_FILE_RECV               = b'CF'
    CH_NOTIFY                  = b'CN'
    CH_MSG_PREVIEW             = b'CP'
    CH_RESPECT_WHISPER         = b'CW'
    CH_RESPECT_SELF_DESTRUCT   = b'CE'
    CH_RESPECT_MSG_DEL         = b'CD'
    CH_SELF_DESTRUCT_MSG_TIMER = b'CT'
    BLOCK_CONTACT              = b'CB'
    SET_ACCENT_COLOR           = b'AC'
    SET_PROFILE_ACCOUNT_SCOPE  = b'PA'
    SET_CONTACT_ACCOUNT_SCOPE  = b'TA'
    SET_GROUP_ID_SCOPE         = b'GI'
    PROFILE_SNAPSHOT           = b'PS'
    PROFILE_CREATE             = b'PC'
    PROFILE_RENAME             = b'PN'
    PROFILE_DELETE             = b'PD'
    PROFILE_SELECT             = b'PT'
    SORT_PROFILES              = b'PO'
    SORT_PROFILES_PINNED       = b'PP'
    SORT_CONVERSATIONS         = b'WO'
    SORT_CONVERSATIONS_PINNED  = b'WP'
    GROUP_CREATE               = b'GC'
    GROUP_ADD                  = b'GA'
    GROUP_REMOVE               = b'GR'
    GROUP_DELETE               = b'GD'
    GROUP_RENAME               = b'GN'
    ADD_PENDING_CONTACT        = b'KA'
    KEY_EX_ECDHE               = b'KE'
    KEY_EX_PSK_TX              = b'KT'
    KEY_EX_PSK_RX              = b'KR'
    KEY_EX_PSK_RESET           = b'KP'
    KEY_EX_CONFIRM             = b'KC'
    REMOVE_CONTACT             = b'CR'
    WIPE_SYSTEM                = b'WD'


@enum.unique
class MessageFlags(IntFlag):
    """Flags carried before the ID of each encrypted plaintext message."""
    NORMAL         = 0
    EDIT_MESSAGE   = 1
    WHISPER        = 2
    DELETE_MESSAGE = 4


@enum.unique
class MessageHeader(bytes, Enum):
    """Message headers

    This one-byte header will be prepended to each plaintext message before
    padding and splitting the message. It will be evaluated once the Relay
    Program has received all assembly packets and assembled the message.

    The private and group message headers allow the Receiver Program to
    determine whether the message should be displayed in a private or in a
    group window. This does not allow re-direction of messages to
    unauthorized group windows, because TFC's manually managed group
    configuration is also a whitelist for addresses that are authorized to
    display messages under the group's window.

    The whisper flag requests that the recipient not log the message.
    The recipient chooses whether to honor this request for each sender,
    across both private messages and groups. The sender cannot guarantee
    that the recipient will not retain a message.

    Messages with file key header contain the hash of the file ciphertext
    that was sent to the user earlier. It also contains the symmetric
    decryption key for that file.
    """
    PRIVATE_MESSAGE = b'p'
    GROUP_MESSAGE   = b'g'
    FILE_KEY        = b'k'


@enum.unique
class WinSelectHeader(bytes, Enum):
    """Window Selection header"""
    SYSTEM_MESSAGES = b'win_uid_sys_msg'


@enum.unique
class FileReceptionMode(IntEnum):
    """Policy for files received from a contact."""
    REJECT_AUTOMATICALLY = 0x00
    ACCEPT_MANUALLY      = 0x01
    ACCEPT_AUTOMATICALLY = 0x02

    @property
    def label(self) -> str:
        """Return the file reception choice shown in settings."""
        return {self.REJECT_AUTOMATICALLY : 'Reject automatically',
                self.ACCEPT_MANUALLY      : 'Accept manually',
                self.ACCEPT_AUTOMATICALLY : 'Accept automatically'}[self]

    def to_byte(self) -> bytes:
        """Encode the mode for storage or Receiver delivery."""
        return bytes([self])


@enum.unique
class ContactSettingValueHeader(bytes, Enum):
    """Contact setting controller"""
    ENABLE      = b'es'
    DISABLE     = b'ds'
    ENABLE_ALL  = b'ea'
    DISABLE_ALL = b'da'


@enum.unique
class Separator(bytes, Enum):
    """Separators

    Separator byte is a non-printable byte used to
    separate fields in serialized data structures.
    """
    US_BYTE = b'\x1f'


# ┌───────────────────────────────────────────────────────────────────────────┐
# │                               Key Exchanges                               │
# └───────────────────────────────────────────────────────────────────────────┘

@enum.unique
class KexType(bytes, Enum):
    """Stored key-exchange and PSK delivery choices."""
    HYBRID          = b'\x00'
    PSK_PRINTOUT    = b'\x01'
    PSK_THUMB_DRIVE = b'\x02'


@enum.unique
class KexStatus(bytes, Enum):
    """Key exchange status states"""
    NONE                                          = b'\x00'  # Kex status does not apply (dummy contacts used in DB padding)
    PUB_KEY_PENDING                               = b'\x01'  # Kex status not yet set
    PUB_KEY_POSSIBLY_COMPROMISED                  = b'\xa0'  # Treat keys as possibly compromised
    PUB_KEY_UNVERIFIED_TOFU                       = b'\xa1'  # Treat keys as not yet verified. Also used when verification text/call/video/meeting is done with a stranger.
    PUB_KEY_VERIFIED_OVER_UNENCRYPTED_TEXT        = b'\xa2'  #                       Requires e.g. TelCo routing sys. compromise + MITM
    PUB_KEY_VERIFIED_OVER_TOFU_E2EE_TEXT          = b'\xa3'  # Slight   improvement: Requires e.g. Signal server-side compromise + MITM
    PUB_KEY_VERIFIED_OVER_UNENCRYPTED_CALL        = b'\xa4'  # Slight   improvement: Requires e.g. TelCo routing sys. compromise + MITM                + real time voice      spoofing
    PUB_KEY_VERIFIED_OVER_TOFU_E2EE_CALL          = b'\xa5'  # Slight   improvement: Requires e.g. Signal server-side compromise + MITM                + real time voice      spoofing
    PUB_KEY_VERIFIED_OVER_UNENCRYPTED_CALL_VIDEO  = b'\xa6'  # Slight   improvement: Requires e.g. TelCo routing sys. compromise + MITM                + real time face+voice spoofing
    PUB_KEY_VERIFIED_OVER_AUTH_E2EE_TEXT          = b'\xa7'  # Slight   improvement: Requires e.g.                                 endpoint compromise
    PUB_KEY_VERIFIED_OVER_TOFU_E2EE_CALL_VIDEO    = b'\xa8'  # Slight   improvement: Requires e.g. Signal server-side compromise + MITM                + real time face+voice spoofing
    PUB_KEY_VERIFIED_OVER_AUTH_E2EE_CALL          = b'\xa9'  # Major    improvement: Requires e.g.                                 endpoint compromise + real time voice      spoofing
    PUB_KEY_VERIFIED_OVER_AUTH_E2EE_CALL_VIDEO    = b'\xaa'  # Moderate improvement: Requires e.g.                                 endpoint compromise + real time face+voice spoofing
    PUB_KEY_VERIFIED_DURING_FACE_TO_FACE_MEETING  = b'\xab'  # Major    improvement over previous: MITM requires two successful in-person impersonations (extremely difficult social engineering attack)
    PSK_NO_RX_PSK                                 = b'\xb0'  # PSK Key excahnge not yet complete
    PSK_KEY_EXCHANGED_OVER_NON_SAFE_MEDIUM        = b'\xb1'  # PSK exchanged through e.g. mail-in-USB-stick. Dangerous.
    PSK_KEY_EXCHANGED_OVER_DEAD_DROP              = b'\xb2'  # PSK exchanged using secret drop point agreed at earlier point in time.
    PSK_KEY_EXCHANGED_DURING_FACE_TO_FACE_MEETING = b'\xb3'  # PSK exchanged during face-to-face meeting


# ┌───────────────────────────────────────────────────────────────────────────┐
# │                           High Level Identifiers                          │
# └───────────────────────────────────────────────────────────────────────────┘

@enum.unique
class ProgramName(StrEnum):
    """Program names."""
    TRANSMITTER = 'Transmitter'
    RECEIVER    = 'Receiver'
    RELAY       = 'Relay'


@enum.unique
class ProgramID(StrEnum):
    """Program identifiers."""
    TX = 'tx'
    RX = 'rx'
    RP = 'rp'


@enum.unique
class OSIdentifier(StrEnum):
    """OS identifiers"""
    TAILS = 'NAME="Tails"'


@enum.unique
class DummyID(StrEnum):
    """Dummy identifiers.

    Placeholder addresses for databases need to be valid v3 Onion Addresses.
    """
    DUMMY_CONTACT = 'dummycontactdummycontactdummycontactdummycontactdumhsiid'
    DUMMY_MEMBER  = 'dummymemberdummymemberdummymemberdummymemberdummymedakad'
    DUMMY_NICK    = 'dummy_nick'
    DUMMY_GROUP   = 'dummy_group'


@enum.unique
class WindowType(StrEnum):
    """Window types."""
    SYSTEM_MESSAGES = 'system messages'
    CONTACT         = 'contact'
    GROUP           = 'group'


@enum.unique
class PayloadType(StrEnum):
    """Payload types."""
    COMMAND = 'command'
    FILE    = 'file'
    MESSAGE = 'message'


@enum.unique
class DatagramTypeHR(StrEnum):
    """Human readable datagram types."""
    LOCAL_KEY          = 'Local Key'
    RELAY_BUFFER_KEY   = 'Relay Buffer key'
    COMMAND            = 'Command'
    HYBRID_PUBLIC_KEY  = 'MLKEM1024-X448 key'
    CONTACT_STATUS     = 'Status'
    PROFILE_STATUS     = 'Profile status'
    WHOIS              = 'Whois'
    MESSAGE            = 'Message'
    FILE               = 'File'
    CLASSIFY_FILE      = 'Classify file'
    PASSTHROUGH_FILE   = 'Passthrough file'
    DECLASSIFY_FILE    = 'Declassify file'
    GROUP_INVITE       = 'G Invite'
    GROUP_JOIN         = 'G Join'
    GROUP_ADD_MEMBER   = 'G Add'
    GROUP_REM_MEMBER   = 'G Remove'
    GROUP_EXIT         = 'G Exit'
    CONTACT_CARD       = 'Contact card'
    MIGRATION_REQUEST  = 'Migration request'
    MIGRATION_RESPONSE = 'Migration response'


@enum.unique
class KexMethod(StrEnum):
    """Human-readable choices for starting a key exchange."""
    MLKEM1024_X448 = 'MLKEM1024-X448'
    PSK            = 'PSK'


@enum.unique
class ShellCommand(StrEnum):
    """Shell commands."""
    CLEAR    = 'clear'
    POWEROFF = 'systemctl poweroff'


@enum.unique
class ContactSettingKey(StrEnum):
    """Contact setting keys"""
    LOGGING = 'logging'
    STORE   = 'store'
    NOTIFY  = 'notify'
    PREVIEW = 'preview'

    RESPECT_WHISPER       = 'respect_whisper'
    RESPECT_SELF_DESTRUCT = 'respect_self_destruct'
    RESPECT_MSG_DEL       = 'respect_msg_del'


@enum.unique
class DataDiodeSimState(StrEnum):
    """Data diode simulator state"""
    IDLE      = 'Idle'
    DATA_FLOW = 'Data flow'


@enum.unique
class DataDiodeLaunchArguments(StrEnum):
    """Data diode simulator launch arguments."""
    SCNCLR = 'scnclr'
    SCNCRL = 'scncrl'
    NCDCLR = 'ncdclr'
    NCDCRL = 'ncdcrl'


# ┌───────────────────────────────────────────────────────────────────────────┐
# │                            Transmitter Commands                           │
# └───────────────────────────────────────────────────────────────────────────┘

@enum.unique
class TxCommand(StrEnum):
    """Transmitter commands."""
    ABOUT    = 'about'
    ADD      = 'add'
    CC       = 'cc'
    CF       = 'cf'
    CM       = 'cm'
    CLEAR    = 'clear'
    CMD      = 'cmd'
    CONNECT  = 'connect'
    EXIT     = 'exit'
    EXPORT   = 'export'
    GROUP    = 'group'
    HELP     = 'help'
    HISTORY  = 'history'
    LOCALKEY = 'localkey'
    LOGGING  = 'logging'
    MSG      = 'msg'
    NAMES    = 'names'
    NICK     = 'nick'
    NOTIFY   = 'notify'
    PASSWD   = 'passwd'
    PSK      = 'psk'
    RESET    = 'reset'
    RM       = 'rm'
    RMLOGS   = 'rmlogs'
    RT       = 'rt'
    SETTINGS = 'settings'
    STORE    = 'store'
    UNREAD   = 'unread'
    VERIFY   = 'verify'
    WHISPER  = 'whisper'
    WHOIS    = 'whois'
    WIPE     = 'wipe'


# ┌───────────────────────────────────────────────────────────────────────────┐
# │                                  Settings                                 │
# └───────────────────────────────────────────────────────────────────────────┘

# Seconds per minute/hour/day coeffs
SPM = 60
SPH = 60 * SPM
SPD = 24 * SPH

SELF_DESTRUCT_MSG_TIMER_LABELS : dict[IntSelfDestructMsgTimer, str] = {
    IntSelfDestructMsgTimer(       0): 'OFF',
    IntSelfDestructMsgTimer(     SPM): '1 minute',
    IntSelfDestructMsgTimer(   5*SPM): '5 minutes',
    IntSelfDestructMsgTimer(  10*SPM): '10 minutes',
    IntSelfDestructMsgTimer(  15*SPM): '15 minutes',
    IntSelfDestructMsgTimer(  30*SPM): '30 minutes',
    IntSelfDestructMsgTimer(     SPH): '1 hour',
    IntSelfDestructMsgTimer(   2*SPH): '2 hours',
    IntSelfDestructMsgTimer(   3*SPH): '3 hours',
    IntSelfDestructMsgTimer(   6*SPH): '6 hours',
    IntSelfDestructMsgTimer(  12*SPH): '12 hours',
    IntSelfDestructMsgTimer(     SPD): '1 day',
    IntSelfDestructMsgTimer(   2*SPD): '2 days',
    IntSelfDestructMsgTimer(   3*SPD): '3 days',
    IntSelfDestructMsgTimer(   5*SPD): '5 days',
    IntSelfDestructMsgTimer(   7*SPD): '7 days',
    IntSelfDestructMsgTimer(  14*SPD): '14 days',
    IntSelfDestructMsgTimer(  30*SPD): '30 days',
    IntSelfDestructMsgTimer(  60*SPD): '60 days',
    IntSelfDestructMsgTimer(  90*SPD): '90 days',
    IntSelfDestructMsgTimer( 180*SPD): '180 days',
    IntSelfDestructMsgTimer( 365*SPD): '365 days',
}


class ContactSettingAttr(StrEnum):
    """Contact setting attributes."""
    LOG_MESSAGES    = 'log_messages'
    FILE_RECEPTION  = 'file_reception'
    NOTIFICATIONS   = 'notifications'
    MESSAGE_PREVIEW = 'show_message_preview'

    RESPECT_WHISPER       = 'respect_whisper_msg'
    RESPECT_SELF_DESTRUCT = 'respect_self_destruct_msg'
    RESPECT_MSG_DEL       = 'respect_msg_del_req'


class RelaySettingKey(StrEnum):
    """Relay setting keys."""
    serial_error_correction = 'serial_error_correction'
    serial_baudrate         = 'serial_baudrate'
    allow_contact_requests  = 'allow_contact_requests'
    require_resends         = 'require_resends'
    autoreplay_times        = 'autoreplay_times'

    dead_interface_notification_delay_s = 'dead_interface_notification_delay_s'
    dead_interface_packet_thld          = 'dead_interface_packet_thld'


# ┌───────────────────────────────────────────────────────────────────────────┐
# │                              Multiprocessing                              │
# └───────────────────────────────────────────────────────────────────────────┘

@enum.unique
class KeyDBMgmt(StrEnum):
    """Key database management signals."""
    INSERT_ROW        = 'INSERT_ROW'
    DELETE_ROW        = 'DELETE_ROW'
    WAIT_FOR_SYNC     = 'WAIT_FOR_SYNC'
    CONFIRM_SYNC      = 'CONFIRM_SYNC'
    RELEASE_WAIT      = 'RELEASE_WAIT'
    UPDATE_ROW_COUNT  = 'UPDATE_ROW_COUNT'
    UPDATE_PROFILES   = 'UPDATE_PROFILES'
    CHANGE_ACCOUNT    = 'CHANGE_ACCOUNT'
    MIGRATE_CONTACT   = 'MIGRATE_CONTACT'
    UPDATE_MASTER_KEY = 'UPDATE_MASTER_KEY'


@enum.unique
class LocalKeyDBMgmt(StrEnum):
    """Local key database management signals."""
    INSERT_ROW        = 'INSERT_ROW'
    DELETE_ROW        = 'DELETE_ROW'
    WAIT_FOR_SYNC     = 'WAIT_FOR_SYNC'
    RELEASE_WAIT      = 'RELEASE_WAIT'
    UPDATE_MASTER_KEY = 'UPDATE_MASTER_KEY'


@enum.unique
class LogWriterMgmt(StrEnum):
    """Log writer management signals."""
    WAIT_FOR_SYNC     = 'WAIT_FOR_SYNC'
    RELEASE_WAIT      = 'RELEASE_WAIT'
    UPDATE_MASTER_KEY = 'UPDATE_MASTER_KEY'


@enum.unique
class ReceiverOutputMgmt(StrEnum):
    """Receiver output-process synchronization signals."""
    WAIT_FOR_SYNC     = 'WAIT_FOR_SYNC'
    UPDATE_MASTER_KEY = 'UPDATE_MASTER_KEY'


@enum.unique
class QueueSignal(StrEnum):
    """Queue signals"""
    RP_ADD_CONTACT_HEADER     = 'RAC'
    RP_REMOVE_CONTACT_HEADER  = 'RRC'
    RP_MIGRATE_CONTACT_HEADER = 'RMC'
    RP_PROMOTE_CONTACT_HEADER = 'RPC'


@enum.unique
class MonitorQueueSignal(StrEnum):
    """Monitor queue signals."""
    EXIT      = 'EXIT'
    WIPE      = 'WIPE'
    RECONNECT = 'RECONNECT'


# ┌───────────────────────────────────────────────────────────────────────────┐
# │                              IPC / Networking                             │
# └───────────────────────────────────────────────────────────────────────────┘

@enum.unique
class NetworkLiterals(StrEnum):
    """Network literals."""
    LOCALHOST    = 'localhost'
    LOCALHOST_IP = '127.0.0.1'


@enum.unique
class SocketNumber(IntEnum):
    """Data diode socket simulator numbers."""
    SRC_DD_LISTEN = 5005
    RP_LISTEN     = 5006
    DST_DD_LISTEN = 5007
    DST_LISTEN    = 5008


@enum.unique
class PortNumber(IntEnum):
    """Port numbers."""
    TOR_CONTROL_PORT = 951
    TOR_SOCKS_PORT   = 9050
    FLASK_PORT       = 5000


@enum.unique
class QubesLiterals(StrEnum):
    """Qubes literals."""
    QUBES_NET_VM_NAME            = 'TFC-Networker'
    QUBES_DST_VM_NAME            = 'TFC-Destination'
    QUBES_SRC_NET_POLICY         = 'tfc.SourceNetworker'
    QUBES_NET_DST_POLICY         = 'tfc.NetworkerDestination'
    QUBES_BUFFER_INCOMING_DIR    = '/home/user/.tfc/buffered_incoming_packets'
    QUBES_BUFFER_INCOMING_PACKET = 'buffered_incoming_packet'


class QubesLimits(IntEnum):
    """Bound qrexec records and their on-disk backlog.

    Note: Qubes' writer.py has a partial copy of this Enum that must
    be updated if and when values in this this enum are updated.
    """
    RECEIVER_RECORD_BYTES = 256 * 1024 ** 2  # Base85-encoded 200 MiB Passthrough files plus framing.
    RELAY_RECORD_BYTES    = 256 * 1024 ** 2  # Base85-encoded 200 MiB Source files plus framing.
    BUFFER_FILE_BYTES     = (RECEIVER_RECORD_BYTES * 5 + 3) // 4
    RELAY_BUFFER_BYTES    = (RELAY_RECORD_BYTES    * 5 + 3) // 4
    BUFFER_FILE_COUNT     = 1000
    BUFFER_TOTAL_BYTES    = 1024 ** 3


@enum.unique
class SerialLiterals(Enum):
    """Serial literals."""
    BAUDS_PER_BYTE        = 10
    SERIAL_RX_MIN_TIMEOUT = 0.05


# From https://lucidar.me/en/serialib/most-used-baud-rates-table/
STANDARD_SERIAL_BAUDRATES = (
         50,
         75,
        110,
        134,
        150,
        200,
        300,
        600,
      1_200,
      1_800,
      2_400,
      4_800,
      9_600,
     19_200,
     38_400,
     57_600,
    115_200,
    230_400,
    460_800,
    576_000,
    921_600
)


# ┌───────────────────────────────────────────────────────────────────────────┐
# │                               Files and I/O                               │
# └───────────────────────────────────────────────────────────────────────────┘

# Login-file signature for preventing sending it as an attachment.
LOGIN_DATABASE_MARKER = hashlib.blake2b(b'TFC', digest_size=32).digest()


@enum.unique
class TFCDatabaseFileName(StrEnum):
    """TFC database names.

    Used as blacklist for attachments.
    """
    TX_CONTACTS        = 'tx_contacts'
    RX_CONTACTS        = 'rx_contacts'
    TX_GROUPS          = 'tx_groups'
    RX_GROUPS          = 'rx_groups'
    TX_KEYSTORE        = 'tx_keystore'
    RX_KEYSTORE        = 'rx_keystore'
    TX_PENDING_KEYS    = 'tx_pending_keys'
    NC_PENDING_KEYS    = 'nc_pending_keys'
    TX_LOCAL_KEY       = 'tx_local_key'
    RX_LOCAL_KEY       = 'rx_local_key'
    TX_LOGIN_DATA      = 'tx_login_data'
    RX_LOGIN_DATA      = 'rx_login_data'
    TX_MESSAGE_LOG     = 'tx_message_log'
    RX_MESSAGE_LOG     = 'rx_message_log'
    TX_SETTINGS        = 'tx_settings'
    RX_SETTINGS        = 'rx_settings'
    TX_SERIAL_SETTINGS = 'tx_serial_settings.json'
    NC_SERIAL_SETTINGS = 'nc_serial_settings.json'
    RX_SERIAL_SETTINGS = 'rx_serial_settings.json'
    TX_ONION_DB        = 'tx_onion_db'


@enum.unique
class DBName(StrEnum):
    """Database names."""
    BUFFER_KEY                = 'buffer_key'
    CONTACTS                  = 'contacts'
    EMOJI_FAVORITES           = 'emoji_favorites'
    SCHEDULED_MESSAGES        = 'scheduled_messages'
    GROUPS                    = 'groups'
    KEY_STORE                 = 'key_store'
    PENDING_KEYS              = 'pending_keys'
    RELAY_GROUPS              = 'relay_groups'
    RELAY_CONTACT_REQUESTS    = 'relay_contact_requests'
    RELAY_MIGRATION_REQUESTS  = 'relay_migration_requests'
    RELAY_MIGRATION_RESPONSES = 'relay_migration_responses'
    RELAY_MIGRATION_INBOX     = 'relay_migration_inbox'
    RELAY_SETTINGS            = 'relay_settings'
    LOCAL_KEY                 = 'local_key'
    LOGIN_DATA                = 'login_data'
    MESSAGE_LOG               = 'message_log'
    SETTINGS                  = 'settings'
    ONION_DB                  = 'onion_db'


@enum.unique
class BufferFileName(StrEnum):
    """Buffer file names."""
    RELAY_BUF_OUTGOING_FILE    = 'buffered_file'
    RELAY_BUF_OUTGOING_MESSAGE = 'buffered_message'


@enum.unique
class BufferFileDir(StrEnum):
    """Buffer file directories."""
    RELAY_BUF_OUTGOING_FILES    = 'buffered_outgoing_files'
    RELAY_BUF_OUTGOING_MESSAGES = 'buffered_outgoing_messages'
    RELAY_BUF_INCOMING_FILES    = 'buffered_incoming_files'
    RELAY_BUF_INCOMING_MESSAGES = 'buffered_incoming_messages'


@enum.unique
class DataDir(StrEnum):
    """Default directories"""
    USER_DATA      = 'user_data'
    TOR            = 'tor'
    EXT_BASE_DIR   = os.getenv('TFC_E2E_EXT_BASE_DIR') or f"{os.getenv('HOME')}/Downloads/tfc"
    RECEIVED_FILES = f'{EXT_BASE_DIR}/received_files'
    EXPORTED_LOGS  = f'{EXT_BASE_DIR}/exported_logs'


class WorkingDir(StrEnum):
    """Working directories."""
    NORMAL = f"{os.getenv('HOME')}/.tfc"
    TAILS  = f"{os.getenv('HOME')}/Persistent/tfc"


class DatabaseLiterals(IntEnum):
    """Database literals."""
    DB_WRITE_RETRY_LIMIT  = 10
    DB_PADDING_MULTIPLIER = 100


# ┌───────────────────────────────────────────────────────────────────────────┐
# │                               User Interface                              │
# └───────────────────────────────────────────────────────────────────────────┘

@enum.unique
class VT100(StrEnum):
    """VT100 codes

    VT100 codes are used to control printing to the terminal. These make
    building functions like textbox drawers possible.
    """
    CURSOR_UP_ONE_LINE      = '\x1b[1A'
    CURSOR_RIGHT_ONE_COLUMN = '\x1b[1C'
    CLEAR_ENTIRE_LINE       = '\x1b[2K'
    CLEAR_ENTIRE_SCREEN     = '\x1b[2J'
    CURSOR_LEFT_UP_CORNER   = '\x1b[H'
    BOLD_ON                 = '\033[1m'
    NORMAL_TEXT             = '\033[0m'


@enum.unique
class SpecialHandle(StrEnum):
    """Special handle types.

    These distinguish messages that do not originate from contacts.
    """
    SYSTEM_MESSAGE = '-!-'
    EVENT          = 'EVENT'
    USER           = 'Me'


# ┌───────────────────────────────────────────────────────────────────────────┐
# │                                  Encoding                                 │
# └───────────────────────────────────────────────────────────────────────────┘

class EncodingLiteral(IntEnum):
    """Encoding literals."""
    BITS_PER_BYTE       = 8
    MIGRATION_CODE_BITS = 12
    MAX_INT             = 2 ** 64 - 1


class CompressionLiterals(IntEnum):
    """Compression literals."""
    COMPRESSION_LEVEL   = 9
    MAX_MESSAGE_SIZE_MB = 100


class SettingLimitsBool(Enum):
    """Shared bounds for boolean settings."""
    MIN = False
    MAX = True


class Argon2Literals(IntEnum):
    """Argon2 literals."""
    ARGON2_MIN_TIME_COST      = 1
    ARGON2_MIN_MEMORY_COST    = 8
    ARGON2_MEMORY_COST_STEP   = 1_000      # kibibytes
    ARGON2_MEMORY_RESTART_MIN = 5 * 1_024  # kibibytes
    ARGON2_MIN_PARALLELISM    = 1
    ARGON2_PSK_TIME_COST      = 25
    ARGON2_PSK_MAX_TIME_COST  = 2**32 - 1  # Four-byte time cost in PSK exports
    ARGON2_PSK_MEMORY_COST    = 512 * 1024  # kibibytes -> 512 MiB
    ARGON2_PSK_PARALLELISM    = 2
    ARGON2_PSK_MAX_LANES      = 1024
    PASSWORD_MIN_BIT_STRENGTH = 128
    ITERATIONS_PER_CONFIG     = 3


# Costs in KiB and their display labels. Append new keys to preserve PSK export indices.
PSK_MEMORY_COSTS: dict[int, str] = {
     128 * 1024    : '128 MiB',
     256 * 1024    : '256 MiB',
     512 * 1024    : '512 MiB',
     768 * 1024    : '768 MiB',
    1024 * 1024    : '1024 MiB',
    1536 * 1024    : '1536 MiB',
       2 * 1024**2 : '2 GiB',
       3 * 1024**2 : '3 GiB',
       4 * 1024**2 : '4 GiB',
       6 * 1024**2 : '6 GiB',
       8 * 1024**2 : '8 GiB',
      12 * 1024**2 : '12 GiB',
      16 * 1024**2 : '16 GiB',
      24 * 1024**2 : '24 GiB',
      32 * 1024**2 : '32 GiB',
      48 * 1024**2 : '48 GiB',
      64 * 1024**2 : '64 GiB',
      96 * 1024**2 : '96 GiB',
     128 * 1024**2 : '128 GiB',
     192 * 1024**2 : '192 GiB',
     256 * 1024**2 : '256 GiB',
     512 * 1024**2 : '512 GiB',
     768 * 1024**2 : '768 GiB',
    1024 * 1024**2 : '1024 GiB',
       2 * 1024**3 : '2 TiB',
       2**32 - 1   : '4 TiB',  # Argon2 maximum (4TiB-1KiB)
}

PSK_MEMORY_COSTS_BY_INDEX = tuple(PSK_MEMORY_COSTS)


class SettingLimitsInt(IntEnum):
    """Integer limits for configurable settings."""
    HASH_RATCHET_MAX_LIMIT_MIN      = 0
    HASH_RATCHET_MAX_LIMIT_MAX      = 100_000
    AUTOREPLAY_TIMES_MIN            = 1
    AUTOREPLAY_TIMES_MAX            = 50
    DEAD_INTERFACE_DELAY_MIN        = 1
    DEAD_INTERFACE_DELAY_MAX        = 604_800
    DEAD_INTERFACE_THRESHOLD_MIN    = 1
    DEAD_INTERFACE_THRESHOLD_MAX    = 1_000_000
    MAX_DECOMPRESS_SIZE_MB_MIN      = 1
    MAX_DECOMPRESS_SIZE_MB_MAX      = 300
    AUTO_LOCK_TIMEOUT_MIN           = 0
    AUTO_LOCK_TIMEOUT_MAX           = 604_800
    MESSAGE_TEXT_CONTRAST_MIN       = 0
    MESSAGE_TEXT_CONTRAST_MAX       = 100
    OSK_SHADE_MIN                   = 0
    OSK_SHADE_MAX                   = 255
    OSK_CONTRAST_MIN                = 0
    OSK_CONTRAST_MAX                = 100
    OSK_FONT_SIZE_MIN               = 8
    OSK_FONT_SIZE_MAX               = 32
    MAX_NUMBER_OF_CONTACTS_MIN      = DatabaseLiterals.DB_PADDING_MULTIPLIER
    MAX_NUMBER_OF_CONTACTS_MAX      = 4_000
    MAX_NUMBER_OF_GROUP_MEMBERS_MIN = DatabaseLiterals.DB_PADDING_MULTIPLIER
    MAX_NUMBER_OF_GROUP_MEMBERS_MAX = 4_000
    MAX_NUMBER_OF_GROUPS_MIN        = DatabaseLiterals.DB_PADDING_MULTIPLIER
    MAX_NUMBER_OF_GROUPS_MAX        = 4_000
    MAX_NUMBER_OF_PROFILES_MIN      = DatabaseLiterals.DB_PADDING_MULTIPLIER
    MAX_NUMBER_OF_PROFILES_MAX      = 4_000
    SERIAL_BAUDRATE_MIN             = 50
    SERIAL_BAUDRATE_MAX             = 921_600
    SERIAL_ERROR_CORRECTION_MIN     = 1
    SERIAL_ERROR_CORRECTION_MAX     = 127
    PSK_TIME_COST_MIN               = Argon2Literals.ARGON2_MIN_TIME_COST
    PSK_TIME_COST_MAX               = Argon2Literals.ARGON2_PSK_MAX_TIME_COST
    PSK_MEMORY_COST_MIN             = min(PSK_MEMORY_COSTS)
    PSK_MEMORY_COST_MAX             = max(PSK_MEMORY_COSTS)
    PSK_PARALLELISM_MIN             = Argon2Literals.ARGON2_MIN_PARALLELISM
    PSK_PARALLELISM_MAX             = Argon2Literals.ARGON2_PSK_MAX_LANES


class SettingLimitsFloat(float, Enum):
    """Float limits for configurable settings."""
    TM_STATIC_DELAY_MIN             = 0.1
    TM_STATIC_DELAY_MAX             = 60.0
    TM_RANDOM_DELAY_MIN             = 0.1
    TM_RANDOM_DELAY_MAX             = 60.0
    NEW_MESSAGE_NOTIFY_DURATION_MIN = 0.05
    NEW_MESSAGE_NOTIFY_DURATION_MAX = 60.0


SCROLL_BAR_GROOVE_STEP = 0.45
SCROLL_BAR_HANDLE_STEP = 0.45


@enum.unique
class B58Literals(bytes, Enum):
    """Base58 literals"""
    MAINNET_HEADER = b'\x80'
    TESTNET_HEADER = b'\xef'


@enum.unique
class B58Alphabet(StrEnum):
    """Base58 alphabet."""
    B58_ALPHABET = '123456789ABCDEFGHJKLMNPQRSTUVWXYZabcdefghijkmnopqrstuvwxyz'


@enum.unique
class B32Alphabet(StrEnum):
    """Lowercase Base32 alphabet."""
    B32_ALPHABET = 'abcdefghijklmnopqrstuvwxyz234567'


@enum.unique
class PublicKeyEncoding(bytes, Enum):
    """Manual public-key input encoding markers."""
    BASE58 = b'\x58'
    BASE32 = b'\x32'


@enum.unique
class MLKEMKeyMaterialType(bytes, Enum):
    """Identify an ML-KEM public key or ciphertext in a hybrid key exchange."""
    PUBLIC_KEY = b'\x00'
    CIPHERTEXT = b'\x01'


# ┌───────────────────────────────────────────────────────────────────────────┐
# │                                Cryptography                               │
# └───────────────────────────────────────────────────────────────────────────┘

class KeyLength(IntEnum):
    """Key lengths.

    Isolated namespace for valid CSPRNG inputs.
    """
    X448_PRIVATE_KEY          = 56
    ONION_SERVICE_PRIVATE_KEY = 32
    SYMMETRIC_KEY             = 32
    XCHACHA20_NONCE           = 24
    ARGON2_SALT               = 32
    DB_MIGRATION_ID           = 16
    PSK_IMPORT_ID             = 16
    PSK_ARGON2_SALT           = 16


class CryptoVarLength(IntEnum):
    """Crypto variable lengths."""
    ML_KEM_PRIVATE_KEY         = 64
    ML_KEM_PUBLIC_KEY          = 1568
    ML_KEM_CIPHERTEXT          = 1568
    ML_KEM_KEY_MATERIAL        = 1569
    HYBRID_PUBLIC_KEY          = 1625
    X448_PUBLIC_KEY            = 56
    X448_SHARED_SECRET         = 56
    FINGERPRINT                = 32
    POLY1305_TAG               = 16
    BLAKE2_DIGEST              = 32
    BLAKE2_DIGEST_MIN          = 1
    BLAKE2_DIGEST_MAX          = 64
    BLAKE2_KEY_MAX             = 64
    BLAKE2_SALT_MAX            = 16
    BLAKE2_PERSON_MAX          = 16
    RATCHET_CTR                = 8
    PADDING                    = 255
    ENCODED_B58_HYBRID_PUB_KEY = 2227
    ENCODED_B32_HYBRID_PUB_KEY = 2608
    ENCODED_B58_PUB_KEY        = 84
    ENCODED_B58_LKPK           = 51
    ENCODED_B10_LKPK           = 87
    ONION_SERVICE_PUBLIC_KEY   = 32


class HashRatchet(IntEnum):
    """Hash ratchet values values."""
    INITIAL_RATCHET_VALUE = 0
    MAX_CATCHUP_OFFSET    = 4_096
    CATCHUP_POLL_INTERVAL = 10_000


SECURITY_THREAT_PREFIX = 'Security threat blocked:'

# Keep submitted passwords well below Qt's native clipping limit.
MAX_PASSWORD_INPUT_LENGTH = 128


class Argon2KDTime(float, Enum):
    """Argon2 key derivation time literals."""
    MIN_KEY_DERIVATION_TIME = 3.0  # seconds
    MAX_KEY_DERIVATION_TIME = 4.0  # seconds


class OnionLiterals(bytes, Enum):
    """Onion literals."""
    ONION_ADDRESS_CHECKSUM_ID = b'.onion checksum'
    ONION_SERVICE_VERSION     = b'\x03'


class OnionAddress(StrEnum):
    """Onion Address chars (base-32)"""
    CHARSET = 'abcdefghijklmnopqrstuvwxyz234567'


class RemoteInputLiterals(float, Enum):
    """Remote input literals."""
    ACCOUNT_SIMILARITY_MIN_PERCENTAGE = 75.0


@enum.unique
class DomainSeparator(bytes, Enum):
    """Domain separators."""
    MESSAGE_KEY              = b'message_key'
    HEADER_KEY               = b'header_key'
    FINGERPRINT              = b'fingerprint'
    BUFFER_KEY               = b'buffer_key'
    X448_SHARED_KEY          = b'x448_shared_key'
    HYBRID_MLKEM1024_X448    = b'mlkem1024_x448'
    HYBRID_KEX_ROLE          = b'hyb_kex_role'
    PROFILE_WINDOW_UID       = b'profile_win_uid'
    PROFILE_GROUP_WINDOW_UID = b'profile_grp_uid'
    RELAY_DELIVERY_CHECKSUM  = b'rp_delivery_v1'
    RELAY_URL_TOKEN          = b'rp_url_token_v1'


# ┌───────────────────────────────────────────────────────────────────────────┐
# │                                  Security                                 │
# └───────────────────────────────────────────────────────────────────────────┘

class TrafficMaskingLiterals(Enum):
    """Traffic masking literals."""
    NOISE_PACKET_BUFFER = 100


class TrafficMaskingData(bytes, Enum):
    """Traffic masking data."""
    PLACEHOLDER_DATA = AsmPacket.P_N_HEADER.value + bytes(CryptoVarLength.PADDING)


@enum.unique
class CTDelayType(StrEnum):
    """Constant time delay types"""
    STATIC          = 'static'
    TRAFFIC_MASKING = 'traffic_masking'


@enum.unique
class TrafficMaskingOmittedSettings(StrEnum):
    """Settings omitted during traffic masking."""
    serial_error_correction = 'serial_error_correction'
    serial_baudrate         = 'serial_baudrate'
    allow_contact_requests  = 'allow_contact_requests'
    max_number_of_contacts  = 'max_number_of_contacts'


@enum.unique
class TFCSettingKey(StrEnum):
    """TFC setting keys."""
    # Shared settings
    MAX_NUMBER_OF_GROUP_MEMBERS       = 'max_number_of_group_members'
    MAX_NUMBER_OF_GROUPS              = 'max_number_of_groups'
    MAX_NUMBER_OF_CONTACTS            = 'max_number_of_contacts'
    MAX_NUMBER_OF_PROFILES            = 'max_number_of_profiles'
    LOG_MESSAGES_BY_DEFAULT           = 'log_messages_by_default'
    ACCEPT_FILES_BY_DEFAULT           = 'accept_files_by_default'
    SHOW_NOTIFICATIONS_BY_DEFAULT     = 'show_notifications_by_default'
    LOG_FILE_MASKING                  = 'log_file_masking'
    ASK_PASSWORD_FOR_LOG_ACCESS       = 'ask_password_for_log_access'
    MESSAGE_TEXT_CONTRAST             = 'message_text_contrast'
    ACCENT_COLOR                      = 'accent_color'
    SHOW_TRUNCATED_PROFILE_ACCOUNT_IN = 'show_truncated_profile_address_in'
    SHOW_TRUNCATED_ACCOUNT_IN         = 'show_truncated_address_in'
    SHOW_GROUP_ID_IN                  = 'show_group_id_in'
    DOUBLE_SPACE_ACTION               = 'double_space_action'
    AUTO_LOCK_TIMEOUT                 = 'auto_lock_timeout'
    HASH_RATCHET_MAX_LIMIT            = 'hash_ratchet_max_limit'

    # Transmitter settings
    CONFIRM_TM_FILES = 'confirm_tm_files'
    TRAFFIC_MASKING  = 'traffic_masking'
    TM_STATIC_DELAY  = 'tm_static_delay'
    TM_RANDOM_DELAY  = 'tm_random_delay'
    REQUIRE_RESENDS  = 'require_resends'
    AUTOREPLAY_TIMES = 'autoreplay_times'

    PSK_TIME_COST   = 'psk_time_cost'
    PSK_MEMORY_COST = 'psk_memory_cost'
    PSK_PARALLELISM = 'psk_parallelism'

    OSK_SHADE_OSK       = 'osk_shade_osk'
    OSK_SHADE_KEYS      = 'osk_shade_keys'
    OSK_SHADE_CURSOR    = 'osk_shade_cursor'
    OSK_CONTRAST_KEYS   = 'osk_contrast_keys'
    OSK_CONTRAST_CURSOR = 'osk_contrast_cursor'
    OSK_FONT_SIZE       = 'osk_font_size'
    OSK_RANDOMIZE       = 'osk_randomize'
    OSK_ANIMATE         = 'osk_animate'

    DEAD_INTERFACE_NOTIFICATION_DELAY_S = 'dead_interface_notification_delay_s'
    DEAD_INTERFACE_PACKET_THLD          = 'dead_interface_packet_thld'

    LOAD_MESSAGE_LOG_AUTOMATICALLY = 'load_message_log_automatically'
    AUTH_NEW_LOCAL_KEY             = 'auth_new_local_key'
    AUTH_RESEND_RELAY_SETUP        = 'auth_resend_relay_setup'
    AUTH_MIGRATE_PROFILE           = 'auth_migrate_profile'
    AUTH_SEND_FILE                 = 'auth_send_file'
    AUTH_SHARE_CONTACT             = 'auth_share_contact'
    AUTH_TRAFFIC_MASKING           = 'auth_traffic_masking'
    AUTH_DELETE_PROFILE            = 'auth_delete_profile'
    AUTH_PROFILE_ONLINE            = 'auth_profile_online'
    AUTH_START_PSK_IMPORT          = 'auth_start_psk_import'
    AUTH_CLASSIFY                  = 'auth_classify'
    AUTH_DECLASSIFY                = 'auth_declassify'
    AUTH_PASSTHROUGH               = 'auth_passthrough'
    AUTH_CREATE_JOIN_GROUP         = 'auth_create_join_group'
    AUTH_EDIT_MESSAGE              = 'auth_edit_message'
    AUTH_DELETE_MESSAGE            = 'auth_delete_message'
    AUTH_CREATE_PROFILE            = 'auth_create_profile'
    AUTH_PROFILE_SETTINGS          = 'auth_profile_settings'
    AUTH_RELAY_SETTINGS            = 'auth_relay_settings'
    AUTH_SEND_MESSAGE              = 'auth_send_message'
    AUTH_VIEW_SCHEDULED_MESSAGES   = 'auth_view_scheduled_messages'
    AUTH_CLEAR_PACKET_HISTORY      = 'auth_clear_packet_history'
    AUTH_CONTACT_MESSAGE_LOGGING   = 'auth_contact_message_logging'
    AUTH_CONTACT_FILE_RECEPTION    = 'auth_contact_file_reception'
    AUTH_CONTACT_NOTIFICATIONS     = 'auth_contact_notifications'
    AUTH_CONTACT_MESSAGE_PREVIEW   = 'auth_contact_message_preview'
    AUTH_CONTACT_NICKNAME          = 'auth_contact_nickname'
    AUTH_CONTACT_ACCOUNT           = 'auth_contact_address'
    AUTH_COPY_CONTACT_ACCOUNT      = 'auth_copy_contact_address'
    AUTH_START_KEY_EXCHANGE        = 'auth_start_key_exchange'
    AUTH_SELF_DESTRUCT_MSG_TIMER   = 'auth_self_destruct_msg_timer'
    AUTH_REMOVE_LOGS               = 'auth_remove_logs'
    AUTH_BLOCK_CONTACT             = 'auth_block_contact'
    AUTH_REMOVE_CONTACT            = 'auth_remove_contact'
    AUTH_CONTACT_KEY_VERIFICATION  = 'auth_contact_key_verification'
    AUTH_WIPE                      = 'auth_wipe'
    AUTH_GROUP_NAME                = 'auth_group_name'
    AUTH_GROUP_MEMBERS             = 'auth_group_members'
    AUTH_REMOVE_GROUP              = 'auth_remove_group'

    # Relay Settings
    ALLOW_CONTACT_REQUESTS = 'allow_contact_requests'

    # Receiver settings
    DEL_MSG_ON_REQUEST                   = 'del_msg_on_request'
    RESPECT_WHISPER_MSG_BY_DEFAULT       = 'respect_whisper_msg_by_default'
    RESPECT_SELF_DESTRUCT_MSG_BY_DEFAULT = 'respect_self_destruct_msg_by_default'
    NEW_MESSAGE_NOTIFY_PREVIEW           = 'new_message_notify_preview'
    NEW_MESSAGE_NOTIFY_DURATION          = 'new_message_notify_duration'
    MAX_DECOMPRESS_SIZE_MB               = 'max_decompress_size_mb'

    # Serial interface settings
    SERIAL_BAUDRATE         = 'serial_baudrate'
    SERIAL_ERROR_CORRECTION = 'serial_error_correction'



class Delay(float, Enum):
    """Delays

    Traffic masking packet queue check delay ensures that the lookup time
    for the packet queue is obfuscated.

    The local testing packet delay is an arbitrary delay that simulates the
    slight delay caused by data transmission over a serial interface.

    The Relay client delays are values that determine the delays between
    checking whether the contact accepts the shared ephemeral URL token.
    """
    TRAFFIC_MASKING_QUEUE_CHECK_DELAY = 0.1
    TRAFFIC_MASKING_MIN_STATIC_DELAY  = 0.1
    TRAFFIC_MASKING_MIN_RANDOM_DELAY  = 0.1
    LOCAL_TESTING_PACKET_DELAY        = 0.1
    SERIAL_WRITE_TIMEOUT_MARGIN       = 1.0
    RELAY_CLIENT_CONNECT_TIMEOUT      = 600.0  # Allow Tor to establish slow Onion Service connections.
    RELAY_CLIENT_MAX_DELAY            = 8.0
    RELAY_CLIENT_MIN_DELAY            = 0.125
    RELAY_CLIENT_MIN_RANDOM_DELAY     = 0.0
    RELAY_CLIENT_MAX_RANDOM_DELAY     = 2.0
    CLIENT_OFFLINE_THRESHOLD          = 4.0


class RelayLimits(IntEnum):
    """Relay-side resource limits"""
    MAX_FILE_SIZE                 = 200 * 1024 ** 2  # 200 MiB in total
    FILE_FETCH_CHUNK_SIZE         = 64  * 1024       #  64 KiB in total
    FILE_FRAGMENT_SIZE            = 512 * 1024       # 512 MiB in total
    CONTACT_REQUEST_QUEUE_SIZE    = 300
    CONTACT_REQUEST_CACHE_SIZE    = 300
    CIRCUIT_ACTIVITY_QUEUE_SIZE   = 300
    MIGRATION_REQUEST_CACHE_SIZE  = 300
    MIGRATION_RESPONSE_CACHE_SIZE = SettingLimitsInt.MAX_NUMBER_OF_CONTACTS_MAX


class ReceiverLimits(IntEnum):
    """Receiver ingress, dispatcher queue, and payload/cache limits."""
    GATEWAY_QUEUE_SIZE          = 64
    DATAGRAM_QUEUE_SIZE         = 256
    FILE_QUEUE_SIZE             = 1                # A complete multicast file can occupy 200 MiB.
    GUI_EVENT_QUEUE_SIZE        = 256
    SYSTEM_MESSAGE_QUEUE_SIZE   = 1024
    PENDING_FILE_COUNT          = 128              # Also bound the number of small files awaiting approval.
    FILE_PROGRESS_QUEUE_SIZE    = 8                # Progress events retain a fragment of up to 512 KiB.
    LOCAL_KEY_HASH_HISTORY_SIZE = 1024
    LOCAL_KEY_HASH_HISTORY_TTL  = 600              # Keep recent ciphertext replays out of local-key setup for ten minutes.
    FILE_FRAGMENT_CACHE_COUNT   = 4096             # Also bounds the number of claimed sender/profile pairs.
    FILE_FRAGMENT_CACHE_BYTES   = 256 * 1024 ** 2  # Allow one maximum-size 200 MiB file plus other partial files.
    PAYLOAD_BYTES               = 320 * 1024 ** 2  # Allow compression overhead above the 300 MiB decompression limit.
    PAYLOAD_TOTAL_BYTES         = 640 * 1024 ** 2  # Shared by incoming and outgoing message/file assembly buffers.


class ReplayLimits(IntEnum):
    """Packet replay limits."""
    PACKET_HISTORY_SIZE          = 50_000
    HASH_WINDOW_SIZE             = 51
    OUTGOING_DATAGRAM_CACHE_SIZE = 50_000
    SOURCE_PACKET_GAP_MAX        = 50_000  # Bound missing-ID tracking per Source frame.
    RECEIVER_MISSING_PACKET_MAX  = 50_000  # Reject jumps that would exceed retained missing IDs.


# ┌───────────────────────────────────────────────────────────────────────────┐
# │                               Field Lengths                               │
# └───────────────────────────────────────────────────────────────────────────┘

class FieldLength(IntEnum):
    """Field lengths."""
    ASSEMBLY_PACKET_HEADER  = 1
    B58_CHECKSUM            = 4
    LKPK_CHECKSUM           = 4
    CONFIRM_CODE            = 1
    MIGRATION_CONFIRM_CODE  = 2
    CONTACT_SETTING_HEADER  = 2
    DATAGRAM_HEADER         = 1
    DISPLAY_NAME_TRUNC      = 50
    ENCODED_BOOLEAN         = 1
    ENCODED_BYTE            = 1
    ENCODED_FLOAT           = 8
    ENCODED_INTEGER         = 8
    FILE_ETA_FIELD          = 8
    FILE_PACKET_CTR         = 8
    FILE_SIZE_FIELD         = 8
    GROUP_DB_HEADER         = 32
    GROUP_ID                = 4
    GROUP_ID_ENC            = 13
    GROUP_MGMT_HEADER       = 1
    GROUP_MSG_ID            = 16
    LKPK_HASH               = 32
    KEX_STATUS              = 1
    MESSAGE_HEADER          = 1
    MESSAGE_ID              = 8
    MESSAGE_MAX_LEN         = 32_767  # Unicode code points in message text.
    ONION_ADDRESS           = 56
    ONION_ADDRESS_CHECKSUM  = 2
    ONION_ADDRESS_TRUNC     = 5
    ONION_SERVICE_VERSION   = 1
    ORIGIN_HEADER           = 1
    PACKET_CHECKSUM         = 16
    PADDED_UTF32_STR        = 1024
    PSK_ARGON2_TIME_COST    = 4
    PSK_ARGON2_MEMORY_INDEX = 1
    PSK_ARGON2_LANES        = 2
    RECEIVER_COMMAND_HEADER = 2
    RELAY_COMMAND_HEADER    = 2
    TIMESTAMP_LONG          = 8
    TIMESTAMP_SHORT         = 4
    UNIT_SEPARATOR          = 1


class CompoundFieldLength(IntEnum):
    """Compound field lengths."""
    ASSEMBLY_PACKET_PT = (FieldLength.ASSEMBLY_PACKET_HEADER + CryptoVarLength.PADDING)

    PROFILE_DATAGRAM_PREFIX       = CryptoVarLength.ONION_SERVICE_PUBLIC_KEY
    NUMBERED_DATAGRAM_HEADER      = (FieldLength.ENCODED_INTEGER + FieldLength.DATAGRAM_HEADER)
    NUMBERED_RELAY_COMMAND_HEADER = (NUMBERED_DATAGRAM_HEADER + FieldLength.RELAY_COMMAND_HEADER)

    CT_HEADER          = (KeyLength.XCHACHA20_NONCE + CryptoVarLength.RATCHET_CTR + CryptoVarLength.POLY1305_TAG)
    CT_ASSEMBLY_PACKET = (KeyLength.XCHACHA20_NONCE + ASSEMBLY_PACKET_PT          + CryptoVarLength.POLY1305_TAG)

    MESSAGE_CT               = (CT_HEADER + CT_ASSEMBLY_PACKET)
    COMMAND_DATAGRAM_PAYLOAD = (CT_HEADER + CT_ASSEMBLY_PACKET)

    # Each Unicode code point occupies at most four UTF-8 bytes. Group messages carry both group IDs.
    ASSEMBLED_MESSAGE_MAX = (FieldLength.ENCODED_BYTE
                             + FieldLength.MESSAGE_ID
                             + FieldLength.MESSAGE_HEADER
                             + FieldLength.ENCODED_INTEGER
                             + FieldLength.GROUP_ID
                             + FieldLength.GROUP_MSG_ID
                             + 4 * FieldLength.MESSAGE_MAX_LEN)

    MESSAGE_DATAGRAM_PAYLOAD = (FieldLength.ONION_ADDRESS + MESSAGE_CT)

    MESSAGE_DATAGRAM = (FieldLength.DATAGRAM_HEADER + MESSAGE_DATAGRAM_PAYLOAD)
    COMMAND_DATAGRAM = (FieldLength.DATAGRAM_HEADER + COMMAND_DATAGRAM_PAYLOAD)

    MESSAGE_RECEIVER_PAYLOAD = (FieldLength.ONION_ADDRESS + FieldLength.ORIGIN_HEADER + MESSAGE_CT)

    MESSAGE_RECEIVER_PACKET = (FieldLength.DATAGRAM_HEADER + FieldLength.TIMESTAMP_LONG + MESSAGE_RECEIVER_PAYLOAD)
    COMMAND_RECEIVER_PACKET = (FieldLength.DATAGRAM_HEADER + FieldLength.TIMESTAMP_LONG + COMMAND_DATAGRAM_PAYLOAD)

    LOCAL_KEY_CT = (KeyLength.XCHACHA20_NONCE + KeyLength.SYMMETRIC_KEY
                                              + KeyLength.SYMMETRIC_KEY
                                              + FieldLength.CONFIRM_CODE + CryptoVarLength.POLY1305_TAG)

    LOCAL_KEY_DATAGRAM = (FieldLength.DATAGRAM_HEADER + LOCAL_KEY_CT)

    LOCAL_KEY_RECEIVER_PACKET = LOCAL_KEY_DATAGRAM

    HYBRID_PUBLIC_KEY_DATAGRAM = (FieldLength.ONION_ADDRESS
                                  + FieldLength.ENCODED_BOOLEAN
                                  + CryptoVarLength.HYBRID_PUBLIC_KEY)

    FILE_HEADER = (FieldLength.ASSEMBLY_PACKET_HEADER
                   + FieldLength.FILE_ETA_FIELD
                   + FieldLength.FILE_SIZE_FIELD
                   + FieldLength.UNIT_SEPARATOR)

    # The hash and key fill whole four-byte groups, which Base85 encodes as five characters each.
    ENCODED_FILE_KEY_LENGTH = (CryptoVarLength.BLAKE2_DIGEST + KeyLength.SYMMETRIC_KEY) * 5 // 4

    FILE_FRAGMENT_FIELDS = (FieldLength.ONION_ADDRESS + 2 * FieldLength.ENCODED_INTEGER)

    # Cached wire records include the packet counter. Variable layouts use ceilings.
    CACHED_COMMAND_DATAGRAM        = (FieldLength.ENCODED_INTEGER + COMMAND_DATAGRAM)
    CACHED_COMMAND_RECEIVER_PACKET = (FieldLength.ENCODED_INTEGER + COMMAND_RECEIVER_PACKET)

    CACHED_MESSAGE_DATAGRAM_MAX        = (FieldLength.ENCODED_INTEGER + CryptoVarLength.ONION_SERVICE_PUBLIC_KEY + MESSAGE_DATAGRAM)
    CACHED_MESSAGE_RECEIVER_PACKET_MAX = (FieldLength.ENCODED_INTEGER + CryptoVarLength.ONION_SERVICE_PUBLIC_KEY + MESSAGE_RECEIVER_PACKET)

    CACHED_FILE_MULTICAST_MAX = (NUMBERED_DATAGRAM_HEADER
                                + PROFILE_DATAGRAM_PREFIX
                                + FieldLength.ENCODED_INTEGER
                                + SettingLimitsInt.MAX_NUMBER_OF_CONTACTS_MAX * FieldLength.ONION_ADDRESS
                                + RelayLimits.MAX_FILE_SIZE)

    CACHED_FILE_FRAGMENT_MAX = (NUMBERED_DATAGRAM_HEADER
                               + FieldLength.TIMESTAMP_LONG
                               + PROFILE_DATAGRAM_PREFIX
                               + FILE_FRAGMENT_FIELDS
                               + RelayLimits.FILE_FRAGMENT_SIZE
                               + CryptoVarLength.BLAKE2_DIGEST)

    # Cover bounded address lists and small metadata across Source control records.
    CACHED_SOURCE_FANOUT_MAX = (NUMBERED_DATAGRAM_HEADER
                               + (2 + SettingLimitsInt.MAX_NUMBER_OF_CONTACTS_MAX) * FieldLength.ONION_ADDRESS
                               + FieldLength.PADDED_UTF32_STR)

    CACHED_RECEIVER_STATUS_MAX = (NUMBERED_DATAGRAM_HEADER
                                 + FieldLength.TIMESTAMP_LONG
                                 + FieldLength.PADDED_UTF32_STR)

    COMMAND = COMMAND_DATAGRAM

    # Largest normal packet Relay forwards to Receiver. File packets are unbounded.
    PACKET = MESSAGE_RECEIVER_PACKET

    GROUP_STATIC = (FieldLength.PADDED_UTF32_STR
                    + FieldLength.GROUP_ID
                    + 3 * FieldLength.ENCODED_BOOLEAN
                    + 2 * FieldLength.ENCODED_INTEGER)

    CONTACT = (FieldLength.ONION_ADDRESS
               + 2 * CryptoVarLength.FINGERPRINT
               + 2 * FieldLength.ENCODED_BYTE
               + 8 * FieldLength.ENCODED_BOOLEAN
               + FieldLength.PADDED_UTF32_STR
               + 3 * FieldLength.ENCODED_INTEGER)

    PROFILE_CONTACT = (FieldLength.ONION_ADDRESS
                       + CONTACT
                       + CryptoVarLength.ONION_SERVICE_PUBLIC_KEY
                       + 2 * FieldLength.MIGRATION_CONFIRM_CODE
                       + CryptoVarLength.ONION_SERVICE_PUBLIC_KEY)

    KEYSET = (FieldLength.ONION_ADDRESS
              + 4 * KeyLength.SYMMETRIC_KEY
              + 2 * CryptoVarLength.RATCHET_CTR)

    PROFILE_KEYSET = FieldLength.ONION_ADDRESS + KEYSET

    PSK_FILE_SIZE = (KeyLength.PSK_ARGON2_SALT
                     + FieldLength.PSK_ARGON2_TIME_COST
                     + FieldLength.PSK_ARGON2_MEMORY_INDEX
                     + FieldLength.PSK_ARGON2_LANES
                     + KeyLength.SYMMETRIC_KEY
                     + CryptoVarLength.POLY1305_TAG)

    LOG_ENTRY = (2 * CryptoVarLength.ONION_SERVICE_PUBLIC_KEY
                 + FieldLength.TIMESTAMP_SHORT
                 + FieldLength.ENCODED_INTEGER
                 + FieldLength.ORIGIN_HEADER
                 + ASSEMBLY_PACKET_PT)

    ENC_LOG_ENTRY = (KeyLength.XCHACHA20_NONCE
                     + LOG_ENTRY
                     + CryptoVarLength.POLY1305_TAG)

    MASTERKEY_DB_SIZE = (KeyLength.ARGON2_SALT
                         + CryptoVarLength.BLAKE2_DIGEST
                         + 3 * FieldLength.ENCODED_INTEGER)

    SETTING = (KeyLength.XCHACHA20_NONCE
               + 5 * FieldLength.ENCODED_INTEGER
               + 3 * FieldLength.ENCODED_FLOAT
               + 13 * FieldLength.ENCODED_BOOLEAN
               + CryptoVarLength.POLY1305_TAG)

    # Shortest possible ciphertext
    CT_TAG_MIN = (FieldLength.ENCODED_BOOLEAN
                  + CryptoVarLength.POLY1305_TAG)

    ATTACHMENT_CT_MIN = (KeyLength.XCHACHA20_NONCE
                         + FieldLength.ENCODED_BOOLEAN
                         + CryptoVarLength.POLY1305_TAG)
