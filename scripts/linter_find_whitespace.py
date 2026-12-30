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

import ast

from bisect import bisect_left
from dataclasses import dataclass
from io import StringIO
from pathlib import Path
from tokenize import DEDENT, INDENT, OP, TokenError, TokenInfo, generate_tokens, open as open_python


TAB_SIZE = 4

# Paths are relative to the scanned source root. Matching ignores outer whitespace.
# For padding before an entire group, the diagnostic points to the group's first line.
WHITELIST: dict[str, set[str]] = {
    'common/queues.py': {
        'self.packet_tracking_events                 = Queue()           '
        '# type: Queue[PacketTrackingEvent|PacketTrackingSignal]',
        'self.from_gwr_to_dispatcher_datagrams         = Queue(maxsize=ReceiverLimits.GATEWAY_QUEUE_SIZE)   '
        '# type: Queue[tuple[datetime, bytes|SerialPacketDelivery]]',
        'self.from_gwr_to_dispatcher_datagrams                     = Queue()  '
        '# type: Queue[tuple[datetime, bytes|SerialPacketDelivery]]',
        'self.relay_gui_classify_tokens                            = Queue()  # type: Queue[bytes]',
        'self.from_srv_to_crm_contact_request_addresses            = Queue(maxsize=RelayLimits.CONTACT_REQUEST_QUEUE_SIZE)  '
        '# type: Queue[RelayProfileContactRequest]',
        'self.from_crm_to_diff_comp_received_addresses             = Queue()  '
        '# type: Queue[tuple[OnionPublicKeyProfile, OnionPublicKeyContact]]',
        'self.from_txp_to_sxy_outgoing_x448_public_keys            = Queue()  # type: Queue[DatagramHybridPublicKey]',
        'self.from_txp_to_sxy_datagram_messages                    = Queue()  # type: Queue[DatagramOutgoingMessage]',
        'self.e2e_security_hold_next_incoming                      = Queue()                                            '
        '# type: Queue[bool]',
        'self.from_cli_to_rxp_datagram_file_mcast                  = Queue()  # type: Queue[DatagramFileMulticast]',
        'self.from_txp_to_rep_datagram_command                     = Queue()  # type: Queue[DatagramRelayCommand]',
        'self.from_txp_to_srv_datagram_group_mgmt_invite           = Queue()  # type: Queue[DatagramGroupInvite]',
        'self.from_cli_to_rpe_datagram_group_mgmt_invite           = Queue()  # type: Queue[DatagramGroupInvite]',
        'self.from_tor_to_sch_client_tor_data                      = Queue()  # type: Queue[TorDataTuple]',
        'self.close_onion_service_signal                           = Queue()  # type: Queue[MonitorQueueSignal]',
    },
    'gui/transmitter/main_window/transmitter_main_window.py': {
        'self._header_logo                      : QLabel',
        'self._body                             : QSplitter',
        'self._chat_panel                       : ConversationPane',
        'self._message_completion_model         : QStringListModel',
    },
}


@dataclass(frozen=True, slots=True)
class OperatorSpacing:
    """Store an operator's line and the whitespace on either side."""
    line   : int
    before : int
    after  : int


@dataclass(frozen=True, slots=True)
class AlignedGroup:
    """Store operators that share a column in one block or bracketed expression."""
    symbol  : str
    column  : int
    spacing : list[OperatorSpacing]


def checked_colons(tree: ast.Module, tokens: list[TokenInfo]) -> set[tuple[int, int]]:
    """Find the colons that introduce type annotations or dictionary values."""
    values: list[ast.expr] = []
    for node in ast.walk(tree):
        if isinstance(node, ast.arg) and node.annotation is not None:
            values.append(node.annotation)
        elif isinstance(node, ast.AnnAssign):
            values.append(node.annotation)
        elif isinstance(node, ast.Dict):
            for key, value in zip(node.keys, node.values, strict=True):
                if key is not None:
                    values.append(value)
        elif isinstance(node, ast.DictComp):
            values.append(node.value)

    colons = [token for token in tokens if token.type == OP and token.string == ':']
    # Match using UTF-8 byte offsets, as used by the AST.
    positions = [(token.start[0], len(token.line[:token.start[1]].encode())) for token in colons]

    checked: set[tuple[int, int]] = set()
    for value in values:
        # The last colon before the value starts introduces it, even if
        # parentheses or line breaks separate the colon from that value.
        index = bisect_left(positions, (value.lineno, value.col_offset)) - 1
        checked.add(colons[index].start)

    return checked


def aligned_groups(source: str) -> list[AlignedGroup]:
    """Find aligned runs, including across separators within bracketed expressions."""
    tree   = ast.parse(source)
    tokens = list(generate_tokens(StringIO(source).readline))
    colons = checked_colons(tree, tokens)

    groups : list[AlignedGroup]                                   = []
    latest : dict[tuple[str, int, tuple[int, int]], AlignedGroup] = {}
    scopes : list[TokenInfo]                                      = []

    for token in tokens:
        symbol = token.string
        if token.type == INDENT or (token.type == OP and symbol in '([{'):
            scopes.append(token)
        elif token.type == DEDENT or (token.type == OP and symbol in ')]}'):
            scopes.pop()
        elif token.type == OP and (symbol == '=' or token.start in colons):
            line, index = token.start
            left        = token.line[:index].expandtabs(TAB_SIZE)
            right       = token.line[index + 1:].rstrip('\r\n')
            value       = right.lstrip(' \t')

            scope     = scopes[-1] if scopes else None
            bracketed = scope is not None and scope.type == OP
            has_value = bool(value) and not value.startswith('#')

            # Inside brackets, a value can wrap to the next line.
            if not left.strip() or (not bracketed and not has_value):
                continue

            column  = len(left)
            opening = scope.start if scope is not None else (0, 0)
            key     = symbol, column, opening
            group   = latest.get(key)
            if group is None or (not bracketed and line != group.spacing[-1].line + 1):
                group       = AlignedGroup(symbol, column, [])
                latest[key] = group
                groups.append(group)

            before  = column - len(left.rstrip())
            padding = right[:len(right) - len(value)] if has_value else ''
            after   = len((left + symbol + padding).expandtabs(TAB_SIZE)) - column - 1
            group.spacing.append(OperatorSpacing(line, before, after))

    return [group for group in groups if len(group.spacing) > 1]


def find_extra_whitespace(source: str) -> list[tuple[int, int, str]]:
    """Report padding the whole group can lose and extra space after any operator."""
    findings: list[tuple[int, int, str]] = []
    for group in aligned_groups(source):
        run          = group.spacing
        symbol       = group.symbol
        column       = group.column + 1
        extra_before = min(spacing.before for spacing in run) - 1

        if extra_before > 0:
            lines   = f'{run[0].line}-{run[-1].line}'
            message = f'Extra whitespace before aligned {symbol!r} on lines {lines} ({extra_before} to remove)'
            findings.append((run[0].line, column, message))

        # Only adjacent aligned operators establish a grid for right spacing.
        operator_lines = {item.line for item in run}
        for spacing in run:
            if spacing.after > 1 and (spacing.line - 1 in operator_lines or spacing.line + 1 in operator_lines):
                message = f'Extra whitespace after aligned {symbol!r} ({spacing.after - 1} to remove)'
                findings.append((spacing.line, column, message))

    return sorted(findings)


def lint_whitespace(root: Path) -> int:
    """Report whitespace findings and whitelist entries missing from the source tree."""
    count             = 0
    missing_whitelist = dict(WHITELIST)

    paths = list(root.rglob('*.py'))
    paths.sort()

    for path in paths:
        relative_path     = path.relative_to(root).as_posix()
        whitelisted_lines = WHITELIST.get(relative_path, set())

        try:
            with open_python(path) as source_file:
                source = source_file.read()
            lines = source.split('\n')
            if whitelisted_lines:
                missing_whitelist[relative_path] = whitelisted_lines - {line.strip() for line in lines}
            findings = find_extra_whitespace(source)
        except (OSError, UnicodeError, SyntaxError, TokenError) as error:
            count += 1
            print(f'{path}: cannot check whitespace: {error}')
            continue

        for line, column, message in findings:
            if lines[line - 1].strip() in whitelisted_lines:
                continue
            count += 1
            print(f'{path}:{line}:{column}: {message}')

    for relative_path, missing_lines in sorted(missing_whitelist.items()):
        for content in sorted(missing_lines):
            count += 1
            print(f'{root / relative_path}: whitelist entry not found: {content}')

    if count == 0:
        print('\nfind_whitespace: OK')
    return count


def run_linter_find_whitespace() -> int:
    """Check the project's source tree and return 1 when there are findings."""
    project_root = Path(__file__).resolve().parents[1]
    return int(lint_whitespace(project_root / 'src') != 0)


if __name__ == '__main__':
    raise SystemExit(run_linter_find_whitespace())
