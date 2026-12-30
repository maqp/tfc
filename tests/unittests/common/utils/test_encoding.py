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

import hashlib
import struct
import zlib

from datetime import datetime, timedelta, timezone
from unittest import mock
from unittest.mock import MagicMock

from src.common.crypto.fingerprint import Fingerprint
from src.common.statics import B58Literals, CompoundFieldLength, CryptoVarLength, PublicKeyEncoding
from src.common.utils import encoding
from tests.utils import TFCTestCase


OWNER      = 'a' * 56
RECIPIENT  = 'b' * 56
PUBLIC_KEY = (bytes(range(256)) * 7)[:CryptoVarLength.HYBRID_PUBLIC_KEY]


# ┌───────────────────────────────────────────────────────────────────────────┐
# │                               Base Encodings                              │
# └───────────────────────────────────────────────────────────────────────────┘

class TestBaseEncodings(TFCTestCase):
    """Test decimal, alphabetic, and checksummed binary encodings."""

    def test_base10_uses_the_fingerprint_bytes_as_one_unsigned_integer(self) -> None:
        """Provide the exact decimal representation used during verbal comparison."""
        fingerprint = Fingerprint(b'a' * CryptoVarLength.FINGERPRINT)
        self.assertEqual(encoding.b10encode(fingerprint),
                         '44046402572626160612103472728795008085361523578694645928734845681441465000289')

    def test_base26_round_trips_boundary_values(self) -> None:
        """Preserve spreadsheet-style carries around each alphabet boundary."""
        for index, token in ((0, 'a'), (25, 'z'), (26, 'aa'), (27, 'ab'), (701, 'zz'), (702, 'aaa')):
            with self.subTest(index=index):
                self.assertEqual(encoding.encode_base26(index), token)
                self.assertEqual(encoding.decode_base26(token), index)

    def test_base26_rejects_negative_and_non_lowercase_tokens(self) -> None:
        """Accept only non-negative Base26 numbers in their required text format."""
        with self.assertRaisesRegex(ValueError, 'non-negative'):
            encoding.encode_base26(-1)
        for token in ('', 'A', 'a1'):
            with self.subTest(token=token), self.assertRaisesRegex(ValueError, 'Invalid base26 token'):
                encoding.decode_base26(token)

    def test_sha256d_matches_two_independent_hash_passes(self) -> None:
        """Keep checksum construction compatible with Bitcoin WIF."""
        expected = hashlib.sha256(hashlib.sha256(b'message').digest()).digest()
        self.assertEqual(encoding.sha256d(b'message'), expected)

    def test_base58_matches_the_bitcoin_wif_known_answer(self) -> None:
        """Guard interoperability with the published Bitcoin WIF vector."""
        raw_key = bytes.fromhex('0C28FCA386C7A227600B2FE50B7CAE11'
                                'EC86D3BF1FBE471BE89827E19D72AA1D')
        encoded = '5HueCGU8rMjxEXxiPuD5BDku4MkFqeZyd4dZ1jvhTVqvbTLvyTJ'

        self.assertEqual(encoding.b58encode(raw_key), encoded)
        self.assertEqual(encoding.b58decode(encoded), raw_key)

    def test_base58_and_base32_round_trip_payloads_headers_and_context(self) -> None:
        """Verify the checksum, network header, leading zeroes, and optional context."""
        for encoder, decoder in ((encoding.b58encode, encoding.b58decode), (encoding.b32encode, encoding.b32decode)):
            for public_key in (False, True):
                with self.subTest(encoder=encoder.__name__, public_key=public_key):
                    encoded = encoder(b'\x00payload', public_key, checksum_context=b'context')
                    self.assertEqual(decoder(encoded, public_key, checksum_context=b'context'), b'\x00payload')

    def test_checked_decoders_reject_malformed_text_checksum_and_network(self) -> None:
        """Fail closed for corrupt external encodings before returning raw key bytes."""
        for encoder, decoder, malformed in ((encoding.b58encode, encoding.b58decode, '0'),
                                            (encoding.b32encode, encoding.b32decode, '!')):
            with self.subTest(decoder=decoder.__name__, reason='alphabet'):
                with self.assertRaises(ValueError):
                    decoder(malformed)
            encoded = encoder(b'payload')
            changed = ('1' if encoded[0] != '1' else '2') + encoded[1:]
            with self.subTest(decoder=decoder.__name__, reason='checksum'):
                with self.assertRaises(ValueError):
                    decoder(changed)
            with self.subTest(decoder=decoder.__name__, reason='network'):
                with self.assertRaises(ValueError):
                    decoder(encoded, public_key=True)

    def test_base32_decoder_accepts_compact_ascii_only(self) -> None:
        """Check ASCII letter case, spaces, and a Unicode lookalike."""
        payload = b'public key'
        encoded = encoding.b32encode(payload)
        self.assertIn('s', encoded)
        self.assertEqual(encoding.b32decode(encoded), payload)
        self.assertEqual(encoding.b32decode(encoded.upper()), payload)

        for text in (encoded.replace('s', 'ſ', 1), encoded + '\n', encoded[:4] + ' ' + encoded[4:]):
            with self.subTest(text=text), self.assertRaises(ValueError):
                encoding.b32decode(text)

    def test_checked_decoders_reject_public_keys_when_expecting_local_keys(self) -> None:
        """Reject the opposite network mismatch even when the checksum is valid."""
        for encoder, decoder in ((encoding.b58encode, encoding.b58decode), (encoding.b32encode, encoding.b32decode)):
            with self.subTest(decoder=decoder.__name__):
                encoded = encoder(b'payload', public_key=True)
                with self.assertRaises(ValueError):
                    decoder(encoded)


# ┌───────────────────────────────────────────────────────────────────────────┐
# │                           Bound Public Keys                               │
# └───────────────────────────────────────────────────────────────────────────┘

class TestBoundPublicKeys(TFCTestCase):
    """Test account-bound public-key serialization and interactive conversion."""

    def test_context_requires_two_ascii_full_length_addresses_in_order(self) -> None:
        """Bind checksum input to the complete ordered Onion account pair."""
        self.assertEqual(encoding.public_key_checksum_context(OWNER, RECIPIENT), b'a' * 56 + b'b' * 56)
        with self.assertRaisesRegex(ValueError, 'full Onion'):
            encoding.public_key_checksum_context('a', RECIPIENT)
        with self.assertRaisesRegex(ValueError, 'ASCII'):
            encoding.public_key_checksum_context('ä' * 56, RECIPIENT)

    def test_bound_keys_round_trip_for_each_manual_encoding_and_reject_other_addresses(self) -> None:
        """Ensure one encoded key cannot be moved to another account pair unnoticed."""
        for format_ in (PublicKeyEncoding.BASE32, PublicKeyEncoding.BASE58):
            with self.subTest(format=format_):
                encoded = encoding.encode_bound_public_key(PUBLIC_KEY, format_, OWNER, RECIPIENT)
                self.assertEqual(encoding.decode_bound_public_key(encoded, format_, OWNER, RECIPIENT), PUBLIC_KEY)
                with self.assertRaises(ValueError):
                    encoding.decode_bound_public_key(encoded, format_, RECIPIENT, OWNER)

        with self.assertRaisesRegex(ValueError, 'Unsupported'):
            encoding.encode_bound_public_key(PUBLIC_KEY, b'bad', OWNER, RECIPIENT)
        with self.assertRaisesRegex(ValueError, 'Unsupported'):
            encoding.decode_bound_public_key('key', b'bad', OWNER, RECIPIENT)

    def test_bound_key_checks_text_before_decoding(self) -> None:
        """Reject wrong lengths and characters before calling either decoder."""
        with mock.patch.object(encoding, 'b32decode') as decode_base32, \
                mock.patch.object(encoding, 'b58decode') as decode_base58:
            for key_encoding in PublicKeyEncoding:
                key = 'a' * encoding.bound_public_key_encoded_length(key_encoding)
                for text, error in ((key[:-1], 'length'), (key + 'a', 'length'), (key[:-1] + '?', 'characters')):
                    with self.subTest(key_encoding=key_encoding, text_length=len(text), error=error), \
                            self.assertRaisesRegex(ValueError, f'Invalid public key {error}'):
                        encoding.decode_bound_public_key(text, key_encoding, OWNER, RECIPIENT)
        decode_base32.assert_not_called()
        decode_base58.assert_not_called()

    def test_bound_key_checks_the_decoded_size(self) -> None:
        """Reject decoded data of the wrong size even when the text passes its checks."""
        for key_encoding, decoder_name in ((PublicKeyEncoding.BASE32, 'b32decode'), (PublicKeyEncoding.BASE58, 'b58decode')):
            key = encoding.encode_bound_public_key(PUBLIC_KEY, key_encoding, OWNER, RECIPIENT)
            for payload in (PUBLIC_KEY[:-1], PUBLIC_KEY + b'a'):
                with self.subTest(key_encoding=key_encoding, decoded_length=len(payload)), \
                        mock.patch.object(encoding, decoder_name, return_value=payload) as decode:
                    with self.assertRaisesRegex(ValueError, 'Invalid decoded public key length'):
                        encoding.decode_bound_public_key(key, key_encoding, OWNER, RECIPIENT)
                    decode.assert_called_once()

    def test_manual_input_filtering_lengths_and_empty_conversion(self) -> None:
        """Keep only symbols available in the selected input alphabet."""
        self.assertEqual(encoding.filter_bound_public_key_text('ABK!2z', PublicKeyEncoding.BASE32), 'ab2z')
        self.assertEqual(encoding.filter_bound_public_key_text('1O0l!', PublicKeyEncoding.BASE58), '1')

        self.assertEqual(encoding.bound_public_key_encoded_length(PublicKeyEncoding.BASE32), CryptoVarLength.ENCODED_B32_HYBRID_PUB_KEY)
        self.assertEqual(encoding.bound_public_key_encoded_length(PublicKeyEncoding.BASE58), CryptoVarLength.ENCODED_B58_HYBRID_PUB_KEY)
        self.assertEqual(encoding.convert_bound_public_key_text('!!!', PublicKeyEncoding.BASE32, PublicKeyEncoding.BASE58, OWNER, RECIPIENT), '')
        with self.assertRaisesRegex(ValueError, 'Unsupported'):
            encoding.filter_bound_public_key_text('key', b'bad')
        with self.assertRaisesRegex(ValueError, 'Unsupported'):
            encoding.bound_public_key_encoded_length(b'bad')

    def test_complete_and_partial_key_conversion_preserve_only_determined_prefixes(self) -> None:
        """Convert valid complete keys and never invent information from incomplete input."""
        complete  = encoding.encode_bound_public_key(PUBLIC_KEY,     PublicKeyEncoding.BASE32, OWNER, RECIPIENT)
        converted = encoding.convert_bound_public_key_text(complete, PublicKeyEncoding.BASE32, PublicKeyEncoding.BASE58, OWNER, RECIPIENT)
        self.assertEqual(len(complete),  CryptoVarLength.ENCODED_B32_HYBRID_PUB_KEY)
        self.assertEqual(len(converted), CryptoVarLength.ENCODED_B58_HYBRID_PUB_KEY)
        self.assertEqual(encoding.decode_bound_public_key(converted, PublicKeyEncoding.BASE58, OWNER, RECIPIENT), PUBLIC_KEY)
        self.assertEqual(encoding.convert_bound_public_key_text(complete + ' ', PublicKeyEncoding.BASE32,
                                                                PublicKeyEncoding.BASE58, OWNER, RECIPIENT), '')

        self.assertEqual(encoding.convert_bound_public_key_text(complete[:8], PublicKeyEncoding.BASE32, PublicKeyEncoding.BASE58, OWNER, RECIPIENT),
                         '22S28Y6')
        self.assertEqual(encoding.convert_bound_public_key_text(complete[:8], PublicKeyEncoding.BASE32, PublicKeyEncoding.BASE32, OWNER, RECIPIENT),
                         complete[:8])

        partial_base58 = encoding.convert_bound_public_key_text('2', PublicKeyEncoding.BASE58, PublicKeyEncoding.BASE32, OWNER, RECIPIENT)
        self.assertEqual(partial_base58, '')
        self.assertEqual(encoding.convert_bound_public_key_text('1', PublicKeyEncoding.BASE58, PublicKeyEncoding.BASE32, OWNER, RECIPIENT), '')
        with self.assertRaisesRegex(ValueError, 'Unsupported'):
            encoding.convert_bound_public_key_text(complete[:8], PublicKeyEncoding.BASE32, b'bad', OWNER, RECIPIENT)

    def test_prefix_helpers_keep_only_common_deterministic_symbols(self) -> None:
        """Represent partial manual input without claiming ambiguous suffix bytes."""
        checked = bytes(B58Literals.TESTNET_HEADER) + b'key'
        self.assertEqual(encoding._checked_prefix_from_base32_prefix('aa'), b'\x00')
        self.assertEqual(encoding._checked_prefix_from_base58_prefix(''), b'')
        self.assertEqual(encoding._checked_prefix_from_base58_prefix('z' * CryptoVarLength.ENCODED_B58_HYBRID_PUB_KEY), b'')
        self.assertEqual(encoding._base32_prefix_from_checked_prefix(checked)[:1], '5')
        self.assertEqual(encoding._base58_prefix_from_checked_prefix(b''), '')
        self.assertEqual(encoding._base58_value('12'), 1)
        self.assertEqual(encoding._base58_encode_checked_bytes(b'\x00\x01'), '12')
        self.assertEqual(encoding._common_prefix('abcd', 'abxy'), 'ab')
        self.assertEqual(encoding._common_prefix(b'abcd', b'abxy'), b'ab')
        self.assertEqual(encoding._common_prefix('', ''), '')


# ┌───────────────────────────────────────────────────────────────────────────┐
# │                         Primitive Serialization                           │
# └───────────────────────────────────────────────────────────────────────────┘

class TestBasicSerialization(TFCTestCase):
    """Test primitive wire values, padded text, timestamps, and decompression."""

    def test_boolean_conversions_preserve_wire_values(self) -> None:
        """Encode and decode the two allowed boolean values."""
        self.assertEqual(encoding.bool_to_bytes(False), b'\x00')
        self.assertEqual(encoding.bool_to_bytes(True), b'\x01')
        self.assertFalse(encoding.bytes_to_bool(b'\x00'))
        self.assertTrue(encoding.bytes_to_bool(b'\x01'))
        self.assertTrue(encoding.bytes_to_bool(2))

    def test_integer_conversions_preserve_wire_values(self) -> None:
        """Use unsigned, big-endian eight-byte integer fields."""
        self.assertEqual(encoding.int_to_bytes(1), b'\x00\x00\x00\x00\x00\x00\x00\x01')
        self.assertEqual(encoding.bytes_to_int(b'\x00\x00\x00\x00\x00\x00\x00\x01'), 1)
        self.assertEqual(encoding.bytes_to_int(encoding.int_to_bytes(2 ** 63)), 2 ** 63)
        with self.assertRaises(struct.error):
            encoding.int_to_bytes(-1)

    def test_double_conversions_match_known_wire_values(self) -> None:
        """Check both directions independently, including a non-exact binary fraction."""
        for value, wire_hex in ((1.0, '000000000000f03f'),
                                (1.1, '9a9999999999f13f'),
                                (1.25, '000000000000f43f')):
            with self.subTest(value=value):
                wire_bytes = bytes.fromhex(wire_hex)
                self.assertEqual(encoding.double_to_bytes(value), wire_bytes)
                self.assertEqual(encoding.bytes_to_double(wire_bytes), value)

    def test_unicode_padding_preserves_every_supported_field_length(self) -> None:
        """Keep empty and maximum-length fields intact for every padding amount."""
        for length in range(CryptoVarLength.PADDING):
            with self.subTest(length=length):
                text   = 'm' * length
                padded = encoding.unicode_padding(text)

                self.assertEqual(len(padded), CryptoVarLength.PADDING)
                self.assertEqual(padded[length:], chr(CryptoVarLength.PADDING - length)
                                                     * (CryptoVarLength.PADDING - length))
                self.assertEqual(encoding.rm_padding_str(padded), text)
                wire_bytes = encoding.str_to_padded_bytes(text)
                self.assertEqual(len(wire_bytes), 1024)
                self.assertEqual(encoding.padded_bytes_to_str(wire_bytes), text)

    def test_unicode_padding_round_trips_and_rejects_oversized_input(self) -> None:
        """Hide field length while retaining Unicode content exactly."""
        text = 'Alice ä'
        padded = encoding.str_to_padded_bytes(text)
        self.assertEqual(len(padded), 1024)
        self.assertEqual(encoding.padded_bytes_to_str(padded), text)
        with self.assertRaises(SystemExit):
            encoding.unicode_padding('a' * CryptoVarLength.PADDING)

    def test_timestamp_conversion_exposes_the_documented_wire_formats(self) -> None:
        """Serialize calendar timestamps and decode earlier little-endian epoch seconds."""
        timestamp = datetime(2024, 1, 2, 3, 4, 5, 600000)
        self.assertEqual(encoding.ts_to_bytes(timestamp), (2024010203040560).to_bytes(8))
        self.assertEqual(encoding.bytes_to_timestamp(struct.pack('<L', 0)).timestamp(), 0)

    def test_message_timestamp_encodes_unsigned_little_endian_epoch_seconds(self) -> None:
        """Preserve known four-byte Unix timestamps, including both wire limits."""
        cases = ((0,            b'\x00\x00\x00\x00'),
                 (1,            b'\x01\x00\x00\x00'),
                 (0x12345678,   b'\x78\x56\x34\x12'),
                 (2 ** 32 - 1, b'\xff\xff\xff\xff'))
        for seconds, expected in cases:
            with self.subTest(seconds=seconds):
                timestamp = datetime.fromtimestamp(seconds, timezone.utc)
                self.assertEqual(encoding.timestamp_to_bytes(timestamp), expected)

    def test_message_timestamp_truncates_fractional_seconds_and_preserves_the_instant(self) -> None:
        """Encode the same whole Unix second independently of its displayed timezone."""
        timestamp = datetime(1970, 1, 1, second=1, microsecond=999999, tzinfo=timezone.utc)
        for offset in (timedelta(), timedelta(hours=5, minutes=30), timedelta(hours=-7)):
            with self.subTest(offset=offset):
                localized = timestamp.astimezone(timezone(offset))
                self.assertEqual(encoding.timestamp_to_bytes(localized), b'\x01\x00\x00\x00')

    def test_message_timestamp_rejects_seconds_outside_the_unsigned_wire_range(self) -> None:
        """Reject negative and overflowing epoch seconds instead of wrapping the field."""
        for seconds in (-1, 2 ** 32):
            with self.subTest(seconds=seconds):
                with self.assertRaises(struct.error):
                    encoding.timestamp_to_bytes(datetime.fromtimestamp(seconds, timezone.utc))

    def test_decompress_accepts_complete_data_and_rejects_corrupt_trailing_or_oversized_streams(self) -> None:
        """Bound output before it can exhaust disk space and require one complete stream."""
        compressed = zlib.compress(b'hello')
        self.assertEqual(encoding.decompress(compressed, 1), b'hello')
        cases = ((b'not zlib',                     'Error: Decompression failed.'),
                 (compressed[:-1],                 'Error: Decompression failed.'),
                 (compressed + b'extra',           'Error: Decompression failed.'),
                 (zlib.compress(b'a' * 1_000_001), 'Error: Decompression aborted due to possible zip bomb.'))
        for data, message in cases:
            with self.subTest(message=message):
                self.assert_se(message, encoding.decompress, data, 1)

    def test_decompress_applies_live_message_limit_only_when_requested(self) -> None:
        """Accept legacy payloads above the live cap and accept live data at the cap."""
        message = b'a' * CompoundFieldLength.ASSEMBLED_MESSAGE_MAX
        larger  = message + b'b'
        self.assertEqual(encoding.decompress(zlib.compress(message), 1, is_msg=True), message)
        self.assertEqual(encoding.decompress(zlib.compress(larger), 1), larger)
        self.assert_se('Error: Decompression aborted due to possible zip bomb.',
                       encoding.decompress, zlib.compress(larger), 1, is_msg=True)

    def test_decompress_checks_flush_output_and_unconsumed_tail_limits(self) -> None:
        """Reject data that becomes oversized or remains pending after decompression."""
        flush_overflow = MagicMock()
        flush_overflow.decompress.return_value = b'a' * 1_000_000
        flush_overflow.flush.return_value = b'ab'
        flush_overflow.unconsumed_tail = b''
        flush_overflow.unused_data = b''
        flush_overflow.eof = True
        tail_remaining = MagicMock()
        tail_remaining.decompress.return_value = b''
        tail_remaining.flush.return_value = b''
        tail_remaining.unconsumed_tail = b'pending'
        tail_remaining.unused_data = b''
        tail_remaining.eof = True
        for decompressor in (flush_overflow, tail_remaining):
            with self.subTest(decompressor=decompressor), \
                 mock.patch.object(encoding.zlib, 'decompressobj', return_value=decompressor):
                self.assert_se('Error: Decompression aborted due to possible zip bomb.',
                               encoding.decompress, b'compressed', 1)
