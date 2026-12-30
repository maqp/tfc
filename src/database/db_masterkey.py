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

import math
import multiprocessing
import os.path
import secrets
import time

from pathlib import Path
from statistics import median
from typing import Callable, Optional as O, TYPE_CHECKING

import nacl.exceptions

from src.common.crypto.algorithms.argon2 import argon2_kdf
from src.common.crypto.algorithms.blake2b import blake2b
from src.common.crypto.argon2_salt import Argon2Salt
from src.common.crypto.keys.keys_symmetric import MasterKeyRekeying, SymmetricKey
from src.common.crypto.password import Password
from src.common.exceptions import CriticalError, graceful_exit, InvalidPassword, SoftError, ValidationError
from src.common.statics import (
    Argon2KDTime,
    Argon2Literals,
    CompoundFieldLength,
    CryptoVarLength,
    DBName,
    FieldLength,
    KeyDBMgmt,
    KeyLength,
    LocalKeyDBMgmt,
    LogWriterMgmt,
)
from src.common.types_custom import (
    BoolAuthenticate,
    BoolRekeyDB,
    BoolReplaceDB,
    BytesMasterKeyHash,
    BytesRawMasterKey,
    IntArgon2MemoryCost,
    IntArgon2Parallelism,
    IntArgon2TimeCost,
)
from src.common.utils.encoding import bytes_to_int, int_to_bytes
from src.common.utils.io import read_bounded_file
from src.common.utils.security import get_available_memory, get_total_memory
from src.common.utils.strings import separate_headers
from src.database.database import TFCUnencryptedDatabase
from src.database.rekeying import DatabaseRekeying, recover_database_rekeying
from src.database.size_limits import encrypted_database_size_limit

if TYPE_CHECKING:
    from src.common.launch_args import LaunchArgumentsTCB
    from src.common.queues import TxQueue


PasswordProvider = Callable[[str], Password]

MASTER_KEY_RAM_HEADROOM_KIB  = 512 * 1024
LOW_MEMORY_RAM_HEADROOM_KIB  = 128 * 1024
LOW_MEMORY_RAM_THRESHOLD_KIB = 2 * 1024**2


class MasterKey:
    """\
    MasterKey object manages the 32-byte master key and methods related
    to it. Master key is the key that protects all data written on disk.
    """

    def __init__(self,
                 launch_arguments       : 'LaunchArgumentsTCB',
                 password_provider      : O[PasswordProvider]          = None,
                 cost_progress_callback : O[Callable[[str, int], None]] = None,
                 ) -> None:
        """Create a master key, reporting 'time' or 'memory' trials in Argon2 units."""
        self.__program_id = launch_arguments.program_id
        self.__database   = TFCUnencryptedDatabase(DBName.LOGIN_DATA, launch_arguments.program_id)
        self.__local_test = launch_arguments.local_test

        self.__password_provider = password_provider
        self.__cached_data       = None  # type: O[bytes]

        self.__derivation_progress_callback: O[Callable[[int, int, int, int, int], None]] = None
        self.__cost_progress_callback = cost_progress_callback

        # Pinned values for session
        self.__master_key      : O[SymmetricKey]         = None
        self.__master_key_hash : O[BytesMasterKeyHash]   = None
        self.__salt            : O[Argon2Salt]           = None
        self.__time_cost       : O[IntArgon2TimeCost]    = None
        self.__memory_cost     : O[IntArgon2MemoryCost]  = None
        self.__parallelism     : O[IntArgon2Parallelism] = None

        # Cached values for rekeying
        self.__cached_master_key      : O[SymmetricKey]         = None
        self.__cached_master_key_hash : O[BytesMasterKeyHash]   = None
        self.__cached_salt            : O[Argon2Salt]           = None
        self.__cached_time_cost       : O[IntArgon2TimeCost]    = None
        self.__cached_memory_cost     : O[IntArgon2MemoryCost]  = None
        self.__cached_parallelism     : O[IntArgon2Parallelism] = None

        try:
            recover_database_rekeying(self.__database.database_dir, self.__program_id, self._recover_rekeying)
            if self.__master_key is None:
                if os.path.isfile(self.__database.path_to_db):
                    self.__master_key = self.load_master_key()
                else:
                    self.new_master_key()
        except (EOFError, KeyboardInterrupt):
            graceful_exit()
        finally:
            self.__cost_progress_callback = None

    @staticmethod
    def login_database_exists(launch_arguments: 'LaunchArgumentsTCB') -> bool:
        """Return True when the login database exists for the program."""
        database = TFCUnencryptedDatabase(DBName.LOGIN_DATA, launch_arguments.program_id)
        return os.path.isfile(database.path_to_db)

    def _get_key(self, rekey: BoolRekeyDB = BoolRekeyDB(False)) -> SymmetricKey:
        """Return the active symmetric key."""
        key = self.__cached_master_key if rekey else self.__master_key
        if key is None:
            raise CriticalError('Master key is not available.')
        return key

    def replace_active_key(self, master_key: bytes) -> None:
        """Replace the active master key from serialized key bytes."""
        self.__master_key = SymmetricKey(master_key)
        self.__cached_master_key = None

    def active_rekeying_key(self) -> MasterKeyRekeying:
        """Return the active key in the type used for worker key updates."""
        return MasterKeyRekeying(self._get_key().raw_bytes)

    def encrypt_and_sign(self,
                         plaintext : bytes,
                         rekey     : BoolRekeyDB = BoolRekeyDB(False)
                         ) -> bytes:
        """Encrypt and sign plaintext data to be stored on disk."""
        key = self._get_key(rekey=rekey)
        return key.encrypt_and_sign(plaintext)

    def auth_and_decrypt(self,
                         nonce_ct_tag : bytes,                            # Nonce + ciphertext + tag
                         database     : str         = '',                # When provided, gracefully exits TFC when the tag is invalid
                         ad           : bytes       = b'',                # Associated data
                         rekey        : BoolRekeyDB = BoolRekeyDB(False)  # When True, use key for re-keying databases
                         ) -> bytes:                                      # Plaintext
        """Authenticate and decrypt data stored on disk."""
        key = self._get_key(rekey=rekey)
        return key.auth_and_decrypt(nonce_ct_tag, database, ad)

    @property
    def calibration_parallelism(self) -> IntArgon2Parallelism:
        """Use the system CPU count for calibration, shared in local testing."""
        parallelism = multiprocessing.cpu_count()
        if self.__local_test:
            parallelism = max(Argon2Literals.ARGON2_MIN_PARALLELISM, parallelism // 2)
        return IntArgon2Parallelism(parallelism)

    @property
    def minimum_memory_cost(self) -> IntArgon2MemoryCost:
        """Return the minimum Argon2 memory cost in KiB for calibration."""
        return IntArgon2MemoryCost(Argon2Literals.ARGON2_MIN_MEMORY_COST * self.calibration_parallelism)

    @staticmethod
    def _require_derivation_memory(memory_cost: IntArgon2MemoryCost) -> None:
        """Check that the requested Argon2 memory currently fits in RAM."""
        try:
            available_memory = get_available_memory()
        except RuntimeError as error:
            raise SoftError(str(error)) from error

        if memory_cost > available_memory:
            raise SoftError('Not enough available RAM to derive the master key. Close other applications and retry.')

    @staticmethod
    def timed_key_derivation(password    : Password,
                             salt        : Argon2Salt,
                             time_cost   : IntArgon2TimeCost,
                             memory_cost : IntArgon2MemoryCost,
                             parallelism : IntArgon2Parallelism
                             ) -> tuple[BytesRawMasterKey, float]:
        """Derive key and measure its derivation time."""
        MasterKey._require_derivation_memory(memory_cost)

        time_start = time.monotonic()
        master_key = argon2_kdf(password, salt, time_cost, memory_cost, parallelism)
        kd_time    = time.monotonic() - time_start

        return BytesRawMasterKey(master_key), kd_time

    def median_timed_key_derivation(self,
                                    password    : Password,
                                    salt        : Argon2Salt,
                                    time_cost   : IntArgon2TimeCost,
                                    memory_cost : IntArgon2MemoryCost,
                                    ) -> tuple[BytesRawMasterKey, float]:
        """Derive the key multiple times and return the median timing sample."""
        if memory_cost < self.minimum_memory_cost:
            raise SoftError('Not enough available RAM to calibrate the master key with system RAM reserved.')

        kd_times        = []
        master_key      = BytesRawMasterKey(b'')
        parallelism     = self.calibration_parallelism
        iteration_total = Argon2Literals.ITERATIONS_PER_CONFIG

        for iteration in range(1, iteration_total + 1):
            if self.__derivation_progress_callback is not None:
                self.__derivation_progress_callback(int(time_cost),
                                                    int(memory_cost),
                                                    int(parallelism),
                                                    iteration,
                                                    iteration_total)
            master_key, kd_time = self.timed_key_derivation(password, salt, time_cost, memory_cost, parallelism)
            kd_times.append(kd_time)

        return master_key, median(kd_times)

    @staticmethod
    def round_memory_cost(*, midpoint: int, step: int) -> IntArgon2MemoryCost:
        """Round memory cost to the nearest search step in KiB."""
        return IntArgon2MemoryCost(step * ((midpoint + step // 2) // step))


    def get_available_memory(self) -> IntArgon2MemoryCost:
        """Return the RAM budget in KiB for calibrating a new master key."""
        try:
            total_memory     = get_total_memory()
            available_memory = get_available_memory()
        except RuntimeError as error:
            raise SoftError(str(error)) from error

        # Leave room for memory use to fluctuate between calibration and later logins.
        headroom = (LOW_MEMORY_RAM_HEADROOM_KIB if total_memory <= LOW_MEMORY_RAM_THRESHOLD_KIB
                    else MASTER_KEY_RAM_HEADROOM_KIB)
        budget = max(0, available_memory - headroom)

        if self.__local_test:
            budget //= 2

        return IntArgon2MemoryCost(budget)

    def new_master_key(self, replace : BoolReplaceDB = BoolReplaceDB(True)) -> None:
        """Create a new master key from password and salt.

        The generated master key depends on a 256-bit salt and the
        password entered by the user. Additional computational strength
        is added by the slow hash function (Argon2id). The more cores
        and the faster each core is, and the more memory the system has,
        the more secure TFC data is under the same password.

        This method automatically tweaks the Argon2 time and memory cost
        parameters according to best practices as determined in

            https://tools.ietf.org/html/draft-irtf-cfrg-argon2-09#section-4

        1) For Argon2 type (y), Argon2id was selected because the
           adversary might be able to run arbitrary code on Destination
           Computer and thus perform a side-channel attack against the
           function.

        2) The maximum number of threads (h) is determined by the number
           available in the system. However, during local testing this
           number is reduced to half to allow simultaneous login to
           Transmitter and Receiver Program.

        3) The memory cost (m) is calibrated against available RAM with
           headroom for the system. For hard-drive encryption purposes,
           the recommendation is 6 GiB. TFC can use that amount or more
           when the system has enough RAM.

        4) For key derivation time (x), the value is set to at least 3
           seconds, with the maximum being 4 seconds. The minimum value
           is the same as the recommendation for hard-drive encryption.

        5) The salt length is set to 256-bits which is double the
           recommended length. The salt size ensures that even in a
           group of 4.8*10^29 users, the probability that two users
           share the same salt is just 10^(-18).*
            * https://en.wikipedia.org/wiki/Birthday_attack

           The salt does not need additional protection as the security
           it provides depends on the salt space in relation to the
           number of attacked targets (i.e. if two or more physically
           compromised systems happen to share the same salt, the
           attacker can speed up the attack against those systems with
           time-memory-trade-off attack).

        6) The tag length isn't utilized. The result of the key
           derivation is the master encryption key itself, which is set
           to 32 bytes for use in XChaCha20-Poly1305.

        7) Memory wiping feature is not provided.

        To recognize the password is correct, the BLAKE2b hash of the
        master key is stored together with key derivation parameters
        into the login database.
            The preimage resistance of BLAKE2b prevents derivation of
        master key from the stored hash, and Argon2id ensures brute
        force and dictionary attacks against the master password are
        painfully slow even with GPUs/ASICs/FPGAs, as long as the
        password is sufficiently strong.
        """
        password = self._new_password()
        salt     = Argon2Salt()

        # Set the initial memory budget for calibration.
        memory_cost = self.get_available_memory()

        # Determine time cost
        time_cost, kd_time, master_key_bytes = self.determine_time_cost(password, salt, memory_cost)

        # Keep the measured cost if the memory search would restart after its first probe.
        memory_range = memory_cost - self.minimum_memory_cost
        if (kd_time > Argon2KDTime.MAX_KEY_DERIVATION_TIME.value
                and memory_range > Argon2Literals.ARGON2_MEMORY_RESTART_MIN):
            memory_cost, master_key_bytes = self.determine_memory_cost(password, salt, time_cost, memory_cost)

        parallelism     = self.calibration_parallelism
        master_key_hash = BytesMasterKeyHash( blake2b(master_key_bytes) )

        # Store values to database
        database_data = (salt.salt_bytes
                         + master_key_hash
                         + int_to_bytes(time_cost)
                         + int_to_bytes(memory_cost)
                         + int_to_bytes(parallelism))

        if replace:
            self.__database.store_database(database_data)
            self.__master_key      = SymmetricKey(master_key_bytes)
            self.__master_key_hash = master_key_hash
            self.__salt            = salt
            self.__time_cost       = time_cost
            self.__memory_cost     = memory_cost
            self.__parallelism     = parallelism

        else:
            # When replacing the master key, the new master key needs to be generated before
            # databases are encrypted. However, storing the new master key shouldn't be done
            # before all new databases have been successfully written. We therefore just cache
            # the database data.
            self.__cached_data            = database_data
            self.__cached_master_key      = SymmetricKey(master_key_bytes)
            self.__cached_master_key_hash = master_key_hash
            self.__cached_salt            = salt
            self.__cached_time_cost       = time_cost
            self.__cached_memory_cost     = memory_cost
            self.__cached_parallelism     = parallelism

        return None

    def determine_time_cost(self,
                            password    : Password,
                            salt        : Argon2Salt,
                            memory_cost : IntArgon2MemoryCost,
                            ) -> tuple[IntArgon2TimeCost, float, bytes]:
        """Find suitable time_cost value for Argon2id.

        There are two acceptable time_cost values.

        1. A time_cost value that together with the memory budget
           sets the key derivation time between MIN_KEY_DERIVATION_TIME
           and MAX_KEY_DERIVATION_TIME. If during the search we find
           such suitable time_cost value, we accept it as such.

        2. In a situation where no time_cost value is suitable alone,
           there will exist some time_cost value `t` that makes key
           derivation too fast, and another time_cost value `t+1` that
           makes key derivation too slow. In this case we are interested
           in the latter value, as unlike `t`, the value `t+1` can be
           fine-tuned to suitable key derivation time range by adjusting
           the memory_cost parameter.

        As time_cost has no upper limit, and as the amount of available
        memory has tremendous effect on how long one round takes, it's
        difficult to determine the upper bound for a time_cost binary
        search. We therefore start with a single round, and by
        benchmarking it, estimate how many rounds are needed to reach
        the target zone. After every try, we update our time_cost
        candidate based on new average time per round estimate, a value
        that gets more accurate as the search progresses. If this
        method isn't able to suggest a value larger than 1, we increase
        time_cost by 1 anyway to prevent an Alderson loop.

        Every time the time_cost value is increased, we update the lower
        bound to narrow the search space of the binary search we can
        switch to immediately, once the MAX_KEY_DERIVATION_TIME is
        exceeded (i.e. once an upper bound is found). At that point, the
        time_cost `t+1` can be found in log(n) time.
        """
        lower_bound : int    = Argon2Literals.ARGON2_MIN_TIME_COST
        upper_bound : O[int] = None

        upper_bound_key  = BytesRawMasterKey(b'')
        upper_bound_time = 0.0

        time_cost = IntArgon2TimeCost(lower_bound)

        min_time = Argon2KDTime.MIN_KEY_DERIVATION_TIME.value
        max_time = Argon2KDTime.MAX_KEY_DERIVATION_TIME.value

        while True:
            if self.__cost_progress_callback is not None:
                self.__cost_progress_callback('time', time_cost)
            master_key, kd_time = self.median_timed_key_derivation(password, salt, time_cost, memory_cost)

            # Sentinel that checks if the binary search has ended, and that restarts
            # the search if kd_time repeats. This prevents an Alderson loop.
            if upper_bound is not None and time_cost in [lower_bound, upper_bound]:  # pragma: no cover
                lower_bound = Argon2Literals.ARGON2_MIN_TIME_COST
                upper_bound = None
                continue

            if min_time <= kd_time <= max_time:
                break

            if kd_time < min_time:
                lower_bound = time_cost

                if upper_bound is None:
                    avg_time_per_round  = kd_time / time_cost
                    time_cost_candidate = math.floor(max_time / avg_time_per_round)
                    time_cost           = IntArgon2TimeCost(max(time_cost+1, time_cost_candidate))

                else:
                    if time_cost + 1 == upper_bound:
                        time_cost = IntArgon2TimeCost(time_cost+1)
                        # Return the key and timing measured at the selected cost.
                        master_key, kd_time = upper_bound_key, upper_bound_time
                        break

                    time_cost = IntArgon2TimeCost(math.floor((lower_bound + upper_bound) / 2))

            elif kd_time > max_time:
                upper_bound = time_cost
                upper_bound_key, upper_bound_time = master_key, kd_time

                # Sentinel: If even a single round takes too long, it's the `t+1` we're looking for.
                if time_cost == 1:
                    break

                # Sentinel: If the current time_cost value (that was too large) is one
                # greater than the lower_bound, we know current time_cost is at `t+1`.
                if time_cost == lower_bound + 1:
                    break

                # Otherwise we know the current time_cost is at least two integers greater
                # than `t`. Our best candidate for `t` is lower_bound, but for all we know,
                # `t` might be a much greater value. So we continue binary search for `t+1`
                assert upper_bound is not None
                time_cost = IntArgon2TimeCost(math.floor((lower_bound + upper_bound) / 2))

        return IntArgon2TimeCost(time_cost), kd_time, master_key

    def determine_memory_cost(self,
                              password    : Password,
                              salt        : Argon2Salt,
                              time_cost   : IntArgon2TimeCost,
                              memory_cost : IntArgon2MemoryCost,
                              ) -> tuple[IntArgon2MemoryCost, BytesRawMasterKey]:
        """Determine suitable memory_cost value for Argon2id.

        If we reached this function, it means we found a `t+1` value for
        time_cost (explained in the `determine_time_cost` function). We
        therefore do a binary search on the amount of memory to use
        until we hit the desired key derivation time range.
        """
        step        : int = Argon2Literals.ARGON2_MEMORY_COST_STEP
        min_memory  : int = self.minimum_memory_cost
        lower_bound : int = min_memory
        upper_bound : int = memory_cost

        previous_memory_cost : O[int] = None

        min_time = Argon2KDTime.MIN_KEY_DERIVATION_TIME.value
        max_time = Argon2KDTime.MAX_KEY_DERIVATION_TIME.value

        while True:
            midpoint     = (lower_bound + upper_bound) // 2
            rounded_cost = self.round_memory_cost(midpoint=midpoint, step=step)
            memory_cost  = IntArgon2MemoryCost(min(upper_bound, max(lower_bound, rounded_cost)))

            if previous_memory_cost is not None:
                delta = abs(memory_cost - previous_memory_cost)
                if delta <= Argon2Literals.ARGON2_MEMORY_RESTART_MIN:
                    lower_bound = min_memory
                    upper_bound = self.get_available_memory()
                    previous_memory_cost = None
                    continue

            if self.__cost_progress_callback is not None:
                self.__cost_progress_callback('memory', memory_cost)
            master_key, kd_time = self.median_timed_key_derivation(password, salt, time_cost, memory_cost)

            previous_memory_cost = memory_cost

            # If we found a suitable memory_cost value, we accept the key and the memory_cost.
            if min_time <= kd_time <= max_time:
                return memory_cost, master_key

            # The search might fail e.g. if external CPU load causes delay in key
            # derivation, which causes the search to continue into wrong branch. In
            # such a situation the search is restarted. The binary search is problematic
            # with tight key derivation time target ranges, so if the search keeps
            # restarting, increasing MAX_KEY_DERIVATION_TIME (and thus expanding the
            # range) will help finding suitable memory_cost value faster. Increasing
            # MAX_KEY_DERIVATION_TIME slightly affects security (positively) and user
            # experience (negatively).
            if memory_cost == lower_bound or memory_cost == upper_bound:
                lower_bound = min_memory
                upper_bound = self.get_available_memory()

                previous_memory_cost = None
                continue

            if kd_time < min_time:
                lower_bound = memory_cost

            elif kd_time > max_time:
                upper_bound = memory_cost

        raise RuntimeError('Broke out of loop')

    def stage_replacement_login(self) -> DatabaseRekeying:
        """Store the new login record first without replacing the active verifier."""
        if self.__cached_data is None:
            raise CriticalError('Replacement login data is not available.')

        rekeying = DatabaseRekeying(self.__database.database_dir, self.__program_id)
        database = TFCUnencryptedDatabase(f'{DBName.LOGIN_DATA}_rekey_{rekeying.migration_id}', self.__program_id)
        database.store_database(self.__cached_data)
        return rekeying

    def _recover_rekeying(self, rekeying: DatabaseRekeying) -> None:
        """Unlock the replacement login without promoting any recovery files."""
        login = rekeying.directory / f'{self.__program_id}_{DBName.LOGIN_DATA}_rekey_{rekeying.migration_id}'
        if not login.exists():
            login = Path(self.__database.path_to_db)

        try:
            login_record = self.__database.read_database_file(str(login))
        except ValueError as error:
            raise RuntimeError('Replacement login database failed verification.') from error

        database_data = self.__database.validate_database(login_record)
        if database_data is None or len(database_data) != CompoundFieldLength.MASTERKEY_DB_SIZE:
            raise RuntimeError('Replacement login database failed verification.')

        self.__master_key = self.load_master_key(database_data=database_data)
        rekeying.complete(self.verify_rekeyed_database)

    def verify_rekeyed_database(self, path: Path) -> bool:
        """Authenticate a staged database using the replacement or recovered key."""
        # Live rekeying uses the cached key; startup recovery has already unlocked it.
        rekey = BoolRekeyDB(self.__cached_master_key is not None)
        key   = self._get_key(rekey)

        database_name = path.name.removeprefix(f'{self.__program_id}_').partition('_rekey_')[0]
        try:
            if database_name == DBName.LOGIN_DATA:
                # Bound the complete login record before checksum verification.
                login_record = self.__database.read_database_file(str(path))
                data = self.__database.validate_database(login_record)
                if data is None or len(data) != CompoundFieldLength.MASTERKEY_DB_SIZE:
                    return False
                if self.__cached_data is not None:
                    return data == self.__cached_data
                if self.__salt is None:
                    return False

                # After recovery, match every field used to derive the unlocked key.
                salt, key_hash, time_cost, memory_cost, parallelism = separate_headers(
                    data, [KeyLength.ARGON2_SALT, CryptoVarLength.BLAKE2_DIGEST,
                           FieldLength.ENCODED_INTEGER, FieldLength.ENCODED_INTEGER])
                return (salt == self.__salt.salt_bytes
                        and key_hash                  == blake2b(key.raw_bytes)
                        and bytes_to_int(time_cost)   == self.__time_cost
                        and bytes_to_int(memory_cost) == self.__memory_cost
                        and bytes_to_int(parallelism) == self.__parallelism)

            if database_name == DBName.MESSAGE_LOG:
                # Logs authenticate each fixed-size record, including the empty-log marker.
                with path.open('rb') as file:
                    ciphertext = file.read(CompoundFieldLength.ENC_LOG_ENTRY)
                    if not ciphertext:
                        return False
                    while ciphertext:
                        if len(ciphertext) != CompoundFieldLength.ENC_LOG_ENTRY:
                            return False
                        key.auth_and_decrypt(ciphertext)
                        ciphertext = file.read(CompoundFieldLength.ENC_LOG_ENTRY)
            else:
                # Other encrypted stores contain one authenticated ciphertext.
                max_bytes = encrypted_database_size_limit(database_name, self.__program_id)
                if max_bytes is None:
                    return False
                key.auth_and_decrypt(read_bounded_file(path, max_bytes))
        except (nacl.exceptions.CryptoError, OSError, ValidationError, ValueError):
            return False
        return True

    def replace_database_data(self, *, login_already_promoted: bool = False) -> None:
        """Store or use the promoted login record, then activate its key and verifier."""
        if self.__cached_data is not None:
            if (     self.__cached_master_key      is None
                  or self.__cached_master_key_hash is None
                  or self.__cached_salt            is None
                  or self.__cached_time_cost       is None
                  or self.__cached_memory_cost     is None
                  or self.__cached_parallelism     is None):
                raise CriticalError('Replacement master key data is not available.')

            if not login_already_promoted:
                self.__database.store_database(self.__cached_data)
            self.__master_key      = self.__cached_master_key
            self.__master_key_hash = self.__cached_master_key_hash
            self.__salt            = self.__cached_salt
            self.__time_cost       = self.__cached_time_cost
            self.__memory_cost     = self.__cached_memory_cost
            self.__parallelism     = self.__cached_parallelism

            self.__cached_master_key      = None
            self.__cached_master_key_hash = None
            self.__cached_salt            = None
            self.__cached_time_cost       = None
            self.__cached_memory_cost     = None
            self.__cached_parallelism     = None

        self.__cached_data = None

    def update_sender_key(self, queues: 'TxQueue') -> None:
        """Send the master key to sender-side processes."""
        key = self.__cached_master_key if self.__cached_master_key is not None else self._get_key()

        # The key-store update releases sender_loop from its rekeying wait.
        # Queue the other process-local key updates first so the sender cannot
        # resume packet processing with a stale local-key database key.
        queues.local_key_mgmt .put( (LocalKeyDBMgmt.UPDATE_MASTER_KEY, MasterKeyRekeying(key.raw_bytes)) )
        queues.log_writer_mgmt.put( (LogWriterMgmt .UPDATE_MASTER_KEY, MasterKeyRekeying(key.raw_bytes)) )
        queues.key_store_mgmt .put( (KeyDBMgmt     .UPDATE_MASTER_KEY, MasterKeyRekeying(key.raw_bytes)) )

    def load_master_key(self,
                        authenticate  : BoolAuthenticate = BoolAuthenticate(False),
                        *,
                        database_data : O[bytes]         = None,
                        ) -> SymmetricKey:
        """Derive the master key from password and salt.

        Load the salt, hash, and key derivation settings from the login
        database. Derive the purported master key from the salt and
        entered password. If the BLAKE2b hash of derived master key
        matches the hash in the login database, accept the derived
        master key.
        """
        if database_data is None:
            database_data = self.__database.load_database()

        if len(database_data) != CompoundFieldLength.MASTERKEY_DB_SIZE:
            raise CriticalError(f'Invalid {self.__database.database_name} database size.')

        salt_bytes, key_hash, time_bytes, memory_bytes, parallelism_bytes \
            = separate_headers(database_data, [KeyLength.ARGON2_SALT, CryptoVarLength.BLAKE2_DIGEST,
                                               FieldLength.ENCODED_INTEGER, FieldLength.ENCODED_INTEGER])

        salt        = Argon2Salt           ( salt_bytes                      )
        time_cost   = IntArgon2TimeCost    ( bytes_to_int(time_bytes)        )
        memory_cost = IntArgon2MemoryCost  ( bytes_to_int(memory_bytes)      )
        parallelism = IntArgon2Parallelism ( bytes_to_int(parallelism_bytes) )

        while True:
            password = self._get_password()

            self._require_derivation_memory(memory_cost)
            purp_key = argon2_kdf(password, salt, time_cost, memory_cost, parallelism)

            if blake2b(purp_key) == key_hash:
                self.__master_key_hash = BytesMasterKeyHash(key_hash)
                self.__salt            = salt
                self.__time_cost       = time_cost
                self.__memory_cost     = memory_cost
                self.__parallelism     = parallelism
                return SymmetricKey(purp_key)

            if authenticate or self.__password_provider is not None:
                raise InvalidPassword('Authentication failed.')

    def _new_password(self, purpose: str = 'master password') -> Password:
        """Return a new password from GUI provider or terminal prompt."""
        if self.__password_provider is not None:
            return self.__password_provider(purpose)

        raise CriticalError('Password provider is required.')

    def _get_password(self, purpose: str = 'master password') -> Password:
        """Return a login password from GUI provider or terminal prompt."""
        if self.__password_provider is not None:
            return self.__password_provider(purpose)

        raise CriticalError('Password provider is required.')

    def authenticate_action(self) -> bool:
        """Authenticate a protected action."""
        if self.__salt is None:
            raise CriticalError('Salt has not been set.')
        if self.__time_cost is None:
            raise CriticalError('Time cost has not been set.')
        if self.__memory_cost is None:
            raise CriticalError('Memory cost has not been set.')
        if self.__parallelism is None:
            raise CriticalError('Parallelism has not been set.')
        if self.__master_key_hash is None:
            raise CriticalError('Master key has not been set.')

        try:
            password = self._get_password()
        except (EOFError, KeyboardInterrupt):
            raise SoftError('Authentication aborted.') from None

        self._require_derivation_memory(self.__memory_cost)
        purp_key = argon2_kdf(password,
                             self.__salt,
                             self.__time_cost,
                             self.__memory_cost,
                             self.__parallelism)

        # `secrets.compare_digest` is constant time, but comparing hashes provides defense in depth.
        return secrets.compare_digest(blake2b(purp_key), self.__master_key_hash)

    def authenticate_password(self, password: str) -> bool:
        """Return True if password authenticates the current master key."""
        original_provider = self.__password_provider
        self.__password_provider = lambda _purpose: Password(password)

        try:
            return self.authenticate_action()
        finally:
            self.__password_provider = original_provider

    def create_replacement_key_from_password(self,
                                             password          : str,
                                             progress_callback : O[Callable[[int, int, int, int, int], None]] = None,
                                             ) -> None:
        """Create a cached replacement master key from password."""
        original_provider                   = self.__password_provider
        original_progress_callback          = self.__derivation_progress_callback
        self.__password_provider            = lambda _purpose: Password(password)
        self.__derivation_progress_callback = progress_callback

        try:
            self.new_master_key(replace=BoolReplaceDB(False))
        finally:
            self.__password_provider = original_provider
            self.__derivation_progress_callback = original_progress_callback
