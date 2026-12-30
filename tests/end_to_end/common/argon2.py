"""Keep real Argon2 derivation inexpensive and deterministic in GUI journeys."""

from collections.abc import Iterator
from contextlib import contextmanager
from types import SimpleNamespace
from unittest.mock import patch

from src.common.crypto.algorithms.argon2 import argon2_kdf
from src.common.crypto.argon2_salt import Argon2Salt
from src.common.crypto.password import Password
from src.common.statics import Argon2KDTime, Argon2Literals
from src.common.types_custom import BytesRawMasterKey, IntArgon2MemoryCost, IntArgon2Parallelism, IntArgon2TimeCost
from src.database.db_masterkey import MasterKey


TEST_ARGON2_MEMORY_COST  = IntArgon2MemoryCost(1024)
TEST_ARGON2_MEMORY_LIMIT = IntArgon2MemoryCost(2 * 1024)


@contextmanager
def small_argon2_costs(*, minimum_memory: bool = False) -> Iterator[None]:
    """Derive real master keys and PSK encryption keys at low test costs."""
    def derive_master_key(password    : Password,
                          salt        : Argon2Salt,
                          time_cost   : IntArgon2TimeCost,
                          memory_cost : IntArgon2MemoryCost,
                          parallelism : IntArgon2Parallelism,
                          ) -> bytes:
        """Use the saved cost only when it fits the E2E memory limit."""
        # Changing a saved cost would derive a different key and break login.
        if memory_cost > TEST_ARGON2_MEMORY_LIMIT:
            raise ValueError(f'E2E login requests {memory_cost} KiB of Argon2 memory. '
                             f'The test limit is {TEST_ARGON2_MEMORY_LIMIT} KiB.')
        return argon2_kdf(password, salt, time_cost, memory_cost, parallelism)

    def benchmark(master_key  : MasterKey,
                  password    : Password,
                  salt        : Argon2Salt,
                  time_cost   : IntArgon2TimeCost,
                  memory_cost : IntArgon2MemoryCost,
                  ) -> tuple[BytesRawMasterKey, float]:
        """Derive a real key and report a fixed calibration time for GUI tests."""
        key, _elapsed = MasterKey.timed_key_derivation(
            password, salt, time_cost, memory_cost, master_key.calibration_parallelism)
        # Calibration itself is covered by MasterKey unit tests, not GUI timing.
        return key, Argon2KDTime.MIN_KEY_DERIVATION_TIME.value

    # Keep the exported and imported costs identical while using inexpensive defaults.
    psk_costs = SimpleNamespace(ARGON2_PSK_TIME_COST  = 1,
                               ARGON2_PSK_MEMORY_COST = 128 * 1024,
                               ARGON2_PSK_PARALLELISM = 1)

    # Argon2's minimum memory requires a single lane.
    reported_memory = (IntArgon2MemoryCost(Argon2Literals.ARGON2_MIN_MEMORY_COST)
                       if minimum_memory else TEST_ARGON2_MEMORY_COST)
    cpu_count       = Argon2Literals.ARGON2_MIN_PARALLELISM if minimum_memory else 2
    with patch('src.database.db_settings.Argon2Literals', psk_costs), \
         patch('src.database.db_masterkey.argon2_kdf', new=derive_master_key), \
         patch.object(MasterKey, 'get_available_memory', return_value=reported_memory), \
         patch('src.database.db_masterkey.multiprocessing.cpu_count', return_value=cpu_count), \
         patch.object(MasterKey, 'median_timed_key_derivation', autospec=True, side_effect=benchmark):
        yield
