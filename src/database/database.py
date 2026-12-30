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

import os

from typing import Optional as O, TYPE_CHECKING

import nacl.exceptions

from src.common.crypto.algorithms.blake2b import blake2b
from src.common.exceptions import CriticalError, ValidationError
from src.common.statics import CompoundFieldLength, CryptoVarLength, DatabaseLiterals, DataDir, DBName, LOGIN_DATABASE_MARKER, ProgramID
from src.common.types_custom import BoolRekeyDB, BoolReplaceDB
from src.common.utils.io import ensure_private_dir, get_working_dir, private_file_opener, read_bounded_file
from src.common.utils.strings import separate_trailer
from src.database.rekeying import DatabaseRekeying
from src.database.size_limits import encrypted_database_size_limit

if TYPE_CHECKING:
    from src.common.crypto.keys.keys_asymmetric_onion_service import OnionPublicKeyProfile
    from src.common.crypto.keys.keys_symmetric import BufferKey
    from src.database.db_masterkey import MasterKey


def profile_buffer_database_name(database_name: str, profile_pub_key: 'OnionPublicKeyProfile') -> str:
    """Namespace a Relay BufferKey database by its public local-profile identity."""
    return f'{database_name}_{profile_pub_key.public_bytes_raw.hex()}'


class TFCDatabase:
    """
    Base-class for TFC's simple atomic databases.
    """

    def __init__(self,
                 database_name : str,
                 program_id    : 'ProgramID'
                 ) -> None:
        """Create new TFCDatabase object."""
        self.__database_name = database_name
        self.__program_id    = program_id

        ensure_private_dir(self.database_dir)


    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                            File Names and Paths                           │
    # └───────────────────────────────────────────────────────────────────────────┘

    @property
    def program_id(self) -> 'ProgramID':
        """Return the owning program identifier."""
        return self.__program_id

    @property
    def raw_database_name(self) -> str:
        """Return the unprefixed database name."""
        return self.__database_name

    @property
    def database_name(self) -> str:
        """Return the database name."""
        return f'{self.__program_id}_{self.__database_name}'

    @property
    def database_dir(self) -> str:
        """Return the database directory."""
        return f'{get_working_dir()}/{DataDir.USER_DATA}'

    @property
    def path_to_db(self) -> str:
        """Return the path to the database."""
        return f'{self.database_dir}/{self.database_name}'

    @property
    def path_to_temp_db(self) -> str:
        """Return the path to the temporary database used when replacing database."""
        return f'{self.path_to_db}_temp'

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                            Database Protection                            │
    # └───────────────────────────────────────────────────────────────────────────┘

    @property
    def max_bytes(self) -> O[int]:
        """Return the default file-size ceiling, if the database format defines one."""
        return None

    def protect_database(self, data_to_write: bytes) -> bytes:
        """Protect the database."""
        raise NotImplementedError

    def validate_database(self,
                          file_data  : bytes,
                          path_to_db : O[str] = None
                          ) -> O[bytes]:
        """Validate the database content integrity."""
        raise NotImplementedError

    def verify_file(self,
                    path_to_file : str,
                    *,
                    max_bytes    : O[int] = None,
                    ) -> bool:
        """Verify integrity of database content."""
        try:
            purp_data = self.read_database_file(path_to_file, max_bytes=max_bytes)
        except (FileNotFoundError, ValueError):
            return False

        return self.validate_database(purp_data) is not None

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                             Store to Database                             │
    # └───────────────────────────────────────────────────────────────────────────┘

    def store_database(self,
                       data_to_write : bytes,
                       replace       : BoolReplaceDB = BoolReplaceDB(True)
                       ) -> None:
        """Encrypt and store data into database."""
        ensure_private_dir(self.database_dir)

        protected_data = self.protect_database(data_to_write)

        self.ensure_temp_write(protected_data)

        if replace:
            self.replace_database()

    def ensure_temp_write(self, ct_bytes: bytes) -> None:
        """Verify a temporary database and persist its directory entry for recovery."""
        self.write_to_file(self.path_to_temp_db, ct_bytes)

        retries = 0
        while not self.verify_file(self.path_to_temp_db, max_bytes=len(ct_bytes)):
            retries += 1
            if retries >= DatabaseLiterals.DB_WRITE_RETRY_LIMIT:
                raise CriticalError(f"Writing to database '{self.path_to_temp_db}' failed after {retries} retries.")

            self.write_to_file(self.path_to_temp_db, ct_bytes)

        self._sync_directory()

    @staticmethod
    def write_to_file(path_to_file: str, data: bytes) -> None:
        """Write data to file."""
        with open(path_to_file, 'wb+', opener=private_file_opener) as f:
            f.write(data)

            # Write data from program buffer to operating system buffer.
            f.flush()

            # Run the fsync syscall to ensure operating system buffer is
            # synchronized with storage device, i.e. write the data on disk.
            # https://docs.python.org/3/library/os.html#os.fsync
            # http://man7.org/linux/man-pages/man2/fdatasync.2.html
            os.fsync(f.fileno())

    def _sync_directory(self) -> None:
        """Persist database directory entries before reporting a write complete."""
        descriptor = os.open(self.database_dir, os.O_RDONLY | os.O_DIRECTORY)
        try:
            os.fsync(descriptor)
        finally:
            os.close(descriptor)

    def replace_database(self) -> None:
        """Replace the database with the temporary database.

        Replace the original file with a temp file. (`os.replace` is atomic as per
        POSIX requirements): https://docs.python.org/3/library/os.html#os.replace
        """
        if os.path.isfile(self.path_to_temp_db):
            os.replace(self.path_to_temp_db, self.path_to_db)
            self._sync_directory()

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                               Load Database                               │
    # └───────────────────────────────────────────────────────────────────────────┘

    def load_database(self, *, max_bytes: O[int] = None) -> bytes:
        """Load data from database.

        This function first checks if a temporary file exists from
        previous session. The integrity of the temporary file is
        verified with the Poly1305 MAC before the database is
        replaced.

        The function then reads the up-to-date database content
        and decrypts it. A supplied byte ceiling applies to both
        the temporary file and the active file before authentication.
        """
        if os.path.isfile(self.path_to_temp_db):
            if self.verify_file(self.path_to_temp_db, max_bytes=max_bytes):
                self.replace_database()
            else:
                # If temp file is not authentic, the file is most likely corrupt, so
                # we delete it and continue using the old file to ensure atomicity.
                try:
                    os.remove(self.path_to_temp_db)
                except FileNotFoundError:
                    pass

        return self.load_committed_database(max_bytes=max_bytes)

    def load_committed_database(self, *, max_bytes: O[int] = None) -> bytes:
        """Read and authenticate the active file without touching a pending write."""
        try:
            database_data = self.read_database_file(self.path_to_db, max_bytes=max_bytes)
        except ValueError:
            raise CriticalError(f'Invalid data in database {self.path_to_db}')

        validated_data = self.validate_database(database_data, self.path_to_db)
        if validated_data is None:
            raise CriticalError(f'Invalid data in database {self.path_to_db}')

        return validated_data

    def read_database_file(self,
                           path      : str,
                           *,
                           max_bytes : O[int] = None,
                           ) -> bytes:
        """Read a protected database record before validating its contents."""
        if max_bytes is None:
            max_bytes = self.max_bytes
        if max_bytes is not None:
            return read_bounded_file(path, max_bytes)
        with open(path, 'rb') as file:
            return file.read()


# ----------------------------------------------------------------------------------------------------------------------


class TFCBufferKeyDatabase(TFCDatabase):
    """Encrypted database protected with Relay BufferKey."""

    def __init__(self,
                 database_name : str,
                 buffer_key    : 'BufferKey',
                 program_id    : 'ProgramID'
                 ) -> None:
        """Create new BufferKey-protected database."""
        super().__init__(database_name, program_id)
        self.__buffer_key = buffer_key

    def protect_database(self, data_to_write: bytes) -> bytes:
        """Protect the database with the Relay BufferKey."""
        return self.__buffer_key.encrypt_and_sign(data_to_write)

    def validate_database(self,
                          file_data  : bytes,
                          path_to_db : O[str] = None
                          ) -> O[bytes]:
        """Validate and decrypt the database."""
        try:
            return self.__buffer_key.auth_and_decrypt(file_data, database=path_to_db or '')
        except (nacl.exceptions.CryptoError, ValidationError):
            if path_to_db is None:
                return None
            raise CriticalError(f'Invalid data in database {path_to_db}')


# ----------------------------------------------------------------------------------------------------------------------


class TFCEncryptedDatabase(TFCDatabase):
    """Encrypted TFC database."""

    def __init__(self,
                 database_name : str,
                 master_key    : 'MasterKey',
                 program_id    : 'ProgramID',
                 rekey         : BoolRekeyDB = BoolRekeyDB(False)
                 ) -> None:
        """Create new TFCEncryptedDatabase object."""
        super().__init__(database_name, program_id)

        self.__master_key    : 'MasterKey'         = master_key
        self.__rekey_db      : BoolRekeyDB         = rekey
        self.__staged_update : O[DatabaseRekeying] = None

    def set_database_key(self, master_key: 'MasterKey') -> None:
        """Set the database encryption key."""
        self.__master_key = master_key

    @property
    def max_bytes(self) -> O[int]:
        """Return the native ciphertext ceiling for loading and recovery."""
        return encrypted_database_size_limit(self.raw_database_name, self.program_id)

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                            File Names and Paths                           │
    # └───────────────────────────────────────────────────────────────────────────┘

    @property
    def rekey_filename(self) -> str:
        """Return the rekey filename."""
        return f'{self.database_name}_rekey'

    @property
    def path_to_rekey_db(self) -> str:
        """Return the path to the rekey database."""
        return f'{self.database_dir}/{self.rekey_filename}'

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                            Database Protection                            │
    # └───────────────────────────────────────────────────────────────────────────┘

    def protect_database(self, data_to_write: bytes) -> bytes:
        """Protect the database"""
        return self.__master_key.encrypt_and_sign(data_to_write, rekey=self.__rekey_db)

    def validate_database(self, file_data: bytes, path_to_db: O[str]=None) -> O[bytes]:
        """Validate the database."""
        try:
            if path_to_db is None:
                return self.__master_key.auth_and_decrypt(file_data, rekey=self.__rekey_db)
            return self.__master_key.auth_and_decrypt(file_data, database=path_to_db, rekey=self.__rekey_db)
        except (nacl.exceptions.CryptoError, ValidationError):
            if path_to_db is None:
                return None
            raise CriticalError(f'Invalid data in database {path_to_db}')

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                                  Rekeying                                 │
    # └───────────────────────────────────────────────────────────────────────────┘

    def rekey_to_temp_db(self,
                         new_master_key : 'MasterKey',
                         data_to_write  : bytes,
                         *,
                         migration_id   : O[str] = None,
                         ) -> None:
        """Rekey the database to a temporary file."""
        database_name = f'{self.raw_database_name}_rekey'
        if migration_id is not None:
            database_name += f'_{migration_id}'

        rekey_database = TFCEncryptedDatabase(database_name,
                                              new_master_key,
                                              self.program_id,
                                              rekey=BoolRekeyDB(True))

        rekey_database.store_database(data_to_write=data_to_write)

    def migrate_to_rekeyed_db(self) -> None:
        """Migrate to the rekeyed database."""
        os.replace(self.path_to_rekey_db, self.path_to_db)

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                          Contact Key Installation                         │
    # └───────────────────────────────────────────────────────────────────────────┘

    def begin_key_exchange(self, migration: O[DatabaseRekeying] = None) -> DatabaseRekeying:
        """Redirect Receiver contact/key writes into one recoverable staged pair."""
        if (self.program_id != ProgramID.RX
                or self.raw_database_name not in (DBName.CONTACTS, DBName.KEY_STORE)
                or self.__staged_update is not None):
            raise RuntimeError('Invalid contact key database staging operation.')
        if migration is None:
            migration = DatabaseRekeying(self.database_dir, self.program_id)
        if str(migration.directory) != self.database_dir or migration.program_id != self.program_id:
            raise RuntimeError('Contact and key databases must share a directory and program.')

        self.__staged_update = migration
        return migration

    def end_key_exchange(self) -> None:
        """Restore ordinary writes after contact/key installation has stopped."""
        self.__staged_update = None

    def begin_profile_update(self, migration: DatabaseRekeying) -> None:
        """Stage Receiver profile/group writes beside the contact/key partitions."""
        if (self.program_id != ProgramID.RX
                or self.raw_database_name not in (DBName.ONION_DB, DBName.GROUPS)
                or self.__staged_update is not None
                or str(migration.directory) != self.database_dir
                or migration.program_id != self.program_id):
            raise RuntimeError('Invalid profile database staging operation.')
        self.__staged_update = migration

    def end_profile_update(self) -> None:
        """Restore ordinary profile/group writes after the update has stopped."""
        self.__staged_update = None

    def begin_contact_capacity_update(self, migration: DatabaseRekeying) -> None:
        """Stage Receiver settings beside the resized contact/key partitions."""
        if (self.program_id != ProgramID.RX
                or self.raw_database_name != DBName.SETTINGS
                or self.__staged_update is not None
                or str(migration.directory) != self.database_dir
                or migration.program_id != self.program_id):
            raise RuntimeError('Invalid contact capacity settings staging operation.')
        self.__staged_update = migration

    def end_contact_capacity_update(self) -> None:
        """Restore ordinary settings writes after the capacity update has stopped."""
        self.__staged_update = None

    def store_database(self,
                       data_to_write : bytes,
                       replace       : BoolReplaceDB = BoolReplaceDB(True),
                       ) -> None:
        """Write normally or stage encrypted data for the active Receiver update."""
        if self.__staged_update is None:
            super().store_database(data_to_write, replace)
            return

        database_name = f'{self.raw_database_name}_rekey_{self.__staged_update.migration_id}'
        staged_db     = TFCEncryptedDatabase(database_name, self.__master_key, self.program_id)
        staged_db.store_database(data_to_write, replace)



# ----------------------------------------------------------------------------------------------------------------------


class TFCUnencryptedDatabase(TFCDatabase):
    """
    The unencrypted database is used for storing login data.
    """

    @property
    def max_bytes(self) -> O[int]:
        """Return the login-record ceiling, including its marker and checksum."""
        if self.raw_database_name.partition('_rekey_')[0] != DBName.LOGIN_DATA:
            return None
        return (CompoundFieldLength.MASTERKEY_DB_SIZE
                + len(LOGIN_DATABASE_MARKER) + CryptoVarLength.BLAKE2_DIGEST)

    def read_database_file(self,
                           path      : str,
                           *,
                           max_bytes : O[int] = None,
                           ) -> bytes:
        """Bound login records to their fields, export marker, and checksum."""
        login_size = self.max_bytes
        if login_size is not None:
            max_bytes = login_size if max_bytes is None else min(login_size, max_bytes)
        return super().read_database_file(path, max_bytes=max_bytes)

    # ┌───────────────────────────────────────────────────────────────────────────┐
    # │                            Database Protection                            │
    # └───────────────────────────────────────────────────────────────────────────┘

    def protect_database(self, data_to_write: bytes) -> bytes:
        """Prefix login files for export detection and checksum the complete record."""
        if self.raw_database_name.partition('_rekey_')[0] == DBName.LOGIN_DATA:
            data_to_write = LOGIN_DATABASE_MARKER + data_to_write
        return data_to_write + blake2b(data_to_write)

    def validate_database(self,
                          file_data  : bytes,
                          path_to_db : O[str] = None
                          ) -> O[bytes]:
        """Verify the checksum and require the marker before returning login fields."""

        purp_data, digest = separate_trailer(file_data, CryptoVarLength.BLAKE2_DIGEST)

        if blake2b(purp_data) == digest:
            if self.raw_database_name.partition('_rekey_')[0] != DBName.LOGIN_DATA:
                return purp_data
            if purp_data.startswith(LOGIN_DATABASE_MARKER):
                return purp_data[len(LOGIN_DATABASE_MARKER):]
        if path_to_db is None:
            return None
        raise CriticalError(f'Invalid data in database {path_to_db}')
