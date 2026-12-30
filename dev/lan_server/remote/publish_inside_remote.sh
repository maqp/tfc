#!/usr/bin/env bash

# TFC - Onion-routed, endpoint secure messaging system
# Copyright (C) 2013-2027  Markus Ottela
#
# This file is part of TFC.
# TFC is free software: you can redistribute it and/or modify it under the terms
# of the GNU General Public License as published by the Free Software Foundation,
# either version 3 of the License, or (at your option) any later version. TFC is
# distributed in the hope that it will be useful, but WITHOUT ANY WARRANTY; without
# even the implied warranty of MERCHANTABILITY or FITNESS FOR A PARTICULAR PURPOSE.
# See the GNU General Public License for more details. You should have received a
# copy of the GNU General Public License along with TFC. If not, see
# <https://www.gnu.org/licenses/>.
#
# ---
# This script is uploaded by install_lan_server_remotely.sh to the secondary computer running the LAN Git server.
#
# The development is done on the main-repo where
#   1. The local repo contains the code being worked on, and where
#   2. The remote repo is on github.com/maqp/tfc.
#
# The install testing is done on a separate installer-test-repo, where
#   1. The local  installer-test-repo sits on the      secondary computer  that also runs the Dulwich server.
#   2. The remote installer-test-repo sits on the same secondary computer, inside         the Dulwich server.
#
# The release pipeline first syncs TFC's working tree
#   * From the local main-repo of development computer
#   * To   the local installer-test-repo on the secondary computer.
#
# Once that's done, this script runs on the secondary computer. It
#   1. Creates a new commit on local installer-test-repo if necessary.
#   2. Creates a detached signature for install_dev.sh from that commit using the secondary computer's dev-only PGP key.
#   3. Pushes the latest commit to the remote installer-test-repo
#   4. Updates the installer, its signature, and the public key files on the Dulwich server's available files that are downloaded via
#       http://192.168.1.8:5002/maqp/tfc.git/install/install.sh
#       http://192.168.1.8:5002/maqp/tfc.git/install/install.sh.asc
#       http://192.168.1.8:5002/maqp/tfc.git/install/pubkey.gpg


# ┌────────────────────┐
# │ Release publishing │
# └────────────────────┘

publish_installer() {
    # Replace the served bundle with files signed successfully on this machine.

    local bundle_dir="$1"
    local server_home="$2"
    local installer_home="$3"
    local file_name

    for file_name in install.sh install.sh.asc pubkey.gpg; do
        install -m 644 "${bundle_dir}/${file_name}" "${server_home}/${file_name}"
    done
    install -m 644 "${bundle_dir}/install.sh" "${installer_home}/install_dev.sh"
    install -m 644 "${bundle_dir}/install.sh" "${installer_home}/install_tfc.sh"
}

sign_installer() {
    # Sign the installer with the server's GPG key and export its public key.

    local installer="$1"
    local bundle_dir="$2"
    local signing_key="$3"

    install -m 644 "${installer}" "${bundle_dir}/install.sh" || return
    gpg --batch --yes --local-user "${signing_key}" --armor --detach-sign \
        --output "${bundle_dir}/install.sh.asc" "${bundle_dir}/install.sh" || return
    gpg --batch --export "${signing_key}" > "${bundle_dir}/pubkey.gpg" || return
    if [[ ! -s "${bundle_dir}/pubkey.gpg" ]]; then
        echo 'GPG did not export the server signing public key.' >&2
        return 1
    fi
    gpgv --keyring "${bundle_dir}/pubkey.gpg" "${bundle_dir}/install.sh.asc" "${bundle_dir}/install.sh"
}

commit_release() {
    # Commit synced files when they change.

    local staging_root="$1"

    git -C "${staging_root}" add -A
    if git -C "${staging_root}" diff --cached --quiet; then
        return
    fi

    git -C "${staging_root}" commit --no-gpg-sign -m 'Development release'
}


# ┌──────┐
# │ Main │
# └──────┘

main() (
    # 1. Read the server paths and signing key selected during installation.
    # 2. Commit the source files synced into the local installer-test-repo.
    # 3. Sign the installer from that exact commit in a temporary directory.
    # 4. Push the commit to the remote installer-test-repo on this machine.
    # 5. Publish the signed installer and print its public-key hash and commit ID.

    set -euo pipefail
    local script_dir
    local bundle_dir
    local SERVER_HOME STAGING_ROOT BARE_REPO SIGNING_KEY INSTALLER_HOME

    script_dir="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)"
    source "${script_dir}/publish.conf"
    bundle_dir="$(mktemp -d "${SERVER_HOME}/release.XXXXXXXX")"
    trap 'rm -rf -- "${bundle_dir}"' EXIT

    commit_release "${STAGING_ROOT}"
    git -C "${STAGING_ROOT}" show HEAD:dev/install_dev.sh > "${bundle_dir}/committed-installer.sh"
    git -C "${STAGING_ROOT}" show HEAD:dev/lan_server/remote/server.py > "${bundle_dir}/server.py"
    sign_installer "${bundle_dir}/committed-installer.sh" "${bundle_dir}" "${SIGNING_KEY}"

    # Use the explicit local path, regardless of any fetch remote configuration.
    git -C "${STAGING_ROOT}" push "${BARE_REPO}" HEAD
    publish_installer "${bundle_dir}" "${SERVER_HOME}" "${INSTALLER_HOME}"
    install -m 644 "${bundle_dir}/server.py" "${SERVER_HOME}/server.py"
    b2sum "${SERVER_HOME}/pubkey.gpg"
    git -C "${STAGING_ROOT}" rev-parse HEAD
)

if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
    main "$@"
fi
