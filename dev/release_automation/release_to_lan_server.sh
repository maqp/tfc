#!/usr/bin/env bash

# TFC - Onion-routed, endpoint secure messaging system
# Copyright (C) 2013-2027  Markus Ottela
#
# This file is part of TFC.
#
# TFC is free software: you can redistribute it and/or modify it under the terms
# of the GNU General Public License as published by the Free Software Foundation,
# either version 3 of the License, or (at your option) any later version.
#
# TFC is distributed in the hope that it will be useful, but WITHOUT ANY WARRANTY;
# without even the implied warranty of MERCHANTABILITY or FITNESS FOR A PARTICULAR
# PURPOSE. See the GNU General Public License for more details.
#
# You should have received a copy of the GNU General Public License
# along with TFC. If not, see <https://www.gnu.org/licenses/>.
#
# Publish a development release to the TFC LAN Git server.
#
# Add this alias to ~/.bashrc to run the release as lan_deploy_tfc.
# alias lan_deploy_tfc='"$HOME/PycharmProjects/tfc/dev/release_automation/release_to_lan_server.sh"'

# Stop on unexpected command failures, including a failed step in a pipe.
set -euo pipefail

# Load the shared release functions from the same directory as this script.
# shellcheck source=dev/release_automation/run_pre_release_checks.sh
source "$(dirname -- "${BASH_SOURCE[0]}")/run_pre_release_checks.sh"

# ┌───────────────────────┐
# │ Release configuration │
# └───────────────────────┘

LAN_SERVER='maqp@192.168.1.8'
LAN_SOURCE_DIR='/home/maqp/tfc_dev_server/tfc_rsynced'
LAN_SERVER_DIR='/home/maqp/tfc_dev_server/git_server'

# Use the same SSH command for running commands and copying files.
# -F /dev/null tells SSH to ignore local configuration files.
LAN_SSH=(ssh -F /dev/null)

# Replace only these paths in the server's copy of the project.
LAN_RELEASE_PATHS=(
    assets
    dev
    install
    reed_solomon
    src
    tests
    scripts
    .gitignore
    .mypy.ini
    pytest.ini
    README.md
    LICENSE-3RD-PARTY.md
    LICENSE.md
    tfc-local-test.py
    tfc-transmitter.py
    tfc-relay.py
    tfc-receiver.py
)


# ┌───────────────────────────────────────────────────────────────────────────┐
# │                                  Helpers                                  │
# └───────────────────────────────────────────────────────────────────────────┘

run_on_lan_server() {
    # Run a shell command on the LAN server over SSH.
    "${LAN_SSH[@]}" "${LAN_SERVER}" "$1"
}


# ┌───────────────────────────────────────────────────────────────────────────┐
# │                          Prepare the LAN release                          │
# └───────────────────────────────────────────────────────────────────────────┘

update_rust_dependencies() {
    local manifest_path="$1"

    print_step 'Updating Reed-Solomon dependencies'
    if cargo upgrade --help >/dev/null 2>&1; then
        cargo upgrade --manifest-path "${manifest_path}" || return
    else
        echo 'cargo upgrade unavailable; keeping Cargo.toml version constraints.'
    fi
    cargo update --manifest-path "${manifest_path}"
}

publish_lan_wiki() {
    TFC_LAN_WIKI_SERVER="${LAN_SERVER}" bash "${PROJECT_ROOT}/dev/release_automation/release_wiki_to_lan_server.sh"
}


# ┌───────────────────────────────────────────────────────────────────────────┐
# │                       Copy the project to the server                      │
# └───────────────────────────────────────────────────────────────────────────┘

clear_lan_release_paths() {
    # Remove the old release files before copying the new ones.
    local quoted_paths
    local path

    # Include two paths used by older releases. Leave the root .git folder alone.
    local -a old_paths=("${LAN_SOURCE_DIR}/qubes" "${LAN_SOURCE_DIR}/DEVELOPMENT-ONE-LINERS.md")
    for path in "${LAN_RELEASE_PATHS[@]}"; do
        old_paths+=("${LAN_SOURCE_DIR}/${path}")
    done

    # Quote each path for the shell SSH starts on the server.
    printf -v quoted_paths '%q ' "${old_paths[@]}"
    run_on_lan_server "rm -rf -- ${quoted_paths}"
}

create_lan_source_directory() {
    # Create the folder where the server puts the uploaded project files.
    local remote_command
    printf -v remote_command 'mkdir -p -- %q' "${LAN_SOURCE_DIR}"
    run_on_lan_server "${remote_command}"
}

copy_lan_release_paths() {
    # Send the selected paths, leaving build output and local signing files behind.
    local destination="${LAN_SERVER}:${LAN_SOURCE_DIR}/"

    # Pass the list of paths to rsync on standard input.
    printf '%s\n' "${LAN_RELEASE_PATHS[@]}" \
        | rsync --rsh="${LAN_SSH[*]}" --archive --verbose --compress --recursive --progress --delete \
            --exclude='reed_solomon/target/' \
            --exclude='__pycache__/' \
            --exclude='*.pyc' \
            --exclude='.git/' \
            --exclude='dev/install_dev.sh.asc' \
            --exclude='dev/pubkey.gpg' \
            --exclude='wiki-test-signing-key.asc' \
            --files-from=- "${PROJECT_ROOT}/" "${destination}"
}

sync_lan_release_source() {
    # Replace the server's release files with the checked local copies.
    clear_lan_release_paths
    create_lan_source_directory
    copy_lan_release_paths
}


# ┌───────────────────────────────────────────────────────────────────────────┐
# │                         Publish the test installer                        │
# └───────────────────────────────────────────────────────────────────────────┘

publish_lan_installer() {
    # Update the publisher and let the server commit, sign, and publish the release.
    local uploaded_publisher="${LAN_SOURCE_DIR}/dev/lan_server/remote/publish_inside_remote.sh"
    local server_publisher="${LAN_SERVER_DIR}/publish_inside_remote.sh"
    local remote_command

    # Run the publisher only if the server copied the new script into place.
    printf -v remote_command 'install -m 644 -- %q %q && bash %q' \
        "${uploaded_publisher}" "${server_publisher}" "${server_publisher}"
    run_on_lan_server "${remote_command}"
}


# ┌───────────────────────────────────────────────────────────────────────────┐
# │                            Run the LAN release                            │
# └───────────────────────────────────────────────────────────────────────────┘

main() {
    cd "${PROJECT_ROOT}"
    trap cleanup_release_directory EXIT
    trap 'exit 130' INT
    trap 'exit 143' TERM
    # shellcheck disable=SC2034  # Used by the sourced release helpers and cleanup.
    RELEASE_WORKDIR="$(mktemp -d -t tfc-release.XXXXXXXX)"
    create_release_environment

    # Comment out any dependency update to keep its current pins.
    update_python_requirements
    update_uv_pins
    update_rust_dependencies "${PROJECT_ROOT}/reed_solomon/Cargo.toml"

    test_requirement_files_with_pinned_hashes
    run_unit_tests
    update_installer_digests
    print_step 'Local release preparation completed successfully'

    sync_lan_release_source
    publish_lan_wiki
    publish_lan_installer
}


# Start the release only when the file is run directly.
if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
    main
fi
