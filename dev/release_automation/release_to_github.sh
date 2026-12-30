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
# Check the TFC release and publish it to GitHub. If the installer needs a new
# signature, send it through Wormhole and choose the returned signature in Zenity.

# Stop on unexpected command failures or unset variables.
set -euo pipefail

# Load the shared release functions from the same directory as this script.
# shellcheck source=dev/release_automation/run_pre_release_checks.sh
source "$(dirname -- "${BASH_SOURCE[0]}")/run_pre_release_checks.sh"

# ┌───────────────────────┐
# │ Release configuration │
# └───────────────────────┘
GITHUB_RELEASE_URL='git@github.com:maqp/tfc.git'
GITHUB_RELEASE_REF='refs/heads/master'
GITHUB_INSTALLER_SIGNING_KEY='5525700B747C6DDF8C11678851855308162083A3'
GITHUB_SOURCE_ROOT="${PROJECT_ROOT}"


# ┌───────────────────────────────────────────────────────────────────────────┐
# │                                  Helpers                                  │
# └───────────────────────────────────────────────────────────────────────────┘

read_installer_signing_key() {
    # Read the installer key from the environment, Git config, or the default above.
    local installer_key
    installer_key="${TFC_GITHUB_SIGNING_KEY:-$(git config --local --default '' --get tfc.githubSigningKey)}" || return
    printf '%s\n' "${installer_key:-${GITHUB_INSTALLER_SIGNING_KEY}}"
}

check_gpgv_is_installed() {
    # Check that gpgv is installed before waiting for a signature.
    gpgv --version >/dev/null
}

read_commit_id() {
    # Print the commit ID for the project files in the given folder.
    git -C "$1" rev-parse HEAD
}

set_release_temp_directory() {
    # Use ~/.cache/tfc unless TMPDIR is set. Some systems keep /tmp in RAM.
    export TMPDIR="${TMPDIR:-${HOME}/.cache/tfc}"
    mkdir -p -- "${TMPDIR}"
    TMPDIR="$(cd -- "${TMPDIR}" && pwd -P)"
}

prepare_release_worktree() {
    local worktree="$1"
    local source_commit="$2"

    git worktree add --detach -- "${worktree}" "${source_commit}"

    # Keep the PyPI cache across releases while making changes in the worktree.
    export TFC_PYPI_CACHE_DIR="${GITHUB_SOURCE_ROOT}/.pypi_cache"
    PROJECT_ROOT="${worktree}"
    # shellcheck disable=SC2034  # Used by the sourced release helpers.
    SCRIPT_DIR="${worktree}/dev/release_automation"
    cd "${worktree}"
}

cleanup_github_release() {
    if [[ -z "${RELEASE_WORKDIR}" ]]; then
        return
    fi

    local worktree="${RELEASE_WORKDIR}/checkout"
    if [[ -e "${worktree}/.git" ]]; then
        git -C "${GITHUB_SOURCE_ROOT}" worktree remove --force -- "${worktree}" || return
    fi
    cleanup_release_directory
}


# ┌───────────────────────────────────────────────────────────────────────────┐
# │                          Checks before the build                          │
# └───────────────────────────────────────────────────────────────────────────┘

require_clean_master() {
    # Check that master has no tracked changes or pending Git operations.

    local branch_ref status operation operation_path

    branch_ref="$(git symbolic-ref HEAD)" || return
    status="$(git status --porcelain --untracked-files=no)" || return
    if [[ "${branch_ref}" != "${GITHUB_RELEASE_REF}" || -n "${status}" ]]; then
        echo 'Switch to master and commit tracked changes before deploying TFC.' >&2
        return 1
    fi

    # A resolved merge can have an empty porcelain status before it is committed.
    for operation in MERGE_HEAD CHERRY_PICK_HEAD REVERT_HEAD rebase-merge rebase-apply sequencer; do
        operation_path="$(git rev-parse --git-path "${operation}")" || return
        if [[ -e "${operation_path}" ]]; then
            echo 'Finish the in-progress Git operation before deploying TFC.' >&2
            return 1
        fi
    done
}

check_installer_signing_key() {
    # Check that the installer public key is available to verify the signature.

    local installer_key="$1"

    if [[ ! "${installer_key}" =~ ^[[:xdigit:]]{40}$ ]]; then
        echo 'Set a full OpenPGP fingerprint in tfc.githubSigningKey.' >&2
        return 1
    fi
    gpg --batch --list-keys "${installer_key}" >/dev/null
}

check_github_release_base() {
    # Allow exactly one release commit directly on top of GitHub master.

    local release_commit="$1"
    local remote_commit
    local commit_and_parents

    remote_commit="$(git ls-remote --exit-code --refs "${GITHUB_RELEASE_URL}" "${GITHUB_RELEASE_REF}" | cut -f 1)" || return
    commit_and_parents="$(git rev-list --parents -n 1 "${release_commit}")" || return
    if [[ "${commit_and_parents}" != "${release_commit} ${remote_commit}" ]]; then
        echo 'The release must be one unpublished commit with GitHub master as its only parent.' >&2
        return 1
    fi
}


# ┌───────────────────────────────────────────────────────────────────────────┐
# │                         Prepare the release commit                        │
# └───────────────────────────────────────────────────────────────────────────┘

# ┌───────────────────────────┐
# │ Build and test the source │
# └───────────────────────────┘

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

compile_reed_solomon() {
    # Build the Reed-Solomon library for the Python used in the release tests.

    local env_python="$1"
    local crate_dir="${PROJECT_ROOT}/reed_solomon"
    local target_dir="${RELEASE_WORKDIR}/reed-solomon-target"

    print_step 'Building the Reed-Solomon extension'
    # Download the dependencies listed in Cargo.lock, then build offline.
    cargo fetch --locked --manifest-path "${crate_dir}/Cargo.toml"

    # Build for the test Python using the dependencies just downloaded.
    PYO3_PYTHON="${env_python}" cargo build --locked --offline --release \
        --manifest-path "${crate_dir}/Cargo.toml" --target-dir "${target_dir}"
    install -m 644 -- "${target_dir}/release/libreed_solomon.so" "${crate_dir}/libreed_solomon.so"
}

run_linters() {
    local env_python="$1"

    print_step 'Running linters'
    MYPYPATH="${PROJECT_ROOT}/typings" "${env_python}" -m scripts.run_all_linters
}

run_unit_tests_with_coverage() {
    local env_python="$1"
    local coverage_report="${RELEASE_WORKDIR}/coverage_report.txt"

    print_step 'Checking dedicated unit test coverage'
    TFC_E2E_INTERACTIVE=0 "${env_python}" -m scripts.test_coverage \
        --python "${env_python}" --output "${coverage_report}" || {
        cat -- "${coverage_report}" >&2 2>/dev/null
        return 1
    }
}


# ┌───────────────────────────────┐
# │ Check the installer signature │
# └───────────────────────────────┘

copy_verified_installer_signature() {
    local signing_dir="$1"
    local selection="$2"
    local signature_copy

    [[ -f "${selection}" ]] || return 1
    signature_copy="$(mktemp -- "${signing_dir}/install.sh.asc.XXXXXXXX")" || return

    # Keep the exact copy GPG checked.
    if cp -- "${selection}" "${signature_copy}" \
        && gpgv --homedir "${signing_dir}" --keyring "${signing_dir}/pubkey.gpg" \
            "${signature_copy}" "${signing_dir}/install.sh" \
        && mv -T -- "${signature_copy}" "${signing_dir}/install.sh.asc"; then
        return
    fi

    rm -- "${signature_copy}"
    return 1
}

wait_for_installer_signature() {
    local signing_dir="$1"
    local signature="$2"
    local installer="${signing_dir}/install.sh"
    local selection

    if copy_verified_installer_signature "${signing_dir}" "${signature}" >/dev/null 2>&1; then
        return
    fi
    if ! command -v zenity >/dev/null; then
        printf 'Install zenity to choose the installer signature.\n' >&2
        return 1
    fi
    if ! command -v wormhole >/dev/null; then
        printf 'Install wormhole to send the installer to the signing machine.\n' >&2
        return 1
    fi

    printf 'Run b2sum on the received install.sh and compare it with the checksum below before signing.\n' >&2
    b2sum -- "${installer}" >&2 || return
    wormhole send "${installer}" || return

    while true; do
        if ! selection="$(zenity --file-selection --title='Choose the detached installer signature')"; then
            printf 'Canceled without choosing a signature for install.sh.\n' >&2
            return 1
        fi
        if copy_verified_installer_signature "${signing_dir}" "${selection}"; then
            printf 'Signature verified for install.sh.\n'
            return
        fi
        printf 'Invalid signature for install.sh. Choose another file.\n' >&2
    done
}

prepare_installer_signature() {
    # Put the checked signature and its public key beside install.sh.

    local installer_key="$1"
    local signing_dir="${RELEASE_WORKDIR}/installer"
    local install_dir="${PROJECT_ROOT}/install"
    local installer="${install_dir}/install.sh"

    print_step "Verifying the production installer signature with ${installer_key}"
    mkdir -- "${signing_dir}"
    cp -- "${installer}" "${signing_dir}/install.sh"
    gpg --batch --export "${installer_key}" > "${signing_dir}/pubkey.gpg"
    # Stop if GPG wrote an empty key file, even if it reported success.
    test -s "${signing_dir}/pubkey.gpg"

    wait_for_installer_signature "${signing_dir}" "${installer}.asc" || return
    # Stop if install.sh changed while we waited for the signature.
    cmp -- "${signing_dir}/install.sh" "${installer}" || return
    install -m 644 -- "${signing_dir}/install.sh.asc" "${signing_dir}/pubkey.gpg" "${install_dir}/"
}

# ┌───────────────────────────┐
# │ Create the release commit │
# └───────────────────────────┘

commit_release_files() {
    # Fold the generated files into the prep commit and edit the final message.

    git add -- dev/install_dev.sh install/install.sh install/install.sh.asc install/pubkey.gpg \
        dev/lan_server/install_lan_server_remotely.sh dev/personal/dev_env_setup.sh \
        dev/release_automation/run_pre_release_checks.sh \
        install/pinned_hashes.txt install/requirements_files/ reed_solomon/Cargo.toml reed_solomon/Cargo.lock || return
    git commit --amend --edit
}


# ┌───────────────────────────────────────────────────────────────────────────┐
# │                             Publish to GitHub                             │
# └───────────────────────────────────────────────────────────────────────────┘

update_wiki() {
    local project_root="$1"

    bash "${project_root}/dev/release_automation/release_wiki_to_github.sh"
}

update_local_master() {
    # Replace the unpublished prep commit with the checked release commit.

    local source_commit="$1"
    local release_commit="$2"
    local current_commit

    require_clean_master || return
    current_commit="$(read_commit_id "${PROJECT_ROOT}")" || return
    # Make sure master is still on the commit we started from.
    if [[ "${current_commit}" != "${source_commit}" ]]; then
        echo 'Local master changed during the release. Run the deployment again.' >&2
        return 1
    fi

    print_step 'Updating local master to the checked release'
    git checkout --no-overwrite-ignore -B "${GITHUB_RELEASE_REF#refs/heads/}" "${release_commit}"
}

push_to_remote() {
    local release_commit="$1"

    print_step 'Publishing the checked release to GitHub master'
    git push "${GITHUB_RELEASE_URL}" "${release_commit}:${GITHUB_RELEASE_REF}"
}


# ┌───────────────────────────────────────────────────────────────────────────┐
# │                           Run the GitHub release                          │
# └───────────────────────────────────────────────────────────────────────────┘

main() {
    local installer_key
    local source_commit release_commit
    local worktree

    cd "${GITHUB_SOURCE_ROOT}"
    require_clean_master

    installer_key="$(read_installer_signing_key)"
    check_installer_signing_key "${installer_key}"
    check_gpgv_is_installed
    source_commit="$(read_commit_id "${GITHUB_SOURCE_ROOT}")"
    check_github_release_base "${source_commit}"

    set_release_temp_directory
    trap cleanup_github_release EXIT
    trap 'exit 130' INT
    trap 'exit 143' TERM
    RELEASE_WORKDIR="$(mktemp -d -t tfc-github.XXXXXXXX)"
    worktree="${RELEASE_WORKDIR}/checkout"

    prepare_release_worktree "${worktree}" "${source_commit}"
    create_release_environment

    # Comment out any dependency update to keep its current pins.
    update_python_requirements
    update_uv_pins
    update_rust_dependencies "${PROJECT_ROOT}/reed_solomon/Cargo.toml"

    test_requirement_files_with_pinned_hashes

    local env_dir="${RELEASE_WORKDIR}/development/venv"
    local env_python="${env_dir}/bin/python"
    print_step 'Creating a clean development environment'
    create_development_environment "${env_dir}"
    run_linters "${env_python}"
    compile_reed_solomon "${env_python}"
    run_unit_tests_with_coverage "${env_python}"

    update_installer_digests

    prepare_installer_signature "${installer_key}"
    commit_release_files

    PROJECT_ROOT="${GITHUB_SOURCE_ROOT}"
    cd "${PROJECT_ROOT}"

    release_commit="$(read_commit_id "${worktree}")"
    check_github_release_base "${release_commit}"
    update_wiki "${PROJECT_ROOT}"
    update_local_master "${source_commit}" "${release_commit}"
    # push_to_remote "${release_commit}"
}


# Start the release only when the file is run directly.
if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
    main
fi
