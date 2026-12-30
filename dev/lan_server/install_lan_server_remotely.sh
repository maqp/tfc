#!/usr/bin/env bash

# TFC - Onion-routed, endpoint secure messaging system
# Copyright (C) 2013-2027  Markus Ottela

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
# Install the TFC test server on another machine over SSH. Upload the project
# files, publish the first test installer, and publish the wiki from ../tfc.wiki_lan.
# Start the server on that machine with tfc_dev_server.

# Stop on unexpected command failures or unset variables.
set -euo pipefail

# Find the project even when the script is run from another folder.
SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)"
PROJECT_ROOT="$(cd -- "${SCRIPT_DIR}/../.." && pwd -P)"

# ┌──────────────────────┐
# │ Server configuration │
# └──────────────────────┘
DEFAULT_SERVER='maqp@192.168.1.8'
SIGNING_KEY="${TFC_DEV_SIGNING_KEY:-}"
OWNER="${GIT_MOCK_SERVER_OWNER:-maqp}"
REPOSITORY="${GIT_MOCK_SERVER_REPOSITORY:-tfc.git}"
WIKI_REPOSITORY="${REPOSITORY%.git}.wiki.git"
SERVER_HOST="${GIT_MOCK_SERVER_HOST:-0.0.0.0}"
SERVER_PORT="${GIT_MOCK_SERVER_PORT:-5002}"

UV_VERSION='0.14.0'
declare -A uv_archive_hashes=(
    ['uv-aarch64-unknown-linux-gnu.tar.gz']='8c02faed8eca1fba99194a9ee56c4795ff78d894bb28559cc2898257d7a88fef'
    ['uv-x86_64-unknown-linux-gnu.tar.gz']='5ef099434875a9c9178db4c6d058b829f9b0619aaf9258ee38dec848acc216b9'
)
UV_BIN=''

# Ignore local SSH config and give each connection 10 seconds to start.
SSH_OPTIONS=(-F /dev/null -o ConnectTimeout=10)


# ┌───────────────────────────────────────────────────────────────────────────┐
# │                                  Helpers                                  │
# └───────────────────────────────────────────────────────────────────────────┘

require_file() {
    # Stop if a file needed for installation is missing.

    local file_path="$1"

    if [[ ! -f "${file_path}" ]]; then
        echo "Missing required file: ${file_path}" >&2
        return 1
    fi
}

check_repository_settings() {
    # Check the repository names and port before using them to set up the server.

    local owner="$1"
    local repository="$2"
    local port="$3"

    if [[ ! "${owner}" =~ ^[[:alnum:]][[:alnum:]_.-]*$ ]]; then
        echo "Invalid repository owner: ${owner}" >&2
        return 1
    fi
    if [[ ! "${repository}" =~ ^[[:alnum:]][[:alnum:]_.-]*\.git$ ]]; then
        echo "Repository name must end in .git and contain no directory separators." >&2
        return 1
    fi
    if [[ ! "${port}" =~ ^[1-9][0-9]{0,4}$ ]] || (( port > 65535 )); then
        echo "Server port must be a number from 1 to 65535." >&2
        return 1
    fi
}

check_ssh_target() {
    # Accept a host or user@host, and reject values SSH could treat as options.

    local target="$1"

    if [[ ! "${target}" =~ ^[[:alnum:]_][[:alnum:]_.-]*(@[[:alnum:]_][[:alnum:]_.-]*)?$ ]]; then
        echo 'SSH destination must be a hostname, IP address, or user@host.' >&2
        return 1
    fi
}

delete_remote_files() {
    # Ask the server to delete the temporary folder made for the upload.

    local target="$1"
    local remote_stage="$2"
    local remote_command

    # Quote the path for the shell SSH starts on the server.
    printf -v remote_command 'rm -rf -- %q' "${remote_stage}"
    # shellcheck disable=SC2029
    ssh "${SSH_OPTIONS[@]}" "${target}" "${remote_command}"
}

schedule_file_cleanup() {
    # Delete a temporary file when the current step ends, even on failure.
    local cleanup_command
    printf -v cleanup_command 'rm -f -- %q' "$1"
    # shellcheck disable=SC2064  # Capture the quoted path when registering the trap.
    trap "${cleanup_command}" EXIT
}

schedule_directory_cleanup() {
    # Delete a temporary folder when the current step ends, even on failure.
    local cleanup_command
    printf -v cleanup_command 'rm -rf -- %q' "$1"
    # shellcheck disable=SC2064  # Capture the quoted path when registering the trap.
    trap "${cleanup_command}" EXIT
}

schedule_remote_cleanup() {
    # Delete the temporary upload from the server at the end of installation.

    local target="$1"
    local remote_stage="$2"
    local cleanup_command

    # Quote both values so Bash can use the same paths when cleanup runs.
    printf -v cleanup_command 'delete_remote_files %q %q' "${target}" "${remote_stage}"
    # shellcheck disable=SC2064
    trap "${cleanup_command}" EXIT
}


# ┌───────────────────────────────────────────────────────────────────────────┐
# │                              Install over SSH                             │
# └───────────────────────────────────────────────────────────────────────────┘

check_upload_files() {
    # Check that the workstation has the files it needs to send to the server.

    local local_dir="$1"
    local remote_dir="$2"
    local project_root="$3"

    require_file "${local_dir}/install_lan_server_remotely.sh"
    require_file "${remote_dir}/server.py"
    require_file "${remote_dir}/publish_inside_remote.sh"
    require_file "${project_root}/install/requirements_files/requirements-dev-server.txt"
    require_file "${project_root}/dev/install_dev.sh"
    require_file "${project_root}/dev/platform_tester/test_platform.py"
}

create_remote_upload_dir() {
    # Ask the server for a temporary folder and check the returned path.

    local target="$1"
    local remote_stage

    remote_stage="$(ssh "${SSH_OPTIONS[@]}" "${target}" 'mktemp -d /tmp/tfc-dev-git-server.XXXXXXXX')" || return
    # Only use a path in the format made by the command above.
    if [[ ! "${remote_stage}" =~ ^/tmp/tfc-dev-git-server\.[[:alnum:]]{8}$ ]]; then
        echo "Unexpected remote upload directory: ${remote_stage}" >&2
        return 1
    fi
    printf '%s\n' "${remote_stage}"
}

upload_server_files() (
    # Send the installer and the current copies of the files Git tracks.

    local target="$1"
    local remote_stage="$2"
    local local_dir="$3"
    local remote_dir="$4"
    local project_root="$5"
    local source_archive

    source_archive="$(mktemp -t tfc-dev-source.XXXXXXXX)"
    schedule_file_cleanup "${source_archive}"

    # Use a zero byte between filenames so even names with spaces work.
    git -C "${project_root}" ls-files -z \
        | tar -czf "${source_archive}" -C "${project_root}" --null -T -

    # Send the installer too, so --local can finish setup on the server.
    scp "${SSH_OPTIONS[@]}" "${local_dir}/install_lan_server_remotely.sh" "${remote_dir}/server.py" \
        "${remote_dir}/publish_inside_remote.sh" "${target}:${remote_stage}/"
    scp "${SSH_OPTIONS[@]}" "${project_root}/install/requirements_files/requirements-dev-server.txt" \
        "${target}:${remote_stage}/requirements.txt"
    scp "${SSH_OPTIONS[@]}" "${project_root}/dev/install_dev.sh" "${target}:${remote_stage}/install.sh"
    scp "${SSH_OPTIONS[@]}" "${source_archive}" "${target}:${remote_stage}/source.tar.gz"
)

run_remote_installer() {
    # Run the uploaded installer on the server with the chosen settings.

    local target="$1"
    local remote_stage="$2"
    local owner="$3"
    local repository="$4"
    local listen_host="$5"
    local listen_port="$6"
    local remote_command

    # Quote each setting for the shell SSH starts on the server.
    printf -v remote_command \
        'env GIT_MOCK_SERVER_OWNER=%q GIT_MOCK_SERVER_REPOSITORY=%q GIT_MOCK_SERVER_HOST=%q GIT_MOCK_SERVER_PORT=%q TFC_DEV_SIGNING_KEY=%q TFC_DEV_SERVER_HOME=%q bash %q --local' \
        "${owner}" "${repository}" "${listen_host}" "${listen_port}" "${SIGNING_KEY}" \
        "${TFC_DEV_SERVER_HOME:-}" "${remote_stage}/install_lan_server_remotely.sh"

    # Give sudo a terminal on the server if you started the installer in one.
    # shellcheck disable=SC2029  # The command already contains quoted client settings.
    if [[ -t 0 ]]; then
        ssh -t "${SSH_OPTIONS[@]}" "${target}" "${remote_command}"
    else
        ssh "${SSH_OPTIONS[@]}" "${target}" "${remote_command}"
    fi
}

publish_server_wiki() (
    # Sign the wiki and upload it to the LAN server.
    source "${PROJECT_ROOT}/dev/release_automation/release_wiki_to_lan_server.sh"
    publish_lan_wiki "$1"
)

print_server_commands() {
    # Print the launcher and Git URL to use after installation.

    local target="$1"
    local owner="$2"
    local repository="$3"
    local port="$4"
    local host="${target#*@}"

    printf '\nStart on %s: tfc_dev_server\n' "${target}"
    printf '\nServer: http://%s:%s/\nClone:  http://%s:%s/%s/%s\nWiki:   http://%s:%s/%s/%s\n' \
        "${host}" "${port}" "${host}" "${port}" "${owner}" "${repository}" \
        "${host}" "${port}" "${owner}" "${WIKI_REPOSITORY}"
    printf '\nRun the platform tester:\nwget http://%s:%s/apt.py && python3 apt.py\n' "${host}" "${port}"
    echo 'The initial release is published. Run deploy_tfc on the workstation to publish subsequent changes.'
}

install_remote_server() (
    # Upload the project, set up the server over SSH, and publish the wiki.

    local target="$1"
    local remote_dir="${SCRIPT_DIR}/remote"
    local remote_stage

    check_ssh_target "${target}"
    check_upload_files "${SCRIPT_DIR}" "${remote_dir}" "${PROJECT_ROOT}"
    remote_stage="$(create_remote_upload_dir "${target}")"
    schedule_remote_cleanup "${target}" "${remote_stage}"
    upload_server_files "${target}" "${remote_stage}" "${SCRIPT_DIR}" "${remote_dir}" "${PROJECT_ROOT}"
    run_remote_installer "${target}" "${remote_stage}" "${OWNER}" "${REPOSITORY}" "${SERVER_HOST}" "${SERVER_PORT}"
    publish_server_wiki "${target}"
    print_server_commands "${target}" "${OWNER}" "${REPOSITORY}" "${SERVER_PORT}"
)


# ┌───────────────────────────────────────────────────────────────────────────┐
# │                             Set up the server                             │
# └───────────────────────────────────────────────────────────────────────────┘

# ┌──────────────────────────────────────────────┐
# │ Check the upload and install system packages │
# └──────────────────────────────────────────────┘

check_uploaded_server_files() {
    # Check that all files arrived before installing anything on the server.

    local source_dir="$1"
    local file_name

    for file_name in server.py requirements.txt publish_inside_remote.sh install.sh source.tar.gz; do
        require_file "${source_dir}/${file_name}"
    done
}

install_system_packages() {
    # Install any missing system packages on Debian or Ubuntu.

    local package
    local package_status
    local missing_packages=()

    for package in python3 git gnupg gpgv curl rsync; do
        # A missing package is normal on a fresh machine.
        package_status="$(dpkg-query -W -f='${Status}' "${package}" 2>/dev/null || true)"
        if [[ "${package_status}" != 'install ok installed' ]]; then
            missing_packages+=("${package}")
        fi
    done
    if (( ${#missing_packages[@]} == 0 )); then
        return
    fi

    sudo apt-get update
    sudo apt-get install -y "${missing_packages[@]}"
}

# ┌───────────────────────────────┐
# │ Choose the server signing key │
# └───────────────────────────────┘

check_signing_key() {
    # Check that the server user has the private key for this fingerprint.

    local signing_key="$1"

    if [[ ! "${signing_key}" =~ ^([A-F0-9]{40}|[A-F0-9]{64})$ ]]; then
        echo 'TFC_DEV_SIGNING_KEY must be the full uppercase GPG fingerprint.' >&2
        return 1
    fi
    if ! gpg --batch --list-secret-keys "${signing_key}" >/dev/null 2>&1; then
        echo "Server GPG private key is missing: ${signing_key}" >&2
        echo 'Generate or restore the key on the server, then set TFC_DEV_SIGNING_KEY to its fingerprint.' >&2
        return 1
    fi
}

read_saved_signing_key() (
    # Read the saved key fingerprint, or print nothing on a fresh install.

    local server_home="$1"
    local key_file="${server_home}/signing-key.fingerprint"
    local SIGNING_KEY=''

    if [[ -f "${key_file}" ]]; then
        IFS= read -r SIGNING_KEY < "${key_file}" || return
    elif [[ -f "${server_home}/publish.conf" ]]; then
        source "${server_home}/publish.conf" || return
    else
        return 0
    fi

    check_signing_key "${SIGNING_KEY}" || return
    printf '%s\n' "${SIGNING_KEY}"
)

is_legacy_signing_key() {
    # Identify the Ed25519 key automatically created by older LAN installs.

    local key_listing="$1"
    local legacy_key_name='TFC development server <tfc-dev@local.invalid>'

    awk -F: -v key_name="${legacy_key_name}" '
        $1 == "sec" { ed25519 = ($4 == 22 && $17 == "ed25519") }
        $1 == "uid" && $10 == key_name && ed25519 { found = 1 }
        END { exit !found }
    ' <<< "${key_listing}"
}

select_lan_test_signing_key() {
    # Set SIGNING_KEY to the LAN test key, creating it if needed.

    local key_name='TFC LAN installer test <tfc-installer-test@local.invalid>'
    local key_listing

    # Reuse the key if a previous run created it before saving its fingerprint.
    key_listing="$(gpg --batch --with-colons --list-secret-keys "=${key_name}" 2>/dev/null || true)"
    if [[ -z "${key_listing}" ]]; then
        echo 'Creating an unencrypted 8192-bit RSA signing key for the LAN installer.'
        gpg --batch --enable-large-rsa --pinentry-mode loopback --passphrase '' \
            --quick-generate-key "${key_name}" rsa8192 sign 0 || return
        key_listing="$(gpg --batch --with-colons --list-secret-keys "=${key_name}")" || return
    fi

    # Read the fingerprint of the first 8192-bit RSA key that can sign.
    SIGNING_KEY="$(awk -F: '
        $1 == "sec" { signing_key = ($3 == 8192 && $4 == 1 && $12 ~ /s/) }
        $1 == "fpr" && signing_key { print $10; exit }
    ' <<< "${key_listing}")"
    if [[ -z "${SIGNING_KEY}" ]]; then
        echo 'GPG did not provide an 8192-bit RSA signing key for the LAN installer.' >&2
        return 1
    fi
}

check_installer_signing() (
    # Sign and verify the uploaded installer before changing the repositories.

    local source_dir="$1"
    local bundle_dir="$2"
    local signing_key="$3"

    source "${source_dir}/publish_inside_remote.sh"
    sign_installer "${source_dir}/install.sh" "${bundle_dir}" "${signing_key}"
)

ensure_signing_key() {
    # Choose the server's signing key and save its fingerprint for the next run.

    local server_home="$1"
    local key_listing

    if [[ -z "${SIGNING_KEY}" ]]; then
        SIGNING_KEY="$(read_saved_signing_key "${server_home}")" || return
        if [[ -n "${SIGNING_KEY}" ]]; then
            key_listing="$(gpg --batch --with-colons --list-secret-keys "${SIGNING_KEY}")" || return
            if is_legacy_signing_key "${key_listing}"; then
                SIGNING_KEY=''
            fi
        fi
        if [[ -z "${SIGNING_KEY}" ]]; then
            select_lan_test_signing_key || return
        fi
    fi

    check_signing_key "${SIGNING_KEY}" || return
    printf '%s\n' "${SIGNING_KEY}" > "${server_home}/signing-key.fingerprint"
}

# ┌───────────────────────────────────────────────┐
# │ Prepare Git repositories and copy the project │
# └───────────────────────────────────────────────┘

prepare_repository() {
    # Set up a Git repository that stores commits and accepts pushes over HTTP.

    local bare_repo="$1"
    if [[ ! -e "${bare_repo}" ]]; then
        mkdir -p "$(dirname -- "${bare_repo}")"
        git init --bare "${bare_repo}"
    fi

    if [[ "$(git --git-dir="${bare_repo}" rev-parse --is-bare-repository)" != true ]]; then
        echo "Expected a bare Git repository: ${bare_repo}" >&2
        return 1
    fi
    git --git-dir="${bare_repo}" config http.receivepack true
}

prepare_server_repositories() {
    # Keep the old Git history and prepare the project and wiki repositories.

    local server_home="$1"
    local previous_server_home="$2"
    local repository_dir="${server_home}/repos/${OWNER}"
    local wiki_repo="${repository_dir}/${WIKI_REPOSITORY}"

    if [[ ! -e "${server_home}/repos" && -d "${previous_server_home}/repos" ]]; then
        cp -a "${previous_server_home}/repos" "${server_home}/repos"
    fi
    prepare_repository "${repository_dir}/${REPOSITORY}"
    prepare_repository "${wiki_repo}"

    # Use master as the wiki branch that Git offers by default.
    git --git-dir="${wiki_repo}" symbolic-ref HEAD refs/heads/master
}

prepare_release_source_copy() {
    # Set up the copy where the server commits the uploaded project files.

    local staging_root="$1"
    local bare_repo="$2"

    if [[ ! -d "${staging_root}/.git" ]]; then
        mkdir -p "$(dirname -- "${staging_root}")"
        git clone "${bare_repo}" "${staging_root}"
    fi
    if git -C "${staging_root}" remote get-url origin >/dev/null 2>&1; then
        git -C "${staging_root}" remote set-url origin "${bare_repo}"
    else
        git -C "${staging_root}" remote add origin "${bare_repo}"
    fi
    if ! git -C "${staging_root}" config user.name >/dev/null; then
        git -C "${staging_root}" config user.name 'TFC development'
    fi
    if ! git -C "${staging_root}" config user.email >/dev/null; then
        git -C "${staging_root}" config user.email 'tfc-dev@local.invalid'
    fi
}

copy_uploaded_source() {
    # Unpack the upload and update the server's copy of the project.

    local source_archive="$1"
    local unpack_dir="$2"
    local staging_root="$3"

    mkdir "${unpack_dir}"
    tar -xzf "${source_archive}" -C "${unpack_dir}"
    require_file "${unpack_dir}/dev/install_dev.sh"
    require_file "${unpack_dir}/dev/lan_server/remote/server.py"
    require_file "${unpack_dir}/dev/platform_tester/test_platform.py"

    # Remove files left over from earlier uploads. Keep the Git history.
    rsync -a --delete --exclude='.git/' "${unpack_dir}/" "${staging_root}/"
}

# ┌────────────────────────────────┐
# │ Publish the first test release │
# └────────────────────────────────┘

write_publish_config() {
    # Tell the publisher where to find the project files, repository, and GPG key.

    local staging_root="$1"
    local server_home="$2"
    local bare_repo="$3"
    local signing_key="$4"

    {
        printf 'SERVER_HOME=%q\n'    "${server_home}"
        printf 'STAGING_ROOT=%q\n'   "${staging_root}"
        printf 'BARE_REPO=%q\n'      "${bare_repo}"
        printf 'SIGNING_KEY=%q\n'    "${signing_key}"
        printf 'INSTALLER_HOME=%q\n' "${server_home}"
    } > "${server_home}/publish.conf"
}

copy_server_files() {
    # Copy the server program, package list, and publisher into place.

    local source_dir="$1"
    local server_home="$2"
    local file_name

    for file_name in server.py requirements.txt publish_inside_remote.sh; do
        install -m 644 "${source_dir}/${file_name}" "${server_home}/${file_name}"
    done
}

publish_first_server_release() {
    # Copy the server and publisher files into place and publish the first release.

    local source_dir="$1"
    local server_home="$2"
    local staging_root="$3"
    local bare_repo="$4"
    local signing_key="$5"

    write_publish_config "${staging_root}" "${server_home}" "${bare_repo}" "${signing_key}"
    copy_server_files "${source_dir}" "${server_home}"
    bash "${server_home}/publish_inside_remote.sh"
}

# ┌─────────────────────────┐
# │ Install Python packages │
# └─────────────────────────┘

download_uv() (
    # Download uv, check its hash, and unpack it into the given folder.

    set -euo pipefail
    local uv_root="$1"
    local architecture
    local archive_name
    local archive_url
    local expected_hash
    local temporary_directory
    local archive_path

    case "$(uname -m)" in
        x86_64|amd64 ) architecture='x86_64-unknown-linux-gnu' ;;
        aarch64|arm64 ) architecture='aarch64-unknown-linux-gnu' ;;
        * ) echo 'Unsupported CPU architecture for uv.' >&2; return 1 ;;
    esac
    archive_name="uv-${architecture}.tar.gz"
    archive_url="https://github.com/astral-sh/uv/releases/download/${UV_VERSION}/${archive_name}"
    expected_hash="${uv_archive_hashes[${archive_name}]}"
    temporary_directory="$(mktemp -d -t tfc-uv.XXXXXXXX)" || return
    schedule_directory_cleanup "${temporary_directory}"
    archive_path="${temporary_directory}/${archive_name}"

    curl --fail --location --silent --show-error --output "${archive_path}" "${archive_url}" || return
    if ! echo "${expected_hash}  ${archive_path}" | sha256sum --check --status; then
        echo "uv archive checksum failed: ${archive_name}" >&2
        return 1
    fi
    mkdir -p "${uv_root}" || return
    tar -xzf "${archive_path}" -C "${uv_root}" --strip-components=1
)

ensure_uv() {
    # Use the installed uv command or download the version listed above.

    local uv_root="$1"

    if command -v uv >/dev/null 2>&1; then
        UV_BIN="$(command -v uv)"
        return
    fi
    UV_BIN="${uv_root}/uv"
    if [[ ! -x "${UV_BIN}" ]]; then
        download_uv "${uv_root}" || return
    fi
}

install_server_python_packages() {
    # Install the Python packages the server needs in its own environment.

    local server_home="$1"
    local venv_dir="${server_home}/venv"

    ensure_uv "${server_home}/uv-bin"
    if [[ ! -x "${venv_dir}/bin/python" ]]; then
        "${UV_BIN}" venv --python /usr/bin/python3 --link-mode copy \
            --no-managed-python --no-python-downloads "${venv_dir}"
    fi
    "${UV_BIN}" pip install --python "${venv_dir}/bin/python" --no-managed-python --no-python-downloads \
        -r "${server_home}/requirements.txt"
    "${UV_BIN}" pip check --python "${venv_dir}/bin/python"
}

# ┌───────────────────────────────┐
# │ Add the server launch command │
# └───────────────────────────────┘

write_launcher() {
    # Write a command that starts the server and shows its output in the terminal.

    local server_home="$1"
    local launcher="$2"
    local owner="$3"
    local repository="$4"
    local listen_host="$5"
    local listen_port="$6"
    local staging_root="${7:-${server_home}/../tfc_rsynced}"

    # Quote each value so paths with spaces work in the launch script.
    {
        printf '#!/usr/bin/env bash\nset -euo pipefail\n'
        printf 'export GIT_MOCK_SERVER_HOME=%q\n'         "${server_home}"
        printf 'export GIT_MOCK_SERVER_REPO_ROOT=%q\n'    "${server_home}/repos"
        printf 'export GIT_MOCK_SERVER_AUTORUN_PATH=%q\n' "${staging_root}/dev/platform_tester/test_platform.py"
        printf 'export GIT_MOCK_SERVER_OWNER=%q\n'        "${owner}"
        printf 'export GIT_MOCK_SERVER_REPOSITORY=%q\n'   "${repository}"
        printf 'export GIT_MOCK_SERVER_HOST=%q\n'         "${listen_host}"
        printf 'export GIT_MOCK_SERVER_PORT=%q\n'         "${listen_port}"
        printf 'exec %q %q\n' "${server_home}/venv/bin/python" "${server_home}/server.py"
    } > "${launcher}"
    chmod 755 "${launcher}"
}

add_launcher_to_path() {
    # Make the tfc_dev_server command available in new Bash terminals.

    local bashrc="$1"
    local marker='# User commands, including tfc_launch_dev_git_server.'
    local alias_line="alias tfc_dev_server='tfc_launch_dev_git_server'"

    touch "${bashrc}"
    # Add the PATH setup and the alias only if they are missing.
    if ! grep -Fqx "${marker}" "${bashrc}"; then
        # Leave HOME and PATH for Bash to fill in when the new terminal starts.
        cat >> "${bashrc}" <<'BASHRC'

# User commands, including tfc_launch_dev_git_server.
# Colons delimit complete PATH entries, avoiding partial directory matches.
if [[ ":${PATH}:" != *":${HOME}/.local/bin:"* ]]; then
    export PATH="${HOME}/.local/bin:${PATH}"
fi
BASHRC
    fi

    if ! grep -Fqx "${alias_line}" "${bashrc}"; then
        printf '\n%s\n' "${alias_line}" >> "${bashrc}"
    fi
}

register_server_launcher() {
    # Add the command that starts the test server from a new terminal.

    local server_home="$1"
    local staging_root="$2"
    local launcher="$3"
    local bashrc="$4"

    write_launcher "${server_home}" "${launcher}" "${OWNER}" "${REPOSITORY}" "${SERVER_HOST}" "${SERVER_PORT}" "${staging_root}"
    add_launcher_to_path "${bashrc}"
}

# ┌─────────────────────┐
# │ Finish server setup │
# └─────────────────────┘

print_installed_server() {
    # Print the server location, launch command, and public-key hash.

    local server_home="$1"
    local staging_root="$2"

    echo "TFCDevGitServer installed in ${server_home}"
    echo "Synced source checkout: ${staging_root}"
    echo "Start it in a new terminal with: tfc_dev_server"
    b2sum "${server_home}/pubkey.gpg"
}

install_local_server() (
    # Finish the installation on the machine that will run the server.

    local source_dir="$1"
    local server_home="${TFC_DEV_SERVER_HOME:-${HOME}/tfc_dev_server/git_server}"
    local previous_server_home="${HOME}/TFCDevGitServer"
    local staging_root="${TFC_DEV_STAGING_ROOT:-${HOME}/tfc_dev_server/tfc_rsynced}"
    local bare_repo="${server_home}/repos/${OWNER}/${REPOSITORY}"
    local launcher="${HOME}/.local/bin/tfc_launch_dev_git_server"
    local bundle_dir

    check_uploaded_server_files "${source_dir}"
    install_system_packages
    mkdir -p "${server_home}" "$(dirname -- "${launcher}")"
    ensure_signing_key "${server_home}"

    bundle_dir="$(mktemp -d "${server_home}/setup.XXXXXXXX")"
    schedule_directory_cleanup "${bundle_dir}"
    check_installer_signing "${source_dir}" "${bundle_dir}" "${SIGNING_KEY}"

    prepare_server_repositories "${server_home}" "${previous_server_home}"
    prepare_release_source_copy "${staging_root}" "${bare_repo}"
    copy_uploaded_source "${source_dir}/source.tar.gz" "${bundle_dir}/checkout" "${staging_root}"
    publish_first_server_release "${source_dir}" "${server_home}" "${staging_root}" "${bare_repo}" "${SIGNING_KEY}"
    install_server_python_packages "${server_home}"

    register_server_launcher "${server_home}" "${staging_root}" "${launcher}" "${HOME}/.bashrc"
    print_installed_server "${server_home}" "${staging_root}"
)


# ┌───────────────────────────────────────────────────────────────────────────┐
# │                          Run the server installer                         │
# └───────────────────────────────────────────────────────────────────────────┘

check_install_arguments() {
    # Check that there is at most one destination and the server settings are valid.

    if (( $# > 1 )); then
        echo 'Usage: bash dev/lan_server/install_lan_server_remotely.sh [--publish-wiki] [user@host]' >&2
        return 1
    fi
    check_repository_settings "${OWNER}" "${REPOSITORY}" "${SERVER_PORT}"
}

main() {
    # Install over SSH, finish on the server with --local, or publish only the wiki.

    local mode="${1:-}"

    if [[ "${mode}" == --publish-wiki ]]; then
        shift
    fi
    check_install_arguments "$@"

    case "${mode}" in
        --publish-wiki ) publish_server_wiki "${1:-${DEFAULT_SERVER}}" ;;
        --local        ) install_local_server "${SCRIPT_DIR}" ;;
        *              ) install_remote_server "${1:-${DEFAULT_SERVER}}" ;;
    esac
}

# The wiki publisher loads these functions without running the installer.
if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
    main "$@"
fi
