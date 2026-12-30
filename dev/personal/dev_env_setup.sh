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
# ---
#
# I use this script to set up the TFC dev environment in ~/PycharmProjects/tfc after an OS reinstall. It
#   * Installs system dependencies and enables Tor.
#   * Recreates the venv using uv.
#   * Compiles the Reed-Solomon extension.
#   * Installs the desktop launchers and icon.
#
# Note: If you're a developer, you should use the installer
# one-liner that's launched with the `dev` argument instead.


# Stop on unexpected command failures or unset variables.
set -euo pipefail

# Find the project even when the script is run from another folder.
PROJECT_ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd -P)"

# ┌─────────────────────┐
# │ Setup configuration │
# └─────────────────────┘

INSTALL_DIR="${PROJECT_ROOT}/install"
LAUNCHERS_DIR="${INSTALL_DIR}/launchers"
VENV_DIR="${PROJECT_ROOT}/venv"
PYTHON_BIN="${VENV_DIR}/bin/python3"
UV_ROOT="${HOME}/.cache/tfc/uv-bin"

DEV_REQUIREMENTS="${INSTALL_DIR}/requirements_files/requirements-dev.txt"
PIXMAP_SOURCE="${PROJECT_ROOT}/assets/tfc.png"
PIXMAP_TARGET="/usr/share/pixmaps/tfc.png"
DESKTOP_TEMPLATE="${LAUNCHERS_DIR}/tfc-dev.desktop"
DESKTOP_TARGET="/usr/share/applications/tfc-dev.desktop"

REED_SOLOMON_DIR="${PROJECT_ROOT}/reed_solomon"
REED_SOLOMON_MANIFEST="${REED_SOLOMON_DIR}/Cargo.toml"
REED_SOLOMON_OUTPUT="${REED_SOLOMON_DIR}/target/release/libreed_solomon.so"

UV_VERSION='0.14.0'
declare -A uv_archive_hashes=(
    ['uv-aarch64-unknown-linux-gnu.tar.gz']='8c02faed8eca1fba99194a9ee56c4795ff78d894bb28559cc2898257d7a88fef'
    ['uv-x86_64-unknown-linux-gnu.tar.gz']='5ef099434875a9c9178db4c6d058b829f9b0619aaf9258ee38dec848acc216b9'
)
UV_BIN=''


# ┌───────────────────────────────────────────────────────────────────────────┐
# │                                  Helpers                                  │
# └───────────────────────────────────────────────────────────────────────────┘

require_command() {
    # Stop if a command needed for setup is missing.
    local command_name="$1"

    if ! command -v "${command_name}" >/dev/null 2>&1; then
        echo "Error: Required command '${command_name}' is not installed." >&2
        exit 1
    fi
}

require_file() {
    # Stop if a file needed for setup is missing.
    local file_path="$1"

    if [[ ! -f "${file_path}" ]]; then
        echo "Error: Required file '${file_path}' is missing." >&2
        exit 1
    fi
}

check_development_inputs() {
    # Check that Cargo and the project files needed for setup are available.
    require_command cargo
    require_file "${DEV_REQUIREMENTS}"
    require_file "${PIXMAP_SOURCE}"
    require_file "${DESKTOP_TEMPLATE}"
    require_file "${REED_SOLOMON_MANIFEST}"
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

escape_sed_replacement() {
    # Keep special characters in a path literal when sed fills in the launcher.
    printf '%s' "$1" | sed 's/[&|\\]/\\&/g'
}


# ┌───────────────────────────────────────────────────────────────────────────┐
# │                   Install system packages and start Tor                   │
# └───────────────────────────────────────────────────────────────────────────┘

install_apt_dependencies() {
    # Install the system packages used to develop and run TFC on Debian or Ubuntu.
    echo "Installing Ubuntu/Debian system dependencies"

    sudo apt update
    sudo apt install -y \
        build-essential \
        cargo \
        curl \
        git \
        libffi-dev \
        libssl-dev \
        nodejs \
        npm \
        python3 \
        python3-dev \
        rustc \
        tor \
        wget
}

install_system_dependencies() {
    # Install system packages on machines that have apt.
    if command -v apt >/dev/null 2>&1; then
        install_apt_dependencies
    fi
}

ensure_tor_running() {
    # Start Tor now and on future boots on systems with systemctl.
    if ! command -v systemctl >/dev/null 2>&1; then
        return
    fi

    echo "Starting Tor service"
    sudo systemctl enable --now tor
}


# ┌───────────────────────────────────────────────────────────────────────────┐
# │                            Set up Python and uv                           │
# └───────────────────────────────────────────────────────────────────────────┘

download_uv() (
    # Download uv, check the archive hash, and unpack it into the cache.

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
    # Use the installed or cached uv command, or download the version listed above.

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

recreate_virtualenv() {
    # Replace the project's Python environment and install the development packages.
    echo "Recreating ${VENV_DIR}"

    # An environment made by an earlier installer may belong to root.
    rm -rf "${VENV_DIR}" 2>/dev/null || sudo rm -rf "${VENV_DIR}"

    # Use the system Python without letting uv download another one.
    "${UV_BIN}" venv \
        --python python3 \
        --link-mode copy \
        --no-managed-python \
        --no-python-downloads \
        "${VENV_DIR}"

    # PyCharm uses pip to list the packages in this environment.
    "${UV_BIN}" pip install \
        --python "${PYTHON_BIN}" \
        --link-mode copy \
        --no-managed-python \
        --no-python-downloads \
        -r "${DEV_REQUIREMENTS}" pip
}


# ┌───────────────────────────────────────────────────────────────────────────┐
# │                       Build the Reed-Solomon library                      │
# └───────────────────────────────────────────────────────────────────────────┘

install_reed_solomon_library() (
    # Finish writing the new library before replacing the one TFC loads.
    local staged_path

    staged_path="$(mktemp -- "${REED_SOLOMON_DIR}/.reed_solomon-XXXXXXXX")" || return
    schedule_file_cleanup "${staged_path}"
    install -m 644 -- "${REED_SOLOMON_OUTPUT}" "${staged_path}" &&
        sync -- "${staged_path}" &&
        mv -fT -- "${staged_path}" "${REED_SOLOMON_DIR}/libreed_solomon.so" &&
        sync -- "${REED_SOLOMON_DIR}"
)

build_reed_solomon_extension() {
    # Build the Reed-Solomon library for the development Python environment.
    echo "Building Reed-Solomon extension"

    # Download the dependencies listed in Cargo.lock, then build offline.
    cargo fetch --locked --manifest-path "${REED_SOLOMON_MANIFEST}"
    env PYO3_PYTHON="${PYTHON_BIN}" \
        cargo build --locked --offline --release --manifest-path "${REED_SOLOMON_MANIFEST}" \
            --target-dir "${REED_SOLOMON_DIR}/target"

    if [[ ! -s "${REED_SOLOMON_OUTPUT}" ]]; then
        echo "Error: Reed-Solomon extension build did not produce ${REED_SOLOMON_OUTPUT}" >&2
        exit 1
    fi
    if ! install_reed_solomon_library; then
        echo "Error: Reed-Solomon extension could not be installed" >&2
        exit 1
    fi
}


# ┌───────────────────────────────────────────────────────────────────────────┐
# │                        Install the desktop launcher                       │
# └───────────────────────────────────────────────────────────────────────────┘

render_desktop_launcher() {
    # Fill in the project path so the desktop launcher works from any folder.
    local rendered_desktop="$1"
    local project_root_escaped

    project_root_escaped="$(escape_sed_replacement "${PROJECT_ROOT}")"
    sed "s|/TFC_PROJECT_ROOT|${project_root_escaped}|g" \
        "${DESKTOP_TEMPLATE}" > "${rendered_desktop}"
}

install_desktop_assets() (
    # Install the TFC icon and launcher for the system's applications menu.
    local rendered_desktop

    echo "Installing desktop assets"
    rendered_desktop="$(mktemp)"
    schedule_file_cleanup "${rendered_desktop}"
    render_desktop_launcher "${rendered_desktop}"

    sudo install -o root -g root -m 644 "${PIXMAP_SOURCE}" "${PIXMAP_TARGET}"
    sudo install -o root -g root -m 644 "${rendered_desktop}" "${DESKTOP_TARGET}"
)


# ┌───────────────────────────────────────────────────────────────────────────┐
# │                         Run the development setup                         │
# └───────────────────────────────────────────────────────────────────────────┘

main() {
    # Set up system and Python dependencies, build the library, and add the launcher.
    require_command python3
    require_command sudo
    install_system_dependencies
    ensure_tor_running
    ensure_uv "${UV_ROOT}"
    check_development_inputs

    recreate_virtualenv
    build_reed_solomon_extension
    install_desktop_assets

    echo "Development environment is ready at ${PROJECT_ROOT}"
}

# Start setup only when the file is run directly.
if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
    main
fi
