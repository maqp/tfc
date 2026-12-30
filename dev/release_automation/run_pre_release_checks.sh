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
# Run the local release checks or provide shared functions to the release scripts.

# Stop on unexpected command failures or unset variables.
set -euo pipefail

# Find the project even when the script is run from another folder.
SCRIPT_DIR="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")" && pwd -P)"
PROJECT_ROOT="$(cd -- "${SCRIPT_DIR}/../.." && pwd -P)"

# ┌───────────────────────┐
# │ Release configuration │
# └───────────────────────┘

BOOTSTRAP_PYTHON="${TFC_DEPLOY_PYTHON:-/usr/bin/python3}"

UV_VERSION='0.14.0'
declare -A uv_archive_hashes=(
    ['uv-aarch64-unknown-linux-gnu.tar.gz']='8c02faed8eca1fba99194a9ee56c4795ff78d894bb28559cc2898257d7a88fef'
    ['uv-x86_64-unknown-linux-gnu.tar.gz']='5ef099434875a9c9178db4c6d058b829f9b0619aaf9258ee38dec848acc216b9'
)
UV_BIN=''
RELEASE_WORKDIR=''


# ┌───────────────────────────────────────────────────────────────────────────┐
# │                                  Helpers                                  │
# └───────────────────────────────────────────────────────────────────────────┘

print_step() {
    # Print a heading for the current release step.

    printf '\n== %s ==\n' "$*"
}

cleanup_release_directory() {
    if [[ -n "${RELEASE_WORKDIR}" ]]; then
        rm -rf -- "${RELEASE_WORKDIR}"
    fi
}

check_bootstrap_python() {
    # Check that the selected Python can be run before creating any environments.

    if [[ ! -x "${BOOTSTRAP_PYTHON}" ]]; then
        echo "Python interpreter not found: ${BOOTSTRAP_PYTHON}" >&2
        return 1
    fi
}


# ┌───────────────────────────────────────────────────────────────────────────┐
# │                            Set up Python and uv                           │
# └───────────────────────────────────────────────────────────────────────────┘

download_uv() {
    # Download uv, check the archive hash, and unpack it into the given folder.

    local uv_root="$1"
    local architecture
    local archive_name
    local archive_url
    local expected_hash
    local archive_path

    case "$(uname -m)" in
        x86_64|amd64 ) architecture='x86_64-unknown-linux-gnu' ;;
        aarch64|arm64 ) architecture='aarch64-unknown-linux-gnu' ;;
        * ) echo 'Unsupported CPU architecture for uv.' >&2; return 1 ;;
    esac
    archive_name="uv-${architecture}.tar.gz"
    archive_url="https://github.com/astral-sh/uv/releases/download/${UV_VERSION}/${archive_name}"
    expected_hash="${uv_archive_hashes[${archive_name}]}"
    archive_path="${RELEASE_WORKDIR}/${archive_name}"

    curl --fail --location --silent --show-error --output "${archive_path}" "${archive_url}" || return
    if ! echo "${expected_hash}  ${archive_path}" | sha256sum --check --status; then
        echo "uv archive checksum failed: ${archive_name}" >&2
        return 1
    fi
    mkdir -p "${uv_root}" || return
    tar -xzf "${archive_path}" -C "${uv_root}" --strip-components=1
}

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

create_virtualenv() {
    # Create a separate Python environment using the selected Python installation.

    local env_dir="$1"

    "${UV_BIN}" venv --python "${BOOTSTRAP_PYTHON}" --link-mode copy \
        --no-managed-python --no-python-downloads "${env_dir}"
}

create_release_environment() {
    # Set up the Python environment in the release directory.

    ensure_uv "${HOME}/.cache/tfc/uv-bin" || return
    check_bootstrap_python || return

    # Keep Python's cache in the temporary folder and ignore user Python settings.
    export PYTHONPYCACHEPREFIX="${RELEASE_WORKDIR}/pycache"
    export PYTHONNOUSERSITE=1
    unset PYTHONHOME PYTHONPATH
    print_step "Creating deployment environment in ${RELEASE_WORKDIR}"
    create_virtualenv "${RELEASE_WORKDIR}/automation/venv"
    AUTOMATION_PYTHON="${RELEASE_WORKDIR}/automation/venv/bin/python"
}


# ┌───────────────────────────────────────────────────────────────────────────┐
# │                        Check the installer packages                       │
# └───────────────────────────────────────────────────────────────────────────┘

check_runtime_startup() {
    # Check that the required modules load and Qt starts without a display.

    local env_python="$1"
    local role="$2"

    QT_QPA_PLATFORM=offscreen "${env_python}" - "${role}" <<'PY'
import importlib
import sys

from PySide6.QtCore import qVersion
from PySide6.QtWidgets import QApplication

modules = ['cryptography.hazmat.primitives.asymmetric.x448',
           'nacl.bindings', 'serial', 'PySide6.QtPrintSupport']
if sys.argv[1] in ('endpoint', 'local'):
    modules.append('argon2.low_level')
if sys.argv[1] in ('relay', 'local'):
    modules.extend(['flask', 'requests', 'socks', 'stem.control'])
for module in modules:
    importlib.import_module(module)
application = QApplication([])
print(f'{sys.argv[1]} imports and offscreen Qt {qVersion()} startup passed.')
PY
}

check_requirement_environment() {
    # Install the recorded packages and check that they load for this setup.

    local role="$1"
    shift

    local env_dir="${RELEASE_WORKDIR}/${role}/venv"
    local env_python="${env_dir}/bin/python"
    local requirement_file
    local requirement_args=()

    for requirement_file in "$@"; do
        requirement_args+=(-r "${PROJECT_ROOT}/${requirement_file}")
    done

    print_step "Checking ${role} requirements in a fresh virtualenv"
    create_virtualenv "${env_dir}"
    "${UV_BIN}" pip install --python "${env_python}" --no-managed-python --no-python-downloads \
        --require-hashes --no-deps "${requirement_args[@]}"
    "${UV_BIN}" pip check --python "${env_python}"
    check_runtime_startup "${env_python}" "${role}"
}

test_requirement_files_with_pinned_hashes() {
    # Check the Python packages for endpoint, relay, and local installs.

    check_requirement_environment endpoint install/requirements_files/requirements.txt
    check_requirement_environment relay install/requirements_files/requirements-relay.txt
    # The local installer combines both requirement sets in one environment.
    check_requirement_environment local \
        install/requirements_files/requirements.txt install/requirements_files/requirements-relay.txt
}


# ┌───────────────────────────────────────────────────────────────────────────┐
# │                             Run the unit tests                            │
# └───────────────────────────────────────────────────────────────────────────┘

write_runtime_constraints() {
    # Write the installers' exact package versions so the tests use them too.

    local constraints="$1"
    awk '/^[[:alnum:]_.-]+==/ {print $1}' \
        "${PROJECT_ROOT}/install/requirements_files/requirements.txt" \
        "${PROJECT_ROOT}/install/requirements_files/requirements-relay.txt" | sort -u > "${constraints}"
}

create_development_environment() {
    # Install the development tools with the package versions the installers use.

    local env_dir="$1"
    local env_python="${env_dir}/bin/python"
    local constraints="${RELEASE_WORKDIR}/runtime-constraints.txt"

    write_runtime_constraints "${constraints}"
    create_virtualenv "${env_dir}"
    "${UV_BIN}" pip install --python "${env_python}" --no-managed-python --no-python-downloads -c "${constraints}" \
        -r "${PROJECT_ROOT}/install/requirements_files/requirements-dev.txt"
    "${UV_BIN}" pip install --python "${env_python}" --no-managed-python --no-python-downloads \
        --require-hashes --no-deps -r "${PROJECT_ROOT}/install/requirements_files/requirements-wiki.txt"
    "${UV_BIN}" pip check --python "${env_python}"
}

run_unit_tests() {
    # Run the unit tests with the same dependency versions the installers use.

    local env_dir="${RELEASE_WORKDIR}/unit-tests/venv"
    local env_python="${env_dir}/bin/python"

    print_step 'Testing in a separate development virtualenv'
    create_development_environment "${env_dir}"
    QT_QPA_PLATFORM=offscreen TFC_E2E_INTERACTIVE=0 "${env_python}" -m pytest \
        -o "cache_dir=${RELEASE_WORKDIR}/pytest-cache" tests/unittests
}


# ┌───────────────────────────────────────────────────────────────────────────┐
# │                      Update and check the installers                      │
# └───────────────────────────────────────────────────────────────────────────┘

update_installer_digests() {
    # Update the file hashes and check both the production and test installers.

    local production_installer="${PROJECT_ROOT}/install/install.sh"
    local lan_installer="${PROJECT_ROOT}/dev/install_dev.sh"
    local endpoint_settings='/^(URL_REPOSITORY|WIKI_KEY_DIGEST)=/d'

    print_step 'Updating installer pinned BLAKE2b hashes'
    "${AUTOMATION_PYTHON}" "${SCRIPT_DIR}/update_pinned_hashes.py" \
        "${production_installer}" "${lan_installer}"
    print_step 'Checking that both installers use the same installation code'
    diff -u --label install/install.sh --label dev/install_dev.sh \
        <(sed -E "${endpoint_settings}" "${production_installer}") \
        <(sed -E "${endpoint_settings}" "${lan_installer}") || return
    print_step 'Verifying both installers'
    bash "${production_installer}" test
    bash "${lan_installer}" test
}


# ┌───────────────────────────────────────────────────────────────────────────┐
# │                            Update dependencies                            │
# └───────────────────────────────────────────────────────────────────────────┘

update_python_requirements() {
    print_step 'Updating Python requirements and hashes'
    "${AUTOMATION_PYTHON}" "${SCRIPT_DIR}/update_requirements_files.py"
}

update_uv_pins() {
    print_step 'Updating uv version and hashes'
    "${AUTOMATION_PYTHON}" "${SCRIPT_DIR}/update_uv_pins.py"
}

update_rust_dependencies() {
    local manifest_path="${PROJECT_ROOT}/reed_solomon/Cargo.toml"

    print_step 'Updating Reed-Solomon dependencies'
    if cargo upgrade --help >/dev/null 2>&1; then
        cargo upgrade --manifest-path "${manifest_path}" || return
    else
        echo 'cargo upgrade unavailable; keeping Cargo.toml version constraints.'
    fi
    cargo update --manifest-path "${manifest_path}"
}

# ┌───────────────────────────────┐
# │ Sign the installer separately │
# └───────────────────────────────┘

sign_the_installer() {
    # Sign the production installer when this function is called separately.

    print_step 'Signing production installer'
    gpg --detach-sign --armor "${PROJECT_ROOT}/install/install.sh"
}


# ┌───────────────────────────────────────────────────────────────────────────┐
# │                        Run the local release checks                       │
# └───────────────────────────────────────────────────────────────────────────┘

main() {
    # Check the installer packages, run unit tests, and refresh the file hashes.

    cd "${PROJECT_ROOT}"
    trap cleanup_release_directory EXIT
    trap 'exit 130' INT
    trap 'exit 143' TERM
    RELEASE_WORKDIR="$(mktemp -d -t tfc-release.XXXXXXXX)"
    create_release_environment

    update_python_requirements
    update_uv_pins
    update_rust_dependencies

    test_requirement_files_with_pinned_hashes
    run_unit_tests
    update_installer_digests
    print_step 'Local release preparation completed successfully'
}

# Run the checks when invoked directly.
if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
    main
fi
