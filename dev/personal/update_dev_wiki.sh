#!/usr/bin/env bash

# TFC - Onion-routed, endpoint secure messaging system
# Copyright (C) 2013-2027  Markus Ottela
#
# This file is part of TFC.
# TFC is free software: you can redistribute it and/or modify it under the terms
# of the GNU General Public License as published by the Free Software Foundation,
# either version 3 of the License, or (at your option) any later version.
#
# TFC is distributed in the hope that it will be useful, but WITHOUT ANY WARRANTY;
# without even the implied warranty of MERCHANTABILITY or FITNESS FOR A PARTICULAR
# PURPOSE. See the GNU General Public License for more details.
#
# You should have received a copy of the GNU General Public License along with TFC.
# If not, see <https://www.gnu.org/licenses/>.
#
# Refresh the wiki pages displayed by the Transmitter Program's Help viewer.
# Only affects ~/PycharmProjects/tfc/wiki/

# Stop on unexpected command failures or unset variables.
set -euo pipefail

# Find the project even when the script is run from another folder.
PROJECT_ROOT="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd -P)"

# ┌───────────────────────┐
# │ Preview configuration │
# └───────────────────────┘

WIKI_DESTINATION="${PROJECT_ROOT}/wiki"
PYTHON_BIN="${PROJECT_ROOT}/venv/bin/python3"


# ┌───────────────────────────────────────────────────────────────────────────┐
# │                                  Helpers                                  │
# └───────────────────────────────────────────────────────────────────────────┘

lock_wiki_refresh() {
    # Let only one refresh run at a time without creating a separate lock file.
    local wiki_lock

    # Open the project folder for flock and keep that handle until the refresh ends.
    exec {wiki_lock}<"${PROJECT_ROOT}"
    flock "${wiki_lock}"
}

create_preview_directory() {
    # Build beside the current preview so replacing it can use a rename.
    mktemp -d "${PROJECT_ROOT}/.wiki-preview.XXXXXXXX"
}

cleanup_wiki_preview() {
    # Restore the old preview if the new one never took its place.
    local preview="$1"
    local destination="$2"

    # Check for symlinks too, including ones whose target no longer exists.
    if [[ -e "${preview}/previous" || -L "${preview}/previous" ]] \
        && [[ ! -e "${destination}" && ! -L "${destination}" ]]; then
        mv -T -- "${preview}/previous" "${destination}" || return
    fi
    rm -r -- "${preview}"
}

schedule_preview_cleanup() {
    # Clean up the temporary preview when the refresh ends or is stopped.
    local cleanup_command

    # Quote both paths so they can be used after this function returns.
    printf -v cleanup_command 'cleanup_wiki_preview %q %q' "$1" "$2"
    # shellcheck disable=SC2064
    trap "${cleanup_command}" EXIT
    trap 'exit 130' INT
    trap 'exit 143' TERM
}


# ┌───────────────────────────────────────────────────────────────────────────┐
# │                           Prepare the Help preview                        │
# └───────────────────────────────────────────────────────────────────────────┘

check_preview_inputs() {
    # Check for the wiki and the project's Python environment before building.
    local wiki_source="$1"

    if [[ ! -f "${wiki_source}/Help.md" ]]; then
        printf 'Expected the wiki checkout at %s\n' "${wiki_source}" >&2
        return 1
    fi
    if [[ ! -x "${PYTHON_BIN}" ]]; then
        printf 'Expected the development Python environment at %s\n' "${PYTHON_BIN}" >&2
        return 1
    fi
}

ensure_wiki_renderer() {
    # Install the wiki packages if Python cannot start the Markdown renderer.
    local requirements="${PROJECT_ROOT}/install/requirements_files/requirements-wiki.txt"
    local uv_bin

    if "${PYTHON_BIN}" -c 'from markdown_it.main import MarkdownIt; MarkdownIt("gfm-like2", {"linkify": False})' \
        >/dev/null 2>&1; then
        return
    fi

    uv_bin="$(command -v uv || true)"
    uv_bin="${uv_bin:-${HOME}/.cache/tfc/uv-bin/uv}"
    if [[ -x "${uv_bin}" ]]; then
        "${uv_bin}" pip install --python "${PYTHON_BIN}" --link-mode copy --no-managed-python --no-python-downloads \
            --require-hashes --no-deps -r "${requirements}"
    else
        "${PYTHON_BIN}" -m pip install --require-hashes --no-deps -r "${requirements}"
    fi
}


# ┌───────────────────────────────────────────────────────────────────────────┐
# │                          Copy and render the wiki                         │
# └───────────────────────────────────────────────────────────────────────────┘

copy_wiki_source() {
    # Copy the Help articles, images, and attachments into the preview folder.
    local wiki_source="$1"
    local wiki_tree="$2"
    local article directory

    mkdir -- "${wiki_tree}"
    for article in "${wiki_source}/"*.md; do
        # Home.md is the GitHub wiki landing page.
        if [[ "${article##*/}" != Home.md ]]; then
            cp -- "${article}" "${wiki_tree}/"
        fi
    done
    for directory in images files; do
        if [[ -d "${wiki_source}/${directory}" ]]; then
            cp -a -- "${wiki_source}/${directory}" "${wiki_tree}/"
        fi
    done
}

render_wiki_diagrams() (
    # Turn Mermaid diagram blocks into PNG files and link them in the articles.
    local wiki_tree="$1"
    local article
    local -a articles=()

    for article in "${wiki_tree}/"*.md; do
        if [[ -f "${article}" ]] && LC_ALL=C grep -Eq '^[[:space:]]*(```|:::)mermaid[[:space:]]*$' "${article}"; then
            articles+=("${article}")
        fi
    done
    if (( ${#articles[@]} == 0 )); then
        return
    fi

    if ! command -v npm >/dev/null 2>&1; then
        echo 'Install Node.js and npm to render the wiki Mermaid diagrams.' >&2
        return 1
    fi

    # Use an installed browser with its sandbox available.
    if [[ -z "${PUPPETEER_EXECUTABLE_PATH:-}" ]]; then
        if [[ -x /snap/bin/chromium ]]; then
            PUPPETEER_EXECUTABLE_PATH='/snap/bin/chromium'
        else
            PUPPETEER_EXECUTABLE_PATH="$(command -v chromium || command -v chromium-browser || true)"
        fi
    fi
    if [[ -z "${PUPPETEER_EXECUTABLE_PATH}" ]]; then
        echo "Install Chromium to render wiki Mermaid diagrams. On Ubuntu, run 'sudo snap install chromium'." >&2
        return 1
    fi
    if [[ ! -x "${PUPPETEER_EXECUTABLE_PATH}" ]]; then
        printf 'PUPPETEER_EXECUTABLE_PATH is not executable: %s\n' "${PUPPETEER_EXECUTABLE_PATH}" >&2
        return 1
    fi
    export PUPPETEER_EXECUTABLE_PATH
    export PUPPETEER_SKIP_DOWNLOAD=true

    local -a npm_options=()
    if [[ "${PUPPETEER_EXECUTABLE_PATH}" == /snap/bin/chromium ]]; then
        # Put Mermaid's HTML and the temporary browser profiles where the Chromium Snap can read them.
        local snap_data="${HOME}/snap/chromium/common/tfc-mermaid"
        mkdir -p -- "${snap_data}" || return
        npm_options=(--cache "${snap_data}/npm")
        export PUPPETEER_TMP_DIR="${snap_data}"
    fi

    local images="${wiki_tree}/images/help-mermaid"
    mkdir -p -- "${wiki_tree}/images" || return
    mkdir -- "${images}" || return
    for article in "${articles[@]}"; do
        npm "${npm_options[@]}" exec --yes --package @mermaid-js/mermaid-cli@12.2.0 -- mmdc \
            --input "${article}" --output "${article}" --artefacts "${images}" \
            --outputFormat png --theme dark --backgroundColor transparent --scale 2 || return
    done
)

render_wiki_preview() (
    # Render the copied wiki for the Transmitter Help viewer.
    local wiki_tree="$1"

    cd -- "${PROJECT_ROOT}"
    render_wiki_diagrams "${wiki_tree}"
    "${PYTHON_BIN}" -m src.gui.transmitter.help.render_wiki "${wiki_tree}" --transmitter
)


# ┌───────────────────────────────────────────────────────────────────────────┐
# │                         Replace the Help preview                          │
# └───────────────────────────────────────────────────────────────────────────┘

replace_wiki_preview() {
    # Put the rendered wiki in place once every page has been built.
    local preview="$1"
    local destination="$2"

    # Move the old preview aside so cleanup can put it back if the next move fails.
    if [[ -e "${destination}" || -L "${destination}" ]]; then
        mv -T -- "${destination}" "${preview}/previous"
    fi
    mv -T -- "${preview}/wiki" "${destination}"
}


# ┌───────────────────────────────────────────────────────────────────────────┐
# │                         Refresh the local Help                            │
# └───────────────────────────────────────────────────────────────────────────┘

main() {
    # Build a new Help preview from the selected wiki folder.
    local wiki_source="${1:-${PROJECT_ROOT}_wiki_authoritative}"
    local preview

    check_preview_inputs "${wiki_source}"
    lock_wiki_refresh
    ensure_wiki_renderer

    preview="$(create_preview_directory)"
    schedule_preview_cleanup "${preview}" "${WIKI_DESTINATION}"
    copy_wiki_source "${wiki_source}" "${preview}/wiki"
    render_wiki_preview "${preview}/wiki"
    replace_wiki_preview "${preview}" "${WIKI_DESTINATION}"
    printf 'Refreshed local Help in %s\n' "${WIKI_DESTINATION}"
}

# Start the refresh only when the file is run directly.
if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
    main "$@"
fi
