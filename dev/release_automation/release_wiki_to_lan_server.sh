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

# Refresh local Transmitter Help and publish the master wiki to the LAN server.


WIKI_MANIFEST='pinned_hashes_wiki.txt'
WIKI_CONTENT_PATHS=(. ":(exclude,top)${WIKI_MANIFEST}" ":(exclude,top)${WIKI_MANIFEST}.asc")


check_wiki_checkouts() {
    # Verify the master pages and the destination checkout before taking the lock.
    local project_root="$1"
    local wiki_source="$2"
    local wiki_destination="$3"
    local wiki_license

    if [[ ! -f "${wiki_source}/Home.md" || ! -f "${wiki_source}/Help.md" ]]; then
        printf 'Expected Home.md and Help.md in %s\n' "${wiki_source}" >&2
        return 1
    fi
    wiki_license="$(cd -- "${project_root}" && venv/bin/python3 -c '
from src.gui.transmitter.help.help_files import TRANSMITTER_HELP_WIKI_LICENSE_PAGE
print(TRANSMITTER_HELP_WIKI_LICENSE_PAGE)
')" || return
    if [[ ! -f "${wiki_source}/${wiki_license}" ]]; then
        printf 'Expected %s in %s\n' "${wiki_license}" "${wiki_source}" >&2
        return 1
    fi

    if [[ "$(git -C "${wiki_destination}" rev-parse --show-toplevel)" != "${wiki_destination}" ]]; then
        printf 'Expected the wiki checkout at %s\n' "${wiki_destination}" >&2
        return 1
    fi
}

check_clean_wiki_checkout() {
    # Leave existing changes in the destination checkout for the user to resolve.
    local wiki_destination="$1"
    local wiki_status

    wiki_status="$(git -C "${wiki_destination}" status --porcelain --untracked-files=all)"
    if [[ -n "${wiki_status}" ]] || git -C "${wiki_destination}" rev-parse --verify --quiet MERGE_HEAD >/dev/null; then
        printf 'Commit or stash changes in %s before deploying the wiki.\n' "${wiki_destination}" >&2
        return 1
    fi
}

copy_wiki_snapshot() {
    # Mirror the master pages and assets into the temporary checkout.
    local wiki_source="$1"
    local checkout="$2"
    local unsupported_file

    rsync -a --delete --include='/*.md' --include='/images/***' --include='/files/***' --exclude='*' \
        "${wiki_source}/" "${checkout}/"
    unsupported_file="$(find "${checkout}" ! -type d ! -type f -print -quit)"
    if [[ -n "${unsupported_file}" ]]; then
        printf 'Wiki snapshots must contain regular files and directories.\n' >&2
        return 1
    fi
}

rewrite_wiki_links() (
    # Use extensionless links for the published wiki.
    local project_root="$1"
    local checkout="$2"

    cd -- "${project_root}"
    venv/bin/python3 -m src.gui.transmitter.help.wiki_markdown "${checkout}"
)

commit_wiki_changes() {
    local checkout="$1"

    git -C "${checkout}" add -A
    if ! git -C "${checkout}" diff --cached --quiet; then
        git -C "${checkout}" commit -m 'Update wiki from master'
    fi
}

fast_forward_wiki_checkout() {
    # Advance the destination only if its branch, commit and working tree still match.
    local wiki_destination="$1"
    local wiki_branch="$2"
    local wiki_head="$3"
    local checkout="$4"
    local wiki_status release

    wiki_status="$(git -C "${wiki_destination}" status --porcelain --untracked-files=all)"
    if [[ -n "${wiki_status}" || "$(git -C "${wiki_destination}" symbolic-ref HEAD)" != "${wiki_branch}" \
          || "$(git -C "${wiki_destination}" rev-parse HEAD)" != "${wiki_head}" ]]; then
        printf 'The LAN wiki checkout changed during deployment. Run release_wiki_to_lan_server.sh again.\n' >&2
        return 1
    fi

    release="$(git -C "${checkout}" rev-parse HEAD)"
    if [[ "${release}" != "${wiki_head}" ]]; then
        git -C "${wiki_destination}" merge --ff-only --no-overwrite-ignore "${release}"
    fi
}

remove_wiki_worktree() {
    # Remove the temporary checkout through Git before removing its staging directory.
    local wiki_destination="$1"
    local checkout="$2"

    if [[ -f "${checkout}/.git" ]]; then
        git -C "${wiki_destination}" worktree remove --force -- "${checkout}" || return
    fi
    rmdir -- "${checkout%/*}"
}


# ┌────────────────────────────────┐
# │ Choose the wiki content commit │
# └────────────────────────────────┘

wiki_content_commit() {
    # Reuse the earlier wiki commit if only the manifest or signature changed.
    local wiki_source="$1"
    local wiki_head="$2"
    local previous_commit

    # The first line tells us which commit supplied the last bundle's wiki files.
    if previous_commit="$(git -C "${wiki_source}" show "${wiki_head}:${WIKI_MANIFEST}" 2>/dev/null | sed -n '1p')" \
        && [[ "${previous_commit}" =~ ^([0-9a-f]{40}|[0-9a-f]{64})$ ]] \
        && git -C "${wiki_source}" merge-base --is-ancestor "${previous_commit}" "${wiki_head}" 2>/dev/null \
        && git -C "${wiki_source}" diff --quiet "${previous_commit}" "${wiki_head}" -- "${WIKI_CONTENT_PATHS[@]}"; then
        printf '%s\n' "${previous_commit}"
    else
        printf '%s\n' "${wiki_head}"
    fi
}


# ┌───────────────────────────────────────────────────────────────────────────┐
# │                           Build the wiki archive                          │
# └───────────────────────────────────────────────────────────────────────────┘

unpack_wiki_snapshot() {
    # Archive the selected commit and unpack a copy where diagrams can be rendered.
    local wiki_source="$1"
    local wiki_commit="$2"
    local bundle_dir="$3"
    local wiki_tree="${bundle_dir}/wiki"
    local unsupported_file

    git -C "${wiki_source}" archive --format=tar.gz "${wiki_commit}" -- "${WIKI_CONTENT_PATHS[@]}" \
        > "${bundle_dir}/wiki.tar.gz" || return
    mkdir "${wiki_tree}" || return
    tar -xzf "${bundle_dir}/wiki.tar.gz" -C "${wiki_tree}" || return

    # The installer expects plain files and folders, so reject links and other types.
    unsupported_file="$(find "${wiki_tree}" ! -type d ! -type f -print -quit)" || return
    if [[ -n "${unsupported_file}" ]]; then
        echo 'Wiki snapshots must contain regular files and directories.' >&2
        return 1
    fi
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

archive_rendered_wiki() {
    # Rebuild the archive with the images and links produced by Mermaid.
    local wiki_source="$1"
    local wiki_commit="$2"
    local bundle_dir="$3"
    local commit_time

    # Use the same order, timestamps, and ownership when rebuilding a commit.
    commit_time="$(git -C "${wiki_source}" show -s --format=%ct "${wiki_commit}")" || return
    tar --sort=name --mtime="@${commit_time}" --owner=0 --group=0 --numeric-owner \
        -czf "${bundle_dir}/wiki.tar.gz" -C "${bundle_dir}/wiki" .
}

build_wiki_archive() {
    # Render the archive on the workstation, where the Mermaid tools are installed.
    local wiki_source="$1"
    local wiki_commit="$2"
    local bundle_dir="$3"

    unpack_wiki_snapshot "${wiki_source}" "${wiki_commit}" "${bundle_dir}" || return
    render_wiki_diagrams "${bundle_dir}/wiki" || return
    if [[ -d "${bundle_dir}/wiki/images/help-mermaid" ]]; then
        archive_rendered_wiki "${wiki_source}" "${wiki_commit}" "${bundle_dir}" || return
    fi
}

# ┌────────────────────────────────┐
# │ Stage and publish the LAN wiki │
# └────────────────────────────────┘

create_lan_bundle_directory() {
    # Make a temporary folder for the files in the LAN download.
    mktemp -d -t tfc-wiki-release.XXXXXXXX
}

read_clean_wiki_head() {
    # Get the wiki's current commit after checking for uncommitted changes or a merge.
    local wiki_source="$1"
    local wiki_head wiki_status

    # Check that Git has a commit to use as the source for the download.
    if ! wiki_head="$(git -C "${wiki_source}" rev-parse --verify --quiet 'HEAD^{commit}')"; then
        echo "Expected a committed wiki checkout at ${wiki_source}" >&2
        return 1
    fi
    # Files you haven't added to Git are fine.
    wiki_status="$(git -C "${wiki_source}" status --porcelain --untracked-files=no)" || return
    if [[ -n "${wiki_status}" ]] \
        || git -C "${wiki_source}" rev-parse --verify --quiet MERGE_HEAD >/dev/null; then
        echo 'Resolve conflicts and commit local wiki changes before signing.' >&2
        return 1
    fi

    printf '%s\n' "${wiki_head}"
}

check_wiki_fast_forward() {
    # Check that the local wiki contains the latest commit on the LAN server.
    local wiki_source="$1"
    local wiki_head="$2"
    local wiki_remote="$3"
    local remote_ref remote_commit

    remote_ref="$(git -C "${wiki_source}" ls-remote --refs "${wiki_remote}" refs/heads/master)" || return
    # Git prints the commit ID followed by the branch name. Keep only the ID.
    remote_commit="${remote_ref%%$'\t'*}"
    if [[ -n "${remote_commit}" ]] \
        && ! git -C "${wiki_source}" merge-base --is-ancestor "${remote_commit}" "${wiki_head}" 2>/dev/null; then
        echo 'The LAN wiki is ahead or has diverged. Resolve the history locally before signing.' >&2
        return 1
    fi
}

# ┌────────────────────────────┐
# │ Publish the staged snapshot │
# └────────────────────────────┘

read_lan_wiki_key_pin() {
    local installer="$1"
    local key_hash

    key_hash="$(sed -n "s/^WIKI_KEY_DIGEST='\([0-9a-f]\{128\}\)'$/\1/p" "${installer}")" || return
    if [[ ! "${key_hash}" =~ ^[0-9a-f]{128}$ ]]; then
        printf 'Expected a wiki public key pin in %s.\n' "${installer}" >&2
        return 1
    fi
    printf '%s\n' "${key_hash}"
}

create_remote_wiki_directory() {
    local target="$1"
    local server_home="$2"
    local remote_command remote_stage

    # Quote the path for the shell SSH starts on the server.
    printf -v remote_command 'mktemp -d -- %q' "${server_home%/}/wiki-release.XXXXXXXX"
    # shellcheck disable=SC2029
    remote_stage="$(ssh -nT "${SSH_OPTIONS[@]}" "${target}" "${remote_command}")" || return
    if [[ "${remote_stage%/*}" != "${server_home%/}" || ! "${remote_stage##*/}" =~ ^wiki-release\.[[:alnum:]]{8}$ ]]; then
        printf 'Unexpected LAN wiki staging directory: %s\n' "${remote_stage}" >&2
        return 1
    fi
    printf '%s\n' "${remote_stage}"
}

stage_wiki_repository() {
    # Seed the private staging repository from Dulwich before sending new Git objects.
    local target="$1"
    local wiki_repository="$2"
    local remote_stage="$3"
    local wiki_source="$4"
    local wiki_head="$5"
    local remote_command

    printf -v remote_command 'git clone --quiet --bare -- %q %q' "${wiki_repository}" "${remote_stage}/wiki.git"
    # shellcheck disable=SC2029  # The repository paths are quoted for the remote shell.
    ssh -nT "${SSH_OPTIONS[@]}" "${target}" "${remote_command}" || return
    git -C "${wiki_source}" push -- "${target}:${remote_stage}/wiki.git" "${wiki_head}:refs/heads/snapshot"
}

run_remote_wiki_publisher() {
    local target="$1"
    local remote_stage="$2"
    local wiki_repository="$3"
    local destination="$4"
    local wiki_commit="$5"
    local key_hash="$6"
    local remote_command

    printf -v remote_command 'bash %q %q %q %q %q %q' \
        "${remote_stage}/publish_wiki_inside_remote.sh" "${remote_stage}" "${wiki_repository}" \
        "${destination}" "${wiki_commit}" "${key_hash}"
    # shellcheck disable=SC2029  # The publisher arguments are quoted for the remote shell.
    ssh -nT "${SSH_OPTIONS[@]}" "${target}" "${remote_command}"
}

update_local_wiki_checkout() {
    local wiki_source="$1"
    local wiki_head="$2"
    local staged_repository="$3"
    local current_head

    current_head="$(read_clean_wiki_head "${wiki_source}")" || return
    if [[ "${current_head}" != "${wiki_head}" ]]; then
        printf 'The local wiki checkout changed during publication. Fetch the signed wiki before releasing again.\n' >&2
        return 1
    fi
    git -C "${wiki_source}" fetch --no-tags -- "${staged_repository}" refs/heads/signed-wiki || return
    git -C "${wiki_source}" merge --ff-only --no-overwrite-ignore FETCH_HEAD
}

publish_wiki_snapshot() (
    local target="$1"
    local server_home="$2"
    local wiki_repository="$3"
    local wiki_source="$4"
    local wiki_head="$5"
    local wiki_commit="$6"
    local bundle_dir="$7"
    local remote_stage key_hash

    # shellcheck disable=SC2153  # PROJECT_ROOT comes from install_lan_server_remotely.sh.
    key_hash="$(read_lan_wiki_key_pin "${PROJECT_ROOT}/dev/install_dev.sh")" || return
    remote_stage="$(create_remote_wiki_directory "${target}" "${server_home}")" || return
    schedule_remote_cleanup "${target}" "${remote_stage}"

    stage_wiki_repository "${target}" "${wiki_repository}" "${remote_stage}" "${wiki_source}" "${wiki_head}" || return
    rsync --archive --protect-args --rsh="ssh ${SSH_OPTIONS[*]}" -- \
        "${bundle_dir}/wiki.tar.gz" "${PROJECT_ROOT}/dev/lan_server/remote/publish_wiki_inside_remote.sh" \
        "${target}:${remote_stage}/" || return
    run_remote_wiki_publisher "${target}" "${remote_stage}" "${wiki_repository}" \
        "${server_home}/wiki-bundle.tar" "${wiki_commit}" "${key_hash}" || return
    update_local_wiki_checkout "${wiki_source}" "${wiki_head}" "${target}:${remote_stage}/wiki.git"
)

publish_lan_wiki() (
    # Prepare the archive on the workstation and let the LAN server publish it.
    local target="$1"
    local server_home="${TFC_DEV_SERVER_HOME:-tfc_dev_server/git_server}"
    local wiki_source="${PROJECT_ROOT}.wiki_lan"
    # shellcheck disable=SC2153  # WIKI_REPOSITORY comes from install_lan_server_remotely.sh.
    local wiki_repository="${server_home}/repos/${OWNER}/${WIKI_REPOSITORY}"
    local wiki_head wiki_commit bundle_dir

    export GIT_SSH_COMMAND="ssh ${SSH_OPTIONS[*]}"
    export GIT_NO_LAZY_FETCH=1

    check_ssh_target "${target}" || return
    check_repository_settings "${OWNER}" "${REPOSITORY}" "${SERVER_PORT}" || return

    if [[ "$(git -C "${wiki_source}" rev-parse --show-toplevel)" != "${wiki_source}" ]]; then
        printf 'Expected the LAN wiki checkout at %s\n' "${wiki_source}" >&2
        return 1
    fi
    wiki_head="$(read_clean_wiki_head "${wiki_source}")" || return
    check_wiki_fast_forward "${wiki_source}" "${wiki_head}" "${target}:${wiki_repository}" || return
    wiki_commit="$(wiki_content_commit "${wiki_source}" "${wiki_head}")" || return

    bundle_dir="$(create_lan_bundle_directory)" || return
    schedule_directory_cleanup "${bundle_dir}"
    build_wiki_archive "${wiki_source}" "${wiki_commit}" "${bundle_dir}" || return
    publish_wiki_snapshot "${target}" "${server_home}" "${wiki_repository}" \
                          "${wiki_source}" "${wiki_head}" "${wiki_commit}" "${bundle_dir}" || return
    printf 'Published signed wiki bundle for %s\n' "${wiki_commit}"
)


# ┌──────┐
# │ Main │
# └──────┘

update_lan_wiki_checkout() (
    # Refresh local Help and the LAN wiki checkout from one snapshot.
    local project_root="$1"
    local wiki_source="$2"
    local wiki_destination="$3"
    local wiki_branch wiki_head stage checkout

    wiki_branch="$(git -C "${wiki_destination}" symbolic-ref HEAD)"
    wiki_head="$(git -C "${wiki_destination}" rev-parse HEAD)"
    check_clean_wiki_checkout "${wiki_destination}"

    # Render Help before changing the staged Markdown links for the LAN wiki.
    stage="$(mktemp -d -t tfc-wiki-deploy.XXXXXXXX)"
    checkout="${stage}/checkout"
    trap 'remove_wiki_worktree "${wiki_destination}" "${checkout}"' EXIT
    trap 'exit 130' INT
    trap 'exit 143' TERM
    git -C "${wiki_destination}" worktree add --quiet --detach "${checkout}" "${wiki_head}"
    copy_wiki_snapshot "${wiki_source}" "${checkout}"
    bash "${project_root}/dev/personal/update_dev_wiki.sh" "${checkout}"
    rewrite_wiki_links "${project_root}" "${checkout}"
    commit_wiki_changes "${checkout}"

    fast_forward_wiki_checkout "${wiki_destination}" "${wiki_branch}" "${wiki_head}" "${checkout}"
    printf 'LAN wiki checkout is ready at %s\n' "${wiki_destination}"
)

release_lan_wiki() (
    set -euo pipefail

    local project_root wiki_source wiki_destination wiki_lock
    project_root="$(cd -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd -P)"
    wiki_source="${project_root}_wiki_authoritative"
    wiki_destination="${project_root}.wiki_lan"

    # Keep concurrent releases from changing the checkout between updating and signing it.
    check_wiki_checkouts "${project_root}" "${wiki_source}" "${wiki_destination}"
    exec {wiki_lock}<"${wiki_destination}"
    flock "${wiki_lock}"
    update_lan_wiki_checkout "${project_root}" "${wiki_source}" "${wiki_destination}"

    source "${project_root}/dev/lan_server/install_lan_server_remotely.sh"
    publish_lan_wiki "${TFC_LAN_WIKI_SERVER:-${DEFAULT_SERVER}}"
)

if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
    release_lan_wiki
fi
