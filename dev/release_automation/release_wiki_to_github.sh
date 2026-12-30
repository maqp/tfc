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

# Prepare the signed wiki, push the pages, and publish the Help bundle.

GITHUB_WIKI_BRANCH='github-wiki-release'
GITHUB_WIKI_BASE='refs/remotes/origin/master'
GITHUB_WIKI_MANIFEST='pinned_hashes_wiki.txt'
GITHUB_WIKI_REPOSITORY='maqp/tfc'


# ┌──────────────────────────┐
# │ Copy and hash wiki files │
# └──────────────────────────┘

lock_wiki_checkout() {
    # Lock tfc.wiki until the release exits.

    local wiki_destination="$1"
    local wiki_lock

    exec {wiki_lock}<"${wiki_destination}" || return
    flock "${wiki_lock}"
}

read_wiki_release_base() {
    # Print the starting commit from the release branch or the local origin/master ref.

    local wiki_destination="$1"
    local original_ref="$2"
    local original_head="$3"
    local github_head

    github_head="$(git -C "${wiki_destination}" rev-parse --verify "${GITHUB_WIKI_BASE}^{commit}")" || return
    if [[ "${original_ref}" == "refs/heads/${GITHUB_WIKI_BRANCH}" ]]; then
        if ! git -C "${wiki_destination}" merge-base --is-ancestor "${github_head}" "${original_head}"; then
            printf 'The wiki release branch is missing commits from origin/master. Update it before signing.\n' >&2
            return 1
        fi
        printf '%s\n' "${original_head}"
    elif git -C "${wiki_destination}" show-ref --verify --quiet "refs/heads/${GITHUB_WIKI_BRANCH}"; then
        printf 'Switch to %s in %s before preparing another release.\n' "${GITHUB_WIKI_BRANCH}" "${wiki_destination}" >&2
        return 1
    else
        # Start from origin/master to keep the local LAN commits out of the GitHub release.
        printf '%s\n' "${github_head}"
    fi
}

create_wiki_worktree() {
    # Open a temporary checkout at the starting commit for the release.

    local wiki_destination="$1"
    local original_ref="$2"
    local original_head="$3"
    local checkout="$4"
    local release_base

    release_base="$(read_wiki_release_base "${wiki_destination}" "${original_ref}" "${original_head}")" || return
    git -C "${wiki_destination}" worktree add --quiet --detach "${checkout}" "${release_base}"
}

write_github_wiki_manifest() (
    # Write the wiki commit ID and hashes in the format used by the Help bundle.

    local project_root="$1"
    local checkout="$2"
    local signing_dir="$3"
    local wiki_head wiki_commit

    wiki_head="$(git -C "${checkout}" rev-parse HEAD)"
    wiki_commit="$(wiki_content_commit "${checkout}" "${wiki_head}")"
    build_wiki_archive "${checkout}" "${wiki_commit}" "${signing_dir}" || return
    source "${project_root}/dev/lan_server/remote/publish_wiki_inside_remote.sh"
    write_wiki_hashes "${wiki_commit}" "${signing_dir}"
)

cleanup_wiki_release() {
    # Remove the temporary checkout and signing files.

    local wiki_destination="$1"
    local stage="$2"
    local checkout="${stage}/checkout"

    if [[ -f "${checkout}/.git" ]]; then
        git -C "${wiki_destination}" worktree remove --force -- "${checkout}" || return
    fi
    rm -r -- "${stage}"
}

schedule_wiki_release_cleanup() {
    # Clean up on exit, including when the release is interrupted.

    local cleanup_command

    # Quote both paths so the trap can use them after this function returns.
    printf -v cleanup_command 'cleanup_wiki_release %q %q' "$1" "$2"
    # shellcheck disable=SC2064
    trap "${cleanup_command}" EXIT
    trap 'exit 130' INT
    trap 'exit 143' TERM
}


# ┌─────────────────────────────────┐
# │ Send hashes and check signature │
# └─────────────────────────────────┘

ensure_dependencies() {
    # Check that Wormhole, Zenity, and the GPG commands are available.

    local program

    for program in wormhole zenity gpg gpgv; do
        if ! command -v "${program}" >/dev/null; then
            printf 'Install %s before running this script.\n' "${program}" >&2
            return 1
        fi
    done
}

load_wiki_verification_key() {
    # Keep the same binary keyring for verification and publication.

    local public_key="$1"
    local signing_dir="$2"
    local bundle_key="${signing_dir}/wiki-key.gpg"
    local key_records

    if [[ ! -s "${public_key}" ]]; then
        printf 'Export the binary OpenPGP wiki public key to %s.\n' "${public_key}" >&2
        return 1
    fi
    install -m 644 -- "${public_key}" "${bundle_key}" || return

    # Inspect the export in isolation and reject files containing secret keys or multiple certificates.
    if ! key_records="$(gpg --no-options --batch --homedir "${signing_dir}" --no-default-keyring \
                --no-armor --with-colons --show-keys "${bundle_key}")" \
        || ! awk -F: '$1 == "pub" { public_keys++ }
                     $1 == "sec" || $1 == "ssb" { secret_keys++ }
                     END { exit (public_keys != 1 || secret_keys != 0) }' <<< "${key_records}"; then
        printf 'Expected a single binary OpenPGP public key in %s.\n' "${public_key}" >&2
        return 1
    fi
}

read_github_wiki_tag() {
    # Check that existing installers will accept the bundled public key.

    local installer="$1"
    local public_key="$2"
    local pinned_digest key_hash

    pinned_digest="$(sed -n "s/^WIKI_KEY_DIGEST='\([0-9a-f]\{128\}\)'$/\1/p" "${installer}")" || return
    key_hash="$(b2sum < "${public_key}")" || return
    if [[ "${key_hash%% *}" != "${pinned_digest}" ]]; then
        printf 'The bundled wiki key does not match the key hash in %s.\n' "${installer}" >&2
        return 1
    fi
    printf 'wiki-%s\n' "${pinned_digest:0:24}"
}

send_wiki_manifest() (
    # Print the checksum and send the hash list as pinned_hashes.txt through Wormhole.

    local signing_dir="$1"
    local wiki_destination="$2"
    local manifest="${signing_dir}/${GITHUB_WIKI_MANIFEST}"
    local transfer_path="${wiki_destination}/pinned_hashes.txt"
    local transfer_copy="${signing_dir}/pinned_hashes.txt"

    # Keep the copy used to check the signature separate from the file Wormhole sends.
    cp -- "${manifest}" "${transfer_copy}"
    ln -T -- "${transfer_copy}" "${transfer_path}"
    trap 'if [[ "${transfer_copy}" -ef "${transfer_path}" ]]; then rm -- "${transfer_path}"; fi' EXIT
    trap 'exit 130' INT
    trap 'exit 143' TERM

    printf 'Run b2sum on the received file and compare the result with the checksum below.\n'
    b2sum -- "${transfer_path}"
    wormhole send "${transfer_path}"
    cmp -- "${manifest}" "${transfer_path}"
)

wait_for_wiki_signature() {
    # Ask for a detached signature until it verifies or the user cancels.

    local signing_dir="$1"
    local manifest="${signing_dir}/${GITHUB_WIKI_MANIFEST}"
    local signature_copy selection

    signature_copy="$(mktemp -- "${manifest}.asc.XXXXXXXX")" || return
    while true; do
        if ! selection="$(zenity --file-selection --title='Choose the detached wiki signature')"; then
            rm -- "${signature_copy}"
            printf 'Canceled without choosing a signature for %s.\n' "${GITHUB_WIKI_MANIFEST}" >&2
            return 1
        fi

        # Keep the exact copy GPG checked.
        if [[ -f "${selection}" ]] && cp -- "${selection}" "${signature_copy}" \
            && gpgv --homedir "${signing_dir}" --keyring "${signing_dir}/wiki-key.gpg" \
                "${signature_copy}" "${manifest}"; then
            mv -T -- "${signature_copy}" "${manifest}.asc" || return
            printf 'Signature verified for %s.\n' "${GITHUB_WIKI_MANIFEST}"
            return
        fi
        printf 'Invalid signature for %s. Choose another file.\n' "${GITHUB_WIKI_MANIFEST}" >&2
    done
}


# ┌──────────────────────────┐
# │ Commit the signed wiki   │
# └──────────────────────────┘

commit_signed_wiki() {
    # Add the hash list and signature to Git and ask for a commit message.

    local checkout="$1"
    local signing_dir="$2"
    local manifest="${GITHUB_WIKI_MANIFEST}"

    install -m 644 -- "${signing_dir}/${manifest}" "${signing_dir}/${manifest}.asc" "${checkout}/"
    git -C "${checkout}" add -- "${manifest}" "${manifest}.asc"
    if ! git -C "${checkout}" diff --cached --quiet; then
        git -C "${checkout}" commit --edit -m 'Sign GitHub wiki'
    fi
}

check_signed_wiki_commit() {
    # Check that Git saved the verified hash list, signature, and wiki files.

    local checkout="$1"
    local signing_dir="$2"
    local manifest="${GITHUB_WIKI_MANIFEST}"
    local content_commit

    git -C "${checkout}" show "HEAD:${manifest}" | cmp -- "${signing_dir}/${manifest}" - || return
    git -C "${checkout}" show "HEAD:${manifest}.asc" | cmp -- "${signing_dir}/${manifest}.asc" - || return

    # Compare the wiki files with the commit named in the hash list.
    IFS= read -r content_commit < "${signing_dir}/${manifest}" || return
    if ! git -C "${checkout}" diff --quiet "${content_commit}" HEAD -- \
        . ":(exclude,top)${manifest}" ":(exclude,top)${manifest}.asc"; then
        printf 'The committed wiki files differ from the files that were signed.\n' >&2
        return 1
    fi
}

update_github_wiki_checkout() {
    # Move tfc.wiki to the signed commit if the checkout stayed unchanged.

    local wiki_destination="$1"
    local original_ref="$2"
    local original_head="$3"
    local checkout="$4"
    local signing_dir="$5"
    local release_commit

    check_signed_wiki_commit "${checkout}" "${signing_dir}" || return
    release_commit="$(git -C "${checkout}" rev-parse HEAD)" || return
    check_clean_wiki_checkout "${wiki_destination}" || return
    if [[ "$(git -C "${wiki_destination}" symbolic-ref HEAD)" != "${original_ref}" \
        || "$(git -C "${wiki_destination}" rev-parse HEAD)" != "${original_head}" ]]; then
        printf 'The wiki checkout changed during signing. Restart the release.\n' >&2
        return 1
    fi

    if [[ "${original_ref}" == "refs/heads/${GITHUB_WIKI_BRANCH}" ]]; then
        git -C "${wiki_destination}" merge --ff-only --no-overwrite-ignore "${release_commit}" || return
    else
        git -C "${wiki_destination}" switch --no-overwrite-ignore --no-track \
            -c "${GITHUB_WIKI_BRANCH}" "${release_commit}" || return
    fi
    printf 'Signed wiki commit %s is ready in %s.\n' "${release_commit}" "${wiki_destination}"
}

pack_github_wiki_bundle() (
    # Pack the verified files using the same bundle format as the LAN release.

    local project_root="$1"
    local signing_dir="$2"

    source "${project_root}/dev/lan_server/remote/publish_wiki_inside_remote.sh"
    pack_wiki_bundle "${signing_dir}"
)

publish_github_wiki_bundle() {
    # Keep the download URL stable across wiki edits signed with the same key.

    local bundle="$1"
    local tag="$2"
    local draft
    local -a repository=(--repo "${GITHUB_WIKI_REPOSITORY}")

    if ! draft="$(gh release view "${tag}" "${repository[@]}" --json isDraft --jq '.isDraft')"; then
        gh release create "${tag}" "${bundle}" "${repository[@]}" \
            --target master --prerelease --latest=false --title "Signed wiki ${tag#wiki-}" \
            --notes 'Signed offline Help bundle for the TFC installer.'
        return
    fi

    gh release upload "${tag}" "${bundle}" "${repository[@]}" --clobber || return
    if [[ "${draft}" == true ]]; then
        gh release edit "${tag}" "${repository[@]}" --draft=false --latest=false
    fi
}

push_wiki_to_remote() {
    # Publish the online wiki and the installer Help bundle.

    local wiki_destination="$1"
    local checkout="$2"
    local bundle="$3"
    local tag="$4"
    local release_commit

    release_commit="$(git -C "${checkout}" rev-parse HEAD)" || return
    gh auth status --hostname github.com || return
    git -C "${wiki_destination}" push -- 'git@github.com:maqp/tfc.wiki.git' "${release_commit}:refs/heads/master" || return
    publish_github_wiki_bundle "${bundle}" "${tag}"
}


# ┌───────────────────────────┐
# │ Prepare the wiki release  │
# └───────────────────────────┘

main() (
    # Save the signed wiki locally before publishing.

    # Stop on errors and keep Git from fetching missing history.
    set -euo pipefail
    export GIT_NO_LAZY_FETCH=1

    # Find the wiki folders next to the TFC project.
    local project_root wiki_source wiki_destination
    local original_ref original_head stage checkout signing_dir tag

    project_root="$(cd -P -- "$(dirname -- "${BASH_SOURCE[0]}")/../.." && pwd -P)"
    wiki_source="${TFC_GITHUB_WIKI_SOURCE:-${project_root}_wiki_authoritative}"
    wiki_destination="${project_root}.wiki"

    # Check that the release can run and lock tfc.wiki while we work on it.
    source "${project_root}/dev/release_automation/release_wiki_to_lan_server.sh"
    ensure_dependencies
    check_wiki_checkouts "${project_root}" "${wiki_source}" "${wiki_destination}"
    lock_wiki_checkout "${wiki_destination}"
    check_clean_wiki_checkout "${wiki_destination}"

    # Save the starting branch and commit. Keep release files in a folder removed on exit.
    original_ref="$(git -C "${wiki_destination}" symbolic-ref HEAD)"
    original_head="$(git -C "${wiki_destination}" rev-parse HEAD)"
    stage="$(mktemp -d -- "${wiki_destination}.release.XXXXXXXX")"
    checkout="${stage}/checkout"
    signing_dir="${stage}/signing"
    schedule_wiki_release_cleanup "${wiki_destination}" "${stage}"
    mkdir -m 700 -- "${signing_dir}"
    load_wiki_verification_key "${project_root}/install/pubkey_wiki.gpg" "${signing_dir}"
    tag="$(read_github_wiki_tag "${project_root}/install/install.sh" "${signing_dir}/wiki-key.gpg")"

    # Copy and commit the wiki pages, then write their hashes.
    create_wiki_worktree "${wiki_destination}" "${original_ref}" "${original_head}" "${checkout}"
    copy_wiki_snapshot "${wiki_source}" "${checkout}"
    rewrite_wiki_links "${project_root}" "${checkout}"
    commit_wiki_changes "${checkout}"
    write_github_wiki_manifest "${project_root}" "${checkout}" "${signing_dir}"

    # Send the hash list to the signing machine and check the returned signature.
    send_wiki_manifest "${signing_dir}" "${wiki_destination}"
    wait_for_wiki_signature "${signing_dir}" || return

    # Ask for a commit message and put the signed wiki in tfc.wiki.
    commit_signed_wiki "${checkout}" "${signing_dir}"
    update_github_wiki_checkout "${wiki_destination}" "${original_ref}" "${original_head}" "${checkout}" "${signing_dir}"

    pack_github_wiki_bundle "${project_root}" "${signing_dir}"
    push_wiki_to_remote "${wiki_destination}" "${checkout}" "${signing_dir}/wiki-bundle.tar" "${tag}"
)

if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
    main "$@"
fi
