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
# You should have received a copy of the GNU General Public License along with TFC.
# If not, see <https://www.gnu.org/licenses/>.

# Sign and publish the wiki files that a workstation staged on the LAN server.

WIKI_MANIFEST='pinned_hashes_wiki.txt'
WIKI_SIGNATURE="${WIKI_MANIFEST}.asc"
LAN_WIKI_SIGNING_KEY='4C9C24AA40DBAE2C9490AC416E50197A07BE0632'

write_wiki_hashes() {
    # Record the commit, the archive hash, and the hash of each file it contains.
    local wiki_commit="$1"
    local bundle_dir="$2"
    {
        printf '%s\n' "${wiki_commit}"
        (cd "${bundle_dir}" && b2sum wiki.tar.gz) || return

        # Sort the filenames and separate them with zero bytes so spaces and newlines work.
        (cd "${bundle_dir}/wiki" && find . -type f -print0 | LC_ALL=C sort -z | xargs -0 -r b2sum --)
    } > "${bundle_dir}/${WIKI_MANIFEST}"
}

pack_wiki_bundle() {
    local bundle_dir="$1"

    tar -cf "${bundle_dir}/wiki-bundle.tar" -C "${bundle_dir}" \
        wiki-key.gpg "${WIKI_MANIFEST}" "${WIKI_SIGNATURE}" wiki.tar.gz
}

write_staged_wiki_manifest() {
    # Check that the selected commit contains the files in the staged Git snapshot.
    local stage="$1"
    local wiki_head="$2"
    local wiki_commit="$3"
    local unsupported_file

    if [[ ! "${wiki_commit}" =~ ^([0-9a-f]{40}|[0-9a-f]{64})$ ]] \
        || ! git --git-dir="${stage}/wiki.git" merge-base --is-ancestor "${wiki_commit}" "${wiki_head}" \
        || ! git --git-dir="${stage}/wiki.git" diff --quiet "${wiki_commit}" "${wiki_head}" -- \
            . ":(exclude,top)${WIKI_MANIFEST}" ":(exclude,top)${WIKI_SIGNATURE}"; then
        printf 'The wiki content commit does not match the staged snapshot.\n' >&2
        return 1
    fi

    mkdir -- "${stage}/wiki" || return
    tar -xzf "${stage}/wiki.tar.gz" -C "${stage}/wiki" --no-same-owner --no-same-permissions || return
    unsupported_file="$(find "${stage}/wiki" ! -type d ! -type f -print -quit)" || return
    if [[ -n "${unsupported_file}" ]]; then
        printf 'Wiki snapshots must contain regular files and directories.\n' >&2
        return 1
    fi
    write_wiki_hashes "${wiki_commit}" "${stage}"
}

export_lan_wiki_public_key() {
    local stage="$1"
    local expected_hash="$2"
    local key_hash

    gpg --no-options --batch --export "${LAN_WIKI_SIGNING_KEY}" > "${stage}/wiki-key.gpg" || return
    key_hash="$(b2sum < "${stage}/wiki-key.gpg")" || return
    if [[ ! -s "${stage}/wiki-key.gpg" || "${key_hash%% *}" != "${expected_hash}" ]]; then
        printf 'The LAN wiki public key does not match the pin in dev/install_dev.sh.\n' >&2
        return 1
    fi
}

verify_lan_wiki_signature() {
    local stage="$1"

    gpgv --homedir "${stage}" --keyring "${stage}/wiki-key.gpg" \
        "${stage}/${WIKI_SIGNATURE}" "${stage}/${WIKI_MANIFEST}"
}

reuse_wiki_signature() {
    local stage="$1"
    local wiki_head="$2"

    git --git-dir="${stage}/wiki.git" show "${wiki_head}:${WIKI_MANIFEST}" 2>/dev/null \
        | cmp -s "${stage}/${WIKI_MANIFEST}" - \
        && git --git-dir="${stage}/wiki.git" show "${wiki_head}:${WIKI_SIGNATURE}" > "${stage}/${WIKI_SIGNATURE}" \
        && verify_lan_wiki_signature "${stage}" >/dev/null 2>&1
}

commit_signed_wiki() (
    # Add the signed manifest to the staged snapshot without checking out the repo.
    local stage="$1"
    local wiki_head="$2"
    local manifest_blob signature_blob tree

    export GIT_DIR="${stage}/wiki.git"
    export GIT_INDEX_FILE="${stage}/git-index"
    manifest_blob="$(git hash-object -w "${stage}/${WIKI_MANIFEST}")" || return
    signature_blob="$(git hash-object -w "${stage}/${WIKI_SIGNATURE}")" || return
    git read-tree "${wiki_head}" || return
    git update-index --add --cacheinfo "100644,${manifest_blob},${WIKI_MANIFEST}" \
                            --cacheinfo "100644,${signature_blob},${WIKI_SIGNATURE}" || return
    tree="$(git write-tree)" || return
    git -c user.name='TFC development' -c user.email='tfc-dev@local.invalid' -c commit.gpgsign=false \
        commit-tree "${tree}" -p "${wiki_head}" -m 'Sign wiki snapshot'
)

sign_wiki_snapshot() {
    local stage="$1"
    local wiki_head="$2"

    if reuse_wiki_signature "${stage}" "${wiki_head}"; then
        printf '%s\n' "${wiki_head}"
        return
    fi

    gpg --no-options --batch --yes --pinentry-mode error --local-user "${LAN_WIKI_SIGNING_KEY}" \
        --armor --detach-sign --output "${stage}/${WIKI_SIGNATURE}" "${stage}/${WIKI_MANIFEST}" || return
    verify_lan_wiki_signature "${stage}" || return
    commit_signed_wiki "${stage}" "${wiki_head}"
}

push_wiki_to_remote() (
    # Serialize the bare repository update and replacement of its served bundle.
    local stage="$1"
    local wiki_repository="$2"
    local destination="$3"
    local release_commit="$4"
    local wiki_lock

    exec {wiki_lock}<"${wiki_repository}" || return
    flock "${wiki_lock}" || return
    git --git-dir="${stage}/wiki.git" push -- "${wiki_repository}" "${release_commit}:refs/heads/master" || return
    mv -fT -- "${stage}/wiki-bundle.tar" "${destination}"
)

main() (
    set -euo pipefail
    export GIT_NO_LAZY_FETCH=1

    local stage="$1"
    local wiki_repository="$2"
    local destination="$3"
    local wiki_commit="$4"
    local expected_hash="$5"
    local wiki_head release_commit

    wiki_head="$(git --git-dir="${stage}/wiki.git" rev-parse --verify 'refs/heads/snapshot^{commit}')"
    export_lan_wiki_public_key "${stage}" "${expected_hash}"
    write_staged_wiki_manifest "${stage}" "${wiki_head}" "${wiki_commit}"
    release_commit="$(sign_wiki_snapshot "${stage}" "${wiki_head}")"
    pack_wiki_bundle "${stage}"
    git --git-dir="${stage}/wiki.git" update-ref refs/heads/signed-wiki "${release_commit}"
    push_wiki_to_remote "${stage}" "${wiki_repository}" "${destination}" "${release_commit}"
)

if [[ "${BASH_SOURCE[0]}" == "$0" ]]; then
    main "$@"
fi
