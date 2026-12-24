#!/usr/bin/env bash
# Prints `tag` and `publish` for the release workflow. Fails on a release that would be wrong:
# a tag that differs from Cargo.toml, or a manual run outside main or for a released version.
set -euo pipefail

tag="v$(sed -n 's/^version = "\(.*\)"$/\1/p' Cargo.toml | head -n 1)"
fail() {
  echo "::error::$1" >&2
  exit 1
}

[[ "${tag}" =~ ^v[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?$ ]] || fail "bad version ${tag}"
if [[ "${PUBLISH}" == true ]]; then
  if [[ "${GITHUB_REF}" == refs/tags/* ]]; then
    [[ "${GITHUB_REF}" == "refs/tags/${tag}" ]] || fail "${GITHUB_REF} is not ${tag}, the version in Cargo.toml"
  else
    [[ "${GITHUB_REF}" == refs/heads/main ]] || fail "releases are published from main, not ${GITHUB_REF}"
    refs="$(gh api "repos/${GITHUB_REPOSITORY}/git/matching-refs/tags/${tag}" --jq '.[].ref')"
    if grep -qxF "refs/tags/${tag}" <<< "${refs}"; then
      fail "${tag} already exists: raise the version in Cargo.toml"
    fi
  fi
  grep -qF "## [${tag#v}]" CHANGELOG.md || fail "CHANGELOG.md has no section for ${tag#v}"
fi
echo "tag=${tag}"
echo "publish=${PUBLISH}"
