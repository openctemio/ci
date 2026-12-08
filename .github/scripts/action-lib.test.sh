#!/usr/bin/env bash
# Tests for scripts/action-lib.sh. Run: bash .github/scripts/action-lib.test.sh
set -euo pipefail
lib="$(cd "$(dirname "$0")/../.." && pwd)/scripts/action-lib.sh"
# shellcheck disable=SC1090
. "$lib"
pass=0 failed=0
check() { # check <name> <got> <want>
  if [ "$2" = "$3" ]; then pass=$((pass + 1)); else failed=$((failed + 1)); printf 'FAIL %s\n  got:  %s\n  want: %s\n' "$1" "$2" "$3"; fi
}
matches() { # matches <name> <regexp> <identity> <0|1>
  local got=1
  if [[ "$3" =~ $2 ]]; then got=0; fi
  check "$1" "$got" "$4"
}
wf='https://github.com/openctemio/ci/.github/workflows/images.yml@refs/'

# Signer identity per tag.
id="$(signer_identity v0.3.0)"
matches "release accepts its own tag" "$id" "${wf}tags/v0.3.0" 0
matches "release refuses main" "$id" "${wf}heads/main" 1
matches "release refuses another release" "$id" "${wf}tags/v0.2.0" 1
matches "release refuses a look-alike" "$id" "${wf}tags/v0x3x0" 1
id="$(signer_identity v0)"
matches "major accepts its releases" "$id" "${wf}tags/v0.4.1" 0
matches "major refuses another major" "$id" "${wf}tags/v1.0.0" 1
matches "major refuses main" "$id" "${wf}heads/main" 1
id="$(signer_identity edge)"
matches "edge accepts main" "$id" "${wf}heads/main" 0
matches "edge refuses a tag" "$id" "${wf}tags/v0.3.0" 1
id="$(signer_identity sha-1234567)"
matches "sha accepts main" "$id" "${wf}heads/main" 0
id="$(signer_identity custom)"
matches "other accepts main" "$id" "${wf}heads/main" 0
matches "other accepts a release" "$id" "${wf}tags/v0.3.0" 0
matches "other refuses another workflow" "$id" "https://github.com/openctemio/ci/.github/workflows/evil.yml@refs/heads/main" 1

# Proxy variables pass by name, only when set.
got="$( (unset HTTP_PROXY HTTPS_PROXY NO_PROXY http_proxy https_proxy no_proxy; export HTTPS_PROXY=http://u:p@proxy:3128 no_proxy=.corp; proxy_env_args) | tr '\n' ' ')"
check "proxy args by name" "$got" "-e HTTPS_PROXY -e no_proxy "
got="$( (unset HTTP_PROXY HTTPS_PROXY NO_PROXY http_proxy https_proxy no_proxy; proxy_env_args) | tr '\n' ' ')"
check "no proxy, no args" "$got" ""

# code-snippets reaches the scanner as OPENCTEM_CODE_SNIPPETS, only when set.
check "snippets default" "$(code_snippets_args "")" ""
check "snippets false" "$(code_snippets_args false | tr '\n' ' ')" "-e OPENCTEM_CODE_SNIPPETS=false "
check "snippets true" "$(code_snippets_args true | tr '\n' ' ')" "-e OPENCTEM_CODE_SNIPPETS=true "
rc=0; code_snippets_args maybe >/dev/null 2>&1 || rc=$?
check "snippets refuses other values" "$rc" 1

# The action script and action.yml pass the input on to the scanner container.
root="$(dirname "$(dirname "$lib")")"
rc=0
# shellcheck disable=SC2016
grep -q '"${snippet_args\[@\]}"' "$root/scripts/github-action.sh" || rc=1
check "run_ci passes snippet_args" "$rc" 0
rc=0
# shellcheck disable=SC2016
grep -q 'INPUT_CODE_SNIPPETS: ${{ inputs.code-snippets }}' "$root/action.yml" || rc=1
check "action.yml maps code-snippets" "$rc" 0

# The reusable workflow checks out full history for sast and secrets on pull requests.
rc=0
# shellcheck disable=SC2016
grep -q "fetch-depth: \${{ ((matrix.capability == 'sast' || matrix.capability == 'secrets') && startsWith(github.event_name, 'pull_request')) && '0' || '1' }}" "$root/.github/workflows/scan.yml" || rc=1
check "scan.yml: full history for secrets on pull requests" "$rc" 0

# trivy-db-repository reaches trivy as TRIVY_DB_REPOSITORY, only when set.
check "trivy db default" "$(trivy_db_args "")" ""
check "trivy db mirror" "$(trivy_db_args registry.example.com:5000/aquasec/trivy-db:2 | tr '\n' ' ')" "-e TRIVY_DB_REPOSITORY=registry.example.com:5000/aquasec/trivy-db:2 "
# shellcheck disable=SC2016
for bad in "-x" "a b" 'a;b' 'a$(b)' "a
b"; do
  rc=0; trivy_db_args "$bad" >/dev/null 2>&1 || rc=$?
  check "trivy db refused: $bad" "$rc" 1
done
rc=0
# shellcheck disable=SC2016
grep -q '"${trivy_args\[@\]}"' "$root/scripts/github-action.sh" || rc=1
check "run_ci passes trivy_args" "$rc" 0
rc=0
# shellcheck disable=SC2016
grep -q 'INPUT_TRIVY_DB_REPOSITORY: ${{ inputs.trivy-db-repository }}' "$root/action.yml" || rc=1
check "action.yml maps trivy-db-repository" "$rc" 0
rc=0
# shellcheck disable=SC2016
grep -q 'trivy-db-repository: ${{ inputs.trivy-db-repository }}' "$root/.github/workflows/scan.yml" || rc=1
check "scan.yml passes trivy-db-repository" "$rc" 0

# CA bundle: a file in the workspace, mounted read-only.
ws="$(mktemp -d)"
mkdir -p "$ws/certs"; echo pem > "$ws/certs/ca.pem"
got="$(ca_bundle_args "$ws" certs/ca.pem | tr '\n' ' ')"
check "ca bundle mounted" "$got" "-v $ws/certs/ca.pem:/etc/openctem/ca.pem:ro -e SSL_CERT_FILE=/etc/openctem/ca.pem -e REQUESTS_CA_BUNDLE=/etc/openctem/ca.pem "
check "no ca bundle" "$(ca_bundle_args "$ws" "")" ""
for bad in /etc/ssl/cert.pem ../ca.pem certs/../../x certs/missing.pem certs; do
  rc=0; ca_bundle_args "$ws" "$bad" >/dev/null 2>&1 || rc=$?
  check "ca bundle refused: $bad" "$rc" 1
done
find "$ws" -delete

echo "action-lib: $pass passed, $failed failed"
[ "$failed" = 0 ]
