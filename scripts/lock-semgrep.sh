#!/usr/bin/env bash
# Writes images/semgrep/requirements.txt: the whole dependency set of the
# semgrep pin in requirements.in, with hashes, for the Python of the image.
# Then the packages in overrides.txt replace the versions semgrep asks for.
# Needs Python 3.12 and pip-tools; run it after a change of either file.
set -euo pipefail
cd "$(dirname "$0")/../images/semgrep"
pip_compile() { CUSTOM_COMPILE_COMMAND="scripts/lock-semgrep.sh" python3 -m piptools compile -q --allow-unsafe --generate-hashes --strip-extras --no-annotate --upgrade "$@"; }
tmp=$(mktemp -d)
trap 'rm -rf -- "${tmp:?}"' EXIT
pip_compile --output-file="$tmp/base.txt" requirements.in
pip_compile --output-file="$tmp/over.txt" overrides.txt
python3 - "$tmp/base.txt" "$tmp/over.txt" > requirements.txt <<'PY'
import re, sys

def read(path):
    head, packages, name = [], {}, None
    for line in open(path):
        m = re.match(r"([A-Za-z0-9._-]+)==", line)
        if m:
            name = m.group(1)
        if name is None:
            head.append(line)
        elif line.startswith("#") or not line.strip():
            continue
        else:
            packages[name] = packages.get(name, "") + line
    return head, packages

head, packages = read(sys.argv[1])
packages.update(read(sys.argv[2])[1])
sys.stdout.write("".join(head) + "".join(packages[n] for n in sorted(packages)))
PY
