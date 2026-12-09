#!/usr/bin/env bash
# Read-only SELinux binary comparison. Completion does not mean approval.
set -euo pipefail
umask 077
if [[ $# -ne 3 ]]; then echo "Usage: bash $0 BASELINE_BIN CANDIDATE_BIN NEW_REPORT_DIR" >&2; exit 2; fi
base=$(realpath "$1")
candidate=$(realpath "$2")
[[ -f "$base" && -f "$candidate" ]] || exit 2
command -v sediff >/dev/null
command -v timeout >/dev/null
mkdir -- "$3"
out=$(realpath "$3")
export LC_ALL=C
sha256sum "$base" "$candidate" > "$out/inputs.sha256"
categories=(common class type attribute role user bool sensitivity category level allow auditallow dontaudit neverallow allowxperm auditallowxperm dontauditxperm neverallowxperm type_trans type_member type_change role_allow role_trans range_trans constrain mlsconstrain validatetrans mlsvalidatetrans initialsid fs_use genfscon netifcon nodecon portcon default property polcap typebounds)
printf 'category\texit\tstatus\n' > "$out/status.tsv"
start=$SECONDS
bad=0
for c in "${categories[@]}"; do
    remaining=$((420 - (SECONDS - start)))
    if (( remaining <= 0 )); then
        printf '%s\t-\tBUDGET_SKIPPED\n' "$c" >> "$out/status.tsv"
        bad=1
        continue
    fi
    limit=45
    if (( remaining < limit )); then limit=$remaining; fi
    if (ulimit -v 5242880 && exec timeout -k 3 "$limit" sediff "--$c" "$base" "$candidate") > "$out/$c.txt" 2>&1; then
        printf '%s\t0\tCOMPLETE\n' "$c" >> "$out/status.tsv"
    else
        rc=$?
        printf '%s\t%s\tINCOMPLETE\n' "$c" "$rc" >> "$out/status.tsv"
        bad=1
    fi
done
cat "$out/status.tsv"
echo 'Review all differences; source compile and device trust are separate gates.'
exit "$bad"
