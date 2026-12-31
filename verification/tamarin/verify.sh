#!/bin/sh
# Run from the repository or this directory. Save full proofs under .build.
set -eu
cd "$(dirname "$0")"
logs=../../.build/tamarin
mkdir -p "$logs"
for tool in tamarin-prover maude; do
    if ! command -v "$tool" >/dev/null; then
        echo "Missing $tool on PATH. See verification/tamarin/README.md." >&2
        exit 1
    fi
done

for theory in Handshake Replay Lifecycle Renewal RenewalClient Relay Mesh Pairing PairingWindow; do
    file="$theory.spthy"
    log="$logs/$theory.log"
    echo "Verifying $file"
    if ! tamarin-prover +RTS -N1 -RTS --quit-on-warning --open-chains=25 --prove "$file" >"$log" 2>&1; then
        tail -n 40 "$log" >&2
        exit 1
    fi
    # A successful prover exit alone can still mean a falsified or unfinished
    # lemma. Match every declaration against the final summary by name.
    awk '
        NR == FNR {
            if ($1 == "lemma") {
                sub(/:$/, "", $2)
                expected[$2] = 1
                count++
            }
            next
        }
        /All wellformedness checks were successful/ { checked = 1 }
        /^summary of summaries:/ { summary = 1 }
        summary && /processing time:/ { print }
        summary && $2 ~ /^\((all-traces|exists-trace)\):$/ {
            print
            if ($3 != "verified" || !($1 in expected)) bad = 1
            delete expected[$1]
        }
        END {
            for (name in expected) {
                print "Missing result for " name
                bad = 1
            }
            if (!checked || !count || !summary || bad) exit 1
        }
    ' "$file" "$log" || {
        echo "Verification failed. Inspect .build/tamarin/$theory.log." >&2
        exit 1
    }
done
