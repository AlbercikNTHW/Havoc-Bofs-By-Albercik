#!/usr/bin/env bash
#
# Static sanity checks for the compiled COFF objects (dist/*.x64.o).
#
# Verifies for every object:
#   1. entry point `go` is defined
#   2. every undefined symbol starts with `__imp_` (Beacon API or MODULE$Func)
#   3. the .bss section is empty and holds no symbols
#   4. the .text section is non-empty
#
# These are the failure modes that make a BOF work on Cobalt Strike but crash
# or silently break under Havoc's CoffeeLdr (which allocates SizeOfRawData
# only and resolves __imp_ symbols).
set -u

ROOT="$(cd "$(dirname "$0")/.." && pwd)"
OBJDUMP="${OBJDUMP:-x86_64-w64-mingw32-objdump}"

if ! command -v "$OBJDUMP" >/dev/null 2>&1; then
    echo "error: $OBJDUMP not found (install mingw-w64)" >&2
    exit 2
fi

shopt -s nullglob
files=("$ROOT"/dist/*.x64.o)
if [ "${#files[@]}" -eq 0 ]; then
    echo "error: no dist/*.x64.o found - run 'make' first" >&2
    exit 2
fi

total=0
failed=0

for f in "${files[@]}"; do
    total=$((total + 1))
    name="$(basename "$f")"
    problems=()

    syms="$("$OBJDUMP" -t "$f" 2>/dev/null)"

    # 1. `go` must be a defined external symbol.
    if ! grep -Eq '^\[ *[0-9]+\]\(sec +[1-9][0-9]*\).*\(scl +2\).* go$' <<<"$syms"; then
        problems+=("entry point 'go' is not defined")
    fi

    # 2. Undefined symbols (section 0 = UND) may only be __imp_*.
    while IFS= read -r line; do
        [ -z "$line" ] && continue
        sym="${line##* }"
        case "$sym" in
            __imp_*) ;;
            *) problems+=("undefined symbol outside __imp_ convention: $sym") ;;
        esac
    done < <(grep -E '^\[ *[0-9]+\]\(sec +0\)' <<<"$syms" || true)

    # 3. .bss must be zero-sized and contain no symbols.
    hdr="$("$OBJDUMP" -h "$f" 2>/dev/null)"
    bss_line="$(awk '$2 == ".bss" { print; exit }' <<<"$hdr")"
    if [ -n "$bss_line" ]; then
        bss_idx="$(awk '{ print $1 }' <<<"$bss_line")"
        bss_size_hex="$(awk '{ print $3 }' <<<"$bss_line")"
        if [ -n "$bss_size_hex" ] && [ "$((16#$bss_size_hex))" -ne 0 ]; then
            problems+=(".bss is not empty (0x$bss_size_hex bytes) - use BOF_DATA or heap")
        fi
        # Ignore the section symbol itself (scl 3), which always sits in .bss.
        if grep -E "^\[ *[0-9]+\]\(sec +$bss_idx\)" <<<"$syms" | grep -qvE '\(scl +3\)'; then
            problems+=("symbol(s) placed in .bss - use BOF_DATA or heap")
        fi
    fi

    # 4. .text must exist.
    text_hex="$(awk '$2 == ".text" { print $3; exit }' <<<"$hdr")"
    if [ -z "$text_hex" ] || [ "$((16#$text_hex))" -eq 0 ]; then
        problems+=(".text section is empty")
    fi

    if [ "${#problems[@]}" -gt 0 ]; then
        failed=$((failed + 1))
        echo "FAIL  $name"
        for p in "${problems[@]}"; do
            echo "      - $p"
        done
    else
        data_hex="$(awk '$2 == ".data" { print $3; exit }' <<<"$hdr")"
        rdata_hex="$(awk '$2 ~ /^\.rdata/ { print $3; exit }' <<<"$hdr")"
        printf 'ok    %-18s text=0x%-6s data=0x%-6s rdata=0x%-6s size=%s bytes\n' \
            "$name" "${text_hex:-0}" "${data_hex:-0}" "${rdata_hex:-0}" "$(stat -c %s "$f")"
    fi
done

echo
if [ "$failed" -ne 0 ]; then
    echo "FAILED: $failed of $total object(s) did not pass"
    exit 1
fi
echo "PASS: $total object(s) look loadable by Havoc's CoffeeLdr and Cobalt Strike"
