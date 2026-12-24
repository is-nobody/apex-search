set -euo pipefail

ROOT="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$ROOT"

OUT_DIR="${OUT_DIR:-../sinter-site/source/search}"
OPT="${OPT:--O2}"
STACK_SIZE="${STACK_SIZE:-1048576}"

command -v emcc >/dev/null 2>&1 || { echo "emcc not found - source emsdk_env.sh first"; exit 1; }
[[ -d source ]] || { echo "run from the sinter-search repo root (no ./source)"; exit 1; }

SKIP_RE='^(source/(main|search|net|tls|h2)\.c)$'

SOURCES=()
while IFS= read -r src; do
  [[ "$src" =~ $SKIP_RE ]] && continue
  SOURCES+=("$src")
done < <(find source -maxdepth 1 -type f -name '*.c' | LC_ALL=C sort)
SOURCES+=(source/wasm/glue.c)
((${#SOURCES[@]})) || { echo "no sources found"; exit 1; }

EXPORTS='_sinter_search_start,_sinter_search_start_images,_sinter_search_start_videos,_sinter_search_timer,_sinter_search_attempt_done,_sinter_search_cancel,_sinter_attempt_run,_sinter_attempt_run_images,_sinter_attempt_run_videos,_sinter_parse_capture,_sinter_parse_capture_images,_sinter_parse_capture_videos,_sinter_selftest,_sinter_version,_sinter_free,_malloc,_free'

mkdir -p "$OUT_DIR"

echo "sinter-search -> WebAssembly (${#SOURCES[@]} translation units, ${OPT}) -> $OUT_DIR"
emcc "$OPT" -std=c11 -Wall -D_POSIX_C_SOURCE=200809L -Isource "${SOURCES[@]}" \
  -sWASM=1 \
  -sMODULARIZE=1 \
  -sEXPORT_NAME=createSinterSearchModule \
  -sENVIRONMENT=web,worker \
  -sALLOW_MEMORY_GROWTH=1 \
  -sSTACK_SIZE="$STACK_SIZE" \
  -sFILESYSTEM=0 \
  -sERROR_ON_UNDEFINED_SYMBOLS=1 \
  -sEXPORTED_FUNCTIONS="[$EXPORTS]" \
  -sEXPORTED_RUNTIME_METHODS=UTF8ToString,stringToNewUTF8,stringToUTF8,lengthBytesUTF8 \
  --no-entry \
  -o "$OUT_DIR/sinter_search.js"

echo ""
echo "Build complete: $(du -h "$OUT_DIR/sinter_search.js" | cut -f1) js, $(du -h "$OUT_DIR/sinter_search.wasm" | cut -f1) wasm"