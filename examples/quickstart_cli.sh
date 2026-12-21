#!/usr/bin/env bash
set -euo pipefail

# Standalone end-to-end CLI smoke workflow for `hardground`.
# Set HARDGROUND_BIN to override the binary path.
BIN="${HARDGROUND_BIN:-hardground}"
TMPDIR="$(mktemp -d)"
trap 'rm -rf "$TMPDIR"' EXIT

"$BIN" keygen --out-secret "$TMPDIR/sk.hex" --out-public "$TMPDIR/pk.hex" >/dev/null

cat > "$TMPDIR/raw_gsm.jsonl" <<'EOF'
{"question":"What is 6 multiplied by 7?","answer":"6 * 7 = 42 #### 42"}
EOF

"$BIN" import \
  --preset gsm8k \
  --in "$TMPDIR/raw_gsm.jsonl" \
  --source-uri "hf://gsm8k" \
  --license "MIT" \
  --human-verified \
  --out "$TMPDIR/imported.jsonl" >/dev/null

cat > "$TMPDIR/base.jsonl" <<'EOF'
{"id":"q0","correct":true}
{"id":"q1","correct":false}
{"id":"q2","correct":false}
{"id":"q3","correct":true}
EOF

cat > "$TMPDIR/cand.jsonl" <<'EOF'
{"id":"q0","correct":true}
{"id":"q1","correct":true}
{"id":"q2","correct":true}
{"id":"q3","correct":true}
EOF

"$BIN" retention --base "$TMPDIR/base.jsonl" --cand "$TMPDIR/cand.jsonl" >/dev/null
echo '{"status":"ok"}'
