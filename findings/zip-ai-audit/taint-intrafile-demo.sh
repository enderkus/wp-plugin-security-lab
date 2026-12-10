#!/usr/bin/env bash
# Demonstrate the advantage of Opengrep's --taint-intrafile:
# a source in one function and a sink in ANOTHER function of the SAME file.
# Default (intra-procedural) taint misses it; --taint-intrafile catches it.
set -u
cd "$(dirname "$0")"
RULE=../../wordpress-plugin-opengrep-rules/xss/wp-reflected-xss.yml
FIX=$(mktemp -d)/intrafile.php

cat > "$FIX" <<'PHP'
<?php
function zipai_render_value( $value ) {
    echo ( $value );                      // sink
}
function zipai_handle_request() {
    zipai_render_value( $_GET['q'] );     // source flows into the helper
}
zipai_handle_request();
PHP

echo "===== baseline (intra-procedural only) ====="
opengrep scan --no-git-ignore --config "$RULE" "$FIX" 2>&1 | tail -6
echo
echo "===== with --taint-intrafile ====="
opengrep scan --no-git-ignore --taint-intrafile --config "$RULE" "$FIX" 2>&1 | tail -8
