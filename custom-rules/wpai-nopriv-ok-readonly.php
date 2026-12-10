<?php

// A nopriv handler that only READS: nothing for the rule to flag.
function ubs_read_only_public() {
    // ok: wpai-nopriv-handler-state-change
    echo esc_html( get_option( 'ubs_public_flag', '' ) );
}
add_action( 'wp_ajax_nopriv_ubs_read', 'ubs_read_only_public' );
