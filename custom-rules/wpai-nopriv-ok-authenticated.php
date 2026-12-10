<?php

// A write behind an AUTHENTICATED hook (wp_ajax_, no nopriv): out of scope.
function ubs_authenticated_write() {
    // ok: wpai-nopriv-handler-state-change
    update_option( 'ubs_admin_flag', $_POST['flag'] );
}
add_action( 'wp_ajax_ubs_save_admin', 'ubs_authenticated_write' );
