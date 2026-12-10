<?php

function ubs_save_public_flag() {
    update_option( 'ubs_public_flag', $_POST['flag'] );
}
// ruleid: wpai-nopriv-handler-state-change
add_action( 'wp_ajax_nopriv_ubs_save', 'ubs_save_public_flag' );

function ubs_import_public() {
    global $wpdb;
    $wpdb->insert( 'wp_ubs_log', array( 'note' => $_POST['note'] ) );
}
// ruleid: wpai-nopriv-handler-state-change
add_action( 'admin_post_nopriv_ubs_import', 'ubs_import_public' );

class UBS_Public_Writer {
    public function handle() {
        wp_insert_post( array( 'post_title' => $_POST['title'] ) );
    }
}
// ruleid: wpai-nopriv-handler-state-change
add_action( 'wp_ajax_nopriv_ubs_class_save', array( new UBS_Public_Writer(), 'handle' ) );
