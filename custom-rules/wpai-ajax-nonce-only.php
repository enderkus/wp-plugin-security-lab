<?php

// Vulnerable: nonce, no capability.
// ruleid: wpai-ajax-nonce-only
function zipai_export_run() {
    if ( ! wp_verify_nonce( $_POST['nonce'], 'zip_ai' ) ) {
        wp_die();
    }
    return get_option( 'secret_keys' );
}
add_action( 'wp_ajax_zipai_export_run', 'zipai_export_run' );

// Safe: nonce AND capability, in the usual if-form.
// ok: wpai-ajax-nonce-only
function zipai_import_run() {
    if ( ! wp_verify_nonce( $_POST['nonce'], 'zip_ai' ) || ! current_user_can( 'manage_options' ) ) {
        wp_die();
    }
    return update_option( 'x', $_POST['v'] );
}
add_action( 'wp_ajax_zipai_import_run', 'zipai_import_run' );

// Vulnerable class-static callback, long array() registration form.
class Zipai_Cron_Cb {
    // ruleid: wpai-ajax-nonce-only
    public static function run_cron() {
        check_admin_referer( 'zip_ai' );
        return update_option( 'cron_x', $_POST['x'] );
    }
}
add_action( 'wp_ajax_zipai_cron', array( __CLASS__, 'run_cron' ) );

class Zipai_Capabilities {
    public static function current_user_can_scan() {
        return current_user_can( 'manage_options' );
    }
}

// Safe: the capability is checked through a wrapper method (static call).
class Zipai_Guarded_Wrapper {
    // ok: wpai-ajax-nonce-only
    public static function run() {
        if ( ! Zipai_Capabilities::current_user_can_scan() ) {
            wp_die();
        }
        check_admin_referer( 'zipai_guard' );
        return update_option( 'guarded', $_POST['x'] );
    }
}
add_action( 'wp_ajax_zipai_guarded', array( __CLASS__, 'run' ) );

// Safe: the capability is checked through an object-method wrapper.
class Zipai_Guarded_Obj {
    public function can_edit() {
        return current_user_can( 'edit_posts' );
    }

    // ok: wpai-ajax-nonce-only
    public function run() {
        if ( ! $this->can_edit() ) {
            wp_die();
        }
        check_admin_referer( 'zipai_obj' );
        return update_option( 'obj', $_POST['x'] );
    }
}
add_action( 'wp_ajax_zipai_obj', array( __CLASS__, 'run' ) );
