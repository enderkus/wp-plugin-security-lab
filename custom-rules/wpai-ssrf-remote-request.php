<?php

function do_fetch() {
    // ruleid: wpai-ssrf-remote-request
    $a = wp_remote_get( $_GET['url'] );
    // ruleid: wpai-ssrf-remote-request
    $b = wp_remote_post( $_REQUEST['endpoint'], array() );
    // ruleid: wpai-ssrf-remote-request
    $c = download_url( $_POST['file'] );
    // ok: wpai-ssrf-remote-request
    $d = wp_remote_get( esc_url_raw( $_GET['url'] ) );
    // ok: wpai-ssrf-remote-request
    $e = wp_safe_remote_get( $_GET['url'] );
    // ok: wpai-ssrf-remote-request
    $f = wp_remote_get( 'https://api.example.com/x' );
    // Fixed URL, tainted body: not SSRF.
    // ok: wpai-ssrf-remote-request
    $g = wp_remote_post( 'https://api.example.com/subscribe', array( 'body' => array( 'email' => $_POST['email'] ) ) );
}
