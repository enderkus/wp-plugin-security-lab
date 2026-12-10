<?php

function my_register_routes() {
    // ruleid: wpai-rest-permission-login-only
    register_rest_route( 'ns/v1', '/a', array(
        'methods'             => 'POST',
        'callback'            => 'cb_a',
        'permission_callback' => '__return_true',
    ) );

    // ruleid: wpai-rest-permission-login-only
    register_rest_route( 'ns/v1', '/b', array(
        'methods'             => 'GET',
        'callback'            => 'cb_b',
        'permission_callback' => 'is_user_logged_in',
    ) );

    // ruleid: wpai-rest-permission-login-only
    register_rest_route( 'ns/v1', '/c', array(
        array(
            'methods'             => 'GET',
            'callback'            => 'cb_c',
            'permission_callback' => '__return_true',
        ),
        array(
            'methods'             => 'POST',
            'callback'            => 'cb_c',
            'permission_callback' => array( $this, 'check' ),
        ),
    ) );

    // ok: wpai-rest-permission-login-only
    register_rest_route( 'ns/v1', '/d', array(
        'methods'             => 'POST',
        'callback'            => 'cb_d',
        'permission_callback' => function () {
            return current_user_can( 'manage_options' );
        },
    ) );

    // ok: wpai-rest-permission-login-only
    register_rest_route( 'ns/v1', '/e', array(
        'methods'             => 'POST',
        'callback'            => 'cb_e',
        'permission_callback' => array( $this, 'check_permission' ),
    ) );
}
