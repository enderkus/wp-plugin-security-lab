<?php

function register_bad() {
    // ruleid: wpai-register-ability-weak-permission
    wp_register_ability( 'ns/do-thing', array(
        'label'               => 'Do Thing',
        'execute_callback'    => 'do_thing',
        'permission_callback' => '__return_true',
    ) );

    // ruleid: wpai-register-ability-weak-permission
    wp_register_ability( 'ns/do-other', array(
        'execute_callback'    => 'do_other',
        'permission_callback' => 'is_user_logged_in',
    ) );

    // ok: wpai-register-ability-weak-permission
    wp_register_ability( 'ns/do-safe', array(
        'execute_callback'    => 'do_safe',
        'permission_callback' => function () {
            return current_user_can( 'manage_options' );
        },
    ) );
}
