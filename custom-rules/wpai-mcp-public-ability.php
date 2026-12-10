<?php

function register_public() {
    wp_register_ability( 'ns/exposed', array(
        'label'               => 'Exposed',
        'execute_callback'    => 'exposed_cb',
        'permission_callback' => 'exposed_perm',
        // ruleid: wpai-mcp-public-ability
        'meta'                => array(
            'mcp' => array(
                'public' => true,
            ),
        ),
    ) );

    // ok: wpai-mcp-public-ability
    wp_register_ability( 'ns/private', array(
        'execute_callback'    => 'private_cb',
        'permission_callback' => 'private_perm',
        'meta'                => array(
            'mcp' => array(
                'public' => false,
            ),
        ),
    ) );
}
