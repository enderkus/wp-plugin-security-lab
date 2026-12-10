<?php

function do_include() {
    // ruleid: wpai-lfi-include-request
    include( $_GET['view'] );
    // ruleid: wpai-lfi-include-request
    include_once( $_GET['view'] . '.php' );
    // ruleid: wpai-lfi-include-request
    require( $_POST['tpl'] );
    // ruleid: wpai-lfi-include-request
    $c = file_get_contents( $_REQUEST['f'] );
    // ok: wpai-lfi-include-request
    include plugin_dir_path( __FILE__ ) . 'views/' . sanitize_file_name( $_GET['view'] ) . '.php';
    // ok: wpai-lfi-include-request
    include ABSPATH . 'wp-admin/includes/upgrade.php';
}
