<?php

function do_dynamic() {
    // ruleid: wpai-dynamic-call-user-input
    $_GET['fn']( $_GET['arg'] );
    // ruleid: wpai-dynamic-call-user-input
    call_user_func( $_POST['cb'], 1 );
    // ok: wpai-dynamic-call-user-input
    call_user_func( 'safe_cb', 1 );
    // ok: wpai-dynamic-call-user-input
    $allowed['run']( 1 );
}
