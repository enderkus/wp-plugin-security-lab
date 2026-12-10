<?php

function do_unserialize() {
    // ruleid: wpai-unserialize-user-input
    $a = unserialize( $_GET['data'] );
    // ruleid: wpai-unserialize-user-input
    $b = maybe_unserialize( $_POST['data'] );
    // ok: wpai-unserialize-user-input
    $c = unserialize( $stored_from_db );
    // ok: wpai-unserialize-user-input
    $d = unserialize( $_GET['data'], array( 'allowed_classes' => false ) );
}
