<?php

function do_write() {
    // ruleid: wpai-arbitrary-file-write
    file_put_contents( $_GET['file'], 'x' );
    // ruleid: wpai-arbitrary-file-write
    $h = fopen( $_POST['path'], 'w' );
    // ok: wpai-arbitrary-file-write
    file_put_contents( plugin_dir_path( __FILE__ ) . 'x.txt', 'x' );
    // ok: wpai-arbitrary-file-write
    file_put_contents( $dir . '/' . sanitize_file_name( $_GET['file'] ), 'x' );
    // Fixed path, tainted content: not an arbitrary file write.
    // ok: wpai-arbitrary-file-write
    file_put_contents( '/tmp/fixed.txt', $_GET['content'] );
}
