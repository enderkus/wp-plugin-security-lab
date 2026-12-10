<?php

function run_it() {
    // ruleid: wpai-shell-exec
    shell_exec( 'ls' );
    // ruleid: wpai-shell-exec
    system( $cmd );
    // ok: wpai-shell-exec
    error_log( 'nothing to see' );
}
