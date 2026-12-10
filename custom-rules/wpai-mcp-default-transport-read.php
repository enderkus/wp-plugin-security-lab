<?php

function transport_cap() {
    // ruleid: wpai-mcp-default-transport-read
    $cap = apply_filters( 'mcp_adapter_default_transport_permission_user_capability', 'read', $ctx );
    // ok: wpai-mcp-default-transport-read
    $other = apply_filters( 'some_other_filter', 'value' );
    return $cap;
}
