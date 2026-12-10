#!/usr/bin/env bash
# Reproduce: the bundled mcp-adapter default MCP server is reachable by any
# logged-in user (transport floor = `read`), so a Subscriber can call
# `mcp-adapter/execute-ability`.
#
# Requires a WP (>= Abilities API, e.g. 7.x) lab with zip-ai active:
#   cd ../../docker-test/zipai && docker compose up -d     # port 8091
#   docker exec zipai-wpcli-1 wp core install --url=http://localhost:8091 \
#     --title="ZipAI Lab" --admin_user=admin --admin_password='AdminPass123!' \
#     --admin_email=admin@example.com --path=/var/www/html --allow-root
#   docker cp ../../targets/zip-ai-src/zip-ai zipai-wordpress-1:/var/www/html/wp-content/plugins/zip-ai
#   docker exec zipai-wpcli-1 wp plugin activate zip-ai --path=/var/www/html --allow-root
#   docker exec zipai-wpcli-1 wp user create sub1 sub1@example.com --role=subscriber \
#     --user_pass='SubPass123!' --path=/var/www/html --allow-root
# (Application Passwords need a local/HTTPS environment: WP_ENVIRONMENT_TYPE=local)
set -u
C=zipai-wpcli-1
BASE="http://localhost:8091/index.php?rest_route=/mcp/mcp-adapter-default-server"

SUBAPP=$(docker exec "$C" wp user application-password create sub1 "mcp-verify" --porcelain \
           --path=/var/www/html --allow-root 2>/dev/null | tail -n1 | tr -d '\r')

echo "== a Subscriber's Application Password (len ${#SUBAPP}) =="

hdr=$(mktemp)
SID=$(curl -s -D "$hdr" -u "sub1:$SUBAPP" -X POST "$BASE" \
        -H 'Content-Type: application/json' \
        --data '{"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}' >/dev/null;
      grep -i '^mcp-session-id:' "$hdr" | tr -d '\r' | awk '{print $2}')

echo "== SUBSCRIBER initialize -> session: ${SID:-<none>}"
echo "   (a session id here means the endpoint admitted a Subscriber)"

echo "== SUBSCRIBER tools/list =="
curl -s -u "sub1:$SUBAPP" -X POST "$BASE" -H 'Content-Type: application/json' \
  -H "Mcp-Session-Id: $SID" \
  --data '{"jsonrpc":"2.0","id":2,"method":"tools/list"}'
echo

echo "== SUBSCRIBER discover-abilities =="
curl -s -u "sub1:$SUBAPP" -X POST "$BASE" -H 'Content-Type: application/json' \
  -H "Mcp-Session-Id: $SID" \
  --data '{"jsonrpc":"2.0","id":3,"method":"tools/call","params":{"name":"mcp-adapter-discover-abilities","arguments":{}}}'
echo

echo "== SUBSCRIBER execute-ability against ZIP AI's own (non-public) ability =="
curl -s -u "sub1:$SUBAPP" -X POST "$BASE" -H 'Content-Type: application/json' \
  -H "Mcp-Session-Id: $SID" \
  --data '{"jsonrpc":"2.0","id":4,"method":"tools/call","params":{"name":"mcp-adapter-execute-ability","arguments":{"ability_name":"zipai/get-site-context","parameters":{}}}}'
echo
rm -f "$hdr"
