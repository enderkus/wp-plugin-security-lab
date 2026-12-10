# Security Audit — ZIP AI 0.0.26 (bug-bounty oriented)

**Plugin:** [ZIP AI – AI Website Builder & AI Agent](https://wordpress.org/plugins/zip-ai/) (Brainstorm Force)
**Version audited:** 0.0.26 (latest; released 2026‑12‑10)
**Test date:** 2026‑12‑10
**Environments:**
- Static: Opengrep 2.1.0 — `wordpress-plugin-opengrep-rules/` + `custom-rules/` + `p/php`, `--taint-intrafile`
- Dynamic: WordPress **7.2** + MariaDB (`docker-test/zipai/docker-compose.yml`) — needed because the Abilities API (`wp_register_ability`) only exists on newer WP; the main lab's WP 6.7 has none.

> Turkish version: [REPORT.tr.md](REPORT.tr.md)

> ⚠️ Authorized, ethical testing only, in an isolated local lab. No live/third‑party system was touched.

---

## TL;DR

| # | Finding | Class / CWE | Privilege | Severity |
|---|---|---|---|---|
| 1 | **Bundled `mcp-adapter` default MCP server is exposed to any logged-in user** (`POST /wp-json/mcp/mcp-adapter-default-server`, transport floor `read`). A Subscriber can run `mcp-adapter/execute-ability`, which executes any ability marked `mcp.public => true`. | CWE‑284 / CWE‑862 | Subscriber+ | **Low–Medium** (attack surface; zip-ai's own abilities are protected) |
| 2 | No new exploitable vulnerability in ZIP AI's **own** code (snippet engine, MCP ingress, abilities, REST, media, SSRF/import) | — | — | Informational |

**The headline:** zip-ai's own attack surface is very tightly built — but by vendoring and auto-enabling the WordPress **mcp-adapter** library it turns on a site-wide MCP endpoint whose floor is a **logged-in session** (`read`). That is the one place the trust boundary is lower than `manage_options`.

---

## 1. Finding — the bundled MCP default server is `read`-reachable

### Root cause

`loader.php` requires the vendored library `lib/mcp-adapter/mcp-adapter.php`, which runs `WP\MCP\Plugin::instance()` → `McpAdapter::instance()`. On `init` the adapter **creates a default server** unless a filter disables it:

```php
// lib/mcp-adapter/includes/Core/McpAdapter.php:114
if ( ! apply_filters( 'mcp_adapter_create_default_server', true ) ) { return; }
```

ZIP AI does **not** register `mcp_adapter_create_default_server = false`. The default server is created with:

- namespace/route: `mcp` / `mcp-adapter-default-server`
- tools: `mcp-adapter-discover-abilities`, `mcp-adapter-get-ability-info`, `mcp-adapter-execute-ability`
- transport permission: **no custom callback** → the floor is `HttpTransport::check_permission()`'s default:

```php
// lib/mcp-adapter/includes/Transport/HttpTransport.php:119
$user_capability = apply_filters( 'mcp_adapter_default_transport_permission_user_capability', 'read', $context );
return current_user_can( $user_capability );   // 'read' == any logged-in user
```

`mcp-adapter/execute-ability` then runs any ability whose meta has `mcp.public => true`, subject to that ability's own `permission_callback`:

```php
// lib/mcp-adapter/includes/Abilities/ExecuteAbilityAbility.php:163-199
self::validate_user_access();                    // is_user_logged_in() + current_user_can('read')
self::check_ability_mcp_exposure($ability_name); // requires meta.mcp.public === true
$ability->check_permissions($parameters);        // the target ability's own callback
```

### Why ZIP AI itself is *not* directly exploitable through it

ZIP AI deliberately **strips** the `mcp` and `show_in_rest` meta keys from every ability it registers, so none of its abilities are `mcp.public`:

```php
// inc/abilities/ability-loader.php:168-180
/*
 * Both keys route around REST_API::check_permission(): `show_in_rest`
 * makes the ability EXECUTABLE (not merely listed) on core's
 * `/wp-abilities/v1/abilities/{name}/run` ... `mcp.public` exposes it on
 * the bundled adapter's default server, whose floor is `read`.
 */
unset( $meta['show_in_rest'], $meta['mcp'] );
```

Verified live: a Subscriber reached the adapter server and called `execute-ability`, but:
- `mcp-adapter-discover-abilities` → `{"abilities":[]}` (no public abilities on the site)
- `execute-ability` with `ability_name = zipai/get-site-context` → `"Ability "zipai/get-site-context" is not exposed via MCP (mcp.public!=true)"`

And ZIP AI's own REST surface correctly rejects a Subscriber (403):

```
sub POST /zip-ai/v1/mcp          -> 403
sub GET  /zip-ai/v1/snippets     -> 403  "You do not have permission to manage snippets."
sub POST /zip-ai/v1/browser-token-> 403
sub POST /zip-ai/v1/site-scan    -> 403
```

### Residual risk (why it still matters)

The endpoint is **site-wide**, not scoped to ZIP AI. Any *other* installed plugin that registers an ability with `meta.mcp.public => true` and a weak `permission_callback` (`__return_true`, `is_user_logged_in`, or a cap a Subscriber holds) becomes **executable by any logged-in user** the moment ZIP AI is active. The library is the thing that switches the surface on; ZIP AI is the shipper. That is a legitimate hardening finding (and a useful one for a hunter to keep in the toolbox, because on a site with such a plugin it is a direct escalation).

### Reproduction

See `findings/zip-ai-audit/verify-mcp-default-server.sh` and `verification-transcript.txt`.

```
## WP 7.2, zip-ai 0.0.26 active, attacker = Subscriber 'sub1' (Application Password)
POST /index.php?rest_route=/mcp/mcp-adapter-default-server
     {"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}
-> HTTP 200  + Mcp-Session-Id header                       # subscriber admitted
tools/list      -> ["mcp-adapter-discover-abilities",
                    "mcp-adapter-get-ability-info",
                    "mcp-adapter-execute-ability"]
discover-abilities -> {"abilities":[]}                      # nothing public here
execute-ability(zipai/get-site-context)
                 -> "not exposed via MCP (mcp.public!=true)" # zip-ai defence holds
```

### Remediation (for ZIP AI)

Choose one:

1. Disable the library's default server explicitly:
   ```php
   add_filter( 'mcp_adapter_create_default_server', '__return_false' );
   ```
   (ZIP AI ships its own MCP ingress at `/zip-ai/v1/mcp`, which already enforces `manage_options`; the adapter default server is redundant.)
2. Or raise the floor:
   ```php
   add_filter( 'mcp_adapter_default_transport_permission_user_capability', fn() => 'manage_options' );
   ```
3. Or allow-list which abilities are `mcp.public` (the library floor is only as strong as each exposed ability's `permission_callback`).

---

## 2. Code review of ZIP AI's own surfaces (all *not* vulnerable)

| Surface | What was checked | Result |
|---|---|---|
| **Code Snippet engine** (RCE by design) | REST routes (`snippet-rest-api.php`) + ability (`manage-code-snippet.php`) | Enable/create/update/import/restore are gated on `Snippet_Store::manage_capability()` = **`edit_plugins`** (i.e. the file-editor boundary), both in REST `check_write_permission()` and in the ability's `execute()` (`in_array($action, WRITE_ACTIONS) && ! current_user_can_manage()`). Read/disable/delete stay on `manage_options` on purpose. Randomised dirs, per-dir deny files, ABSPATH wrapper, sha256 integrity, `validate_slug`, blocklist, lint. |
| **MCP ingress** `/zip-ai/v1/mcp` | `rest-api.php::check_permission` | Requires `manage_options`; identity comes from a real Application Password (App Password owner resolved and `wp_set_current_user()`-ed). Per-ability capability is the second floor. |
| **Abilities** | `abstract-ability.php`, all `capability=` values | Default cap is `manage_options` (fail-closed); lower caps only exist on abilities that are *not* exposed (`execute-rest-request` = `edit_posts` is `mcp`/rest-stripped). |
| **REST routes** | `connection`, `browser-token`, `plugin-update`, snippets | `manage_options` / `update_plugins`; the account relay only forwards to the ZIP AI server with the site token kept server-side. |
| **Media upload** | `zip-ai_upload_media` AJAX + `media-service.php` | `upload_files` + nonce; MIME allow-list **and** `wp_get_image_mime()` byte-sniff; 5 MB cap; `media_handle_sideload`. |
| **Remote image import** | `import-media.php` | https-only, literal-IP private-range block, `wp_safe_remote_get`, streaming 25 MB cap, image byte-sniff. |
| **OAuth callback** | `ajax-handlers.php::verify_authorization` | `manage_options` + per-user transient state (CSRF) + server-side token exchange/validation; token stored encrypted. |
| **Snippet executor** | `snippet-executor.php` | Path containment + sha256 per file + try/catch + auto-disable on fatal; `include $filepath` only after those pass. |

### Scanner results (why they don't matter)

Combined scan (wp rules + custom + p/php, `--taint-intrafile`) → **258 findings**, breakdown:

- `wp-missing-direct-access-check` × **251** — fires on essentially every file (including vendored libraries); the plugin's own files that need it do call `defined('ABSPATH')`. False positive.
- `wp-ajax-hook-missing-auth` × **4** — `inc/api/ajax-handlers.php` etc.; each handler was read: all either verify a `zip_ai_iframe` nonce **and** check `manage_options`, or are non-AJAX hooks. False positives.
- `wp-open-redirect-audit` × **1** — a `wp_safe_redirect()` to an internal `admin_url()`. False positive.
- `wpai-mcp-default-transport-read` × **2** — the finding in §1 (`McpAdapter.php:114`, `HttpTransport.php:119`).

Artifacts: `scan-results/zip-ai.json`, `scan-results/zip-ai.sarif`, `scan-results/zip-ai-custom.json`.

---

## 3. Does `--taint-intrafile` help? (measured)

**Yes — for the class of bug this target produces.** It turns on Opengrep's *intra-file inter-procedural* taint: a source in a request handler can reach a sink inside a helper defined in the same file. Default Opengrep taint is intra-procedural and misses exactly this split.

Demonstration (`findings/zip-ai-audit/taint-intrafile-demo.sh`, rule `wp-reflected-xss`):

```php
// a source in one function, a sink in another — same file
function zipai_render_value( $value ) { echo ( $value ); }      // sink
function zipai_handle_request() { zipai_render_value( $_GET['q'] ); } // source
```

| Run | Result |
|---|---|
| `opengrep scan --config .../wp-reflected-xss.yml intrafile.php` | **no findings** |
| `opengrep scan --taint-intrafile --config .../wp-reflected-xss.yml intrafile.php` | **1 finding** at the `echo` sink |

On the **full token** however, enabling it on zip-ai changed nothing:

| Config | Findings |
|---|---|
| wp rules, default | 256 |
| wp rules, `--taint-intrafile` | 256 (0 added, 0 removed) |

Reason: zip-ai's own sources/sinks are either in the same function or behind sanitizers, and its request handlers delegate to functions in **other** files (which needs `--enable-interfile`, a much heavier mode). So the flag is a cheap coverage win worth having on for AI/agent plugins, but it is not a silver bullet; combine it with `--enable-interfile` for cross-file flows, understanding the runtime/noise cost.

---

## 4. Custom rules written for this target

`custom-rules/` — 11 rules (all pass `opengrep validate` + `opengrep test`), covering the bug classes an AI/MCP plugin actually gets hit on:

`wpai-rest-permission-login-only`, `wpai-register-ability-weak-permission`, `wpai-mcp-public-ability`, `wpai-ajax-nonce-only` (the "nonce but no capability" class, cf. CVE‑2026‑7753 in a sibling plugin), `wpai-unserialize-user-input`, `wpai-ssrf-remote-request`, `wpai-arbitrary-file-write`, `wpai-lfi-include-request`, `wpai-shell-exec`, `wpai-dynamic-call-user-input`, `wpai-mcp-default-transport-read`.

Sanity checks of the rule engine against real code:

- `wpai-lfi-include-request` fires on **Calculator Builder 1.6.2**'s CVE‑2025‑26760 include sink (`admin/page-main.php`), and on 1.6.3's now-whitelisted sink (expected — it is an audit rule needing triage).
- `wpai-mcp-default-transport-read` fires on ZIP AI's bundled adapter (finding §1).

---

## 5. Responsible disclosure

Finding §1 is a **hardening / attack-surface** issue in a vendored library (WordPress' own `mcp-adapter`). If you intend to report it, the recipients are Brainstorm Force (ZIP AI) and/or the WordPress MCP Adapter maintainers, via the plugin's Patchstack VDP:
`https://patchstack.com/database/vdp/061cc4b0-f0cf-4088-8556-e84ba3872c4e`.
No ZIP AI code needs a CVE for §1; frame it as "shipped library enables a `read`-floor MCP endpoint". No other issue rises to disclosure.

---

## Appendix: Files

| File | Description |
|---|---|
| `REPORT.md` / `REPORT.tr.md` | This report |
| `verification-transcript.txt` | Raw before/after outputs (WP 7.2, subscriber = MCP access) |
| `verify-mcp-default-server.sh` | Reproduce §1 |
| `taint-intrafile-demo.sh` | Reproduce the `--taint-intrafile` demonstration (§3) |
| `../../custom-rules/` | The 11 new rules |
| `../../scan-results/zip-ai.json`, `zip-ai.sarif`, `zip-ai-custom.json` | Scan artifacts |
