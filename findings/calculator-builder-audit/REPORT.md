# Security Audit — Calculator Builder 1.6.3

**Plugin:** [Calculator Builder – Create an Online Calculator](https://wordpress.org/plugins/calculator-builder/) (Wow-Company / CalcHub)
**Version audited:** 1.6.3 (Stable tag, released 2025‑02‑03; latest on wordpress.org)
**Also compared:** 1.6.2 (to verify the fix for CVE‑2025‑26760)
**Test date:** 2026‑12‑10
**Environment:** local Docker lab — WordPress 6.7‑php8.2, MariaDB 10.11 (`lab/docker-compose.yml`)
**Tooling:** Opengrep 2.1.0 (`wordpress-plugin-opengrep-rules/` + `p/php`) + manual review + live HTTP verification.

> Turkish version: [REPORT.tr.md](REPORT.tr.md)

> ⚠️ Authorized, ethical testing only, in an isolated local lab. No live/third‑party system was touched.

---

## TL;DR

| # | Finding | Class / CWE | Required privilege | Status in 1.6.3 |
|---|---|---|---|---|
| 1 | **Test 1 (patched): Local File Inclusion (LFI)** via the `tab` parameter → `include_once()` in `admin/page-main.php` | CWE‑98 (Improper Control of Filename for Include/Require) | Administrator (`manage_options`) | **Fixed in 1.6.3.** Reproduced on 1.6.2, blocked on 1.6.3. This is the published **CVE‑2025‑26760** (CVSS 7.5). |
| 2 | **Missing Authorization** on AJAX action `wp_ajax_calchub_hide_notice` | CWE‑862 | Any authenticated user (e.g. Subscriber) | **Still present.** Verified with a Subscriber account. |
| 3 | **CSRF** — calculator bulk delete performs no nonce check | CWE‑352 | Administrator (CSRF‑forced) | **Still present.** Verified. |
| 4 | Not exploitable: raw SQL use of the `tag`/`calculators_tags` filter (`'$x'`) | CWE‑89 | Administrator | Scanner hit; neutralised in practice by WordPress magic‑quotes (the value is not `wp_unslash()`‑ed). Still bad practice → use `$wpdb->prepare()`. |
| 5 | Not exploitable: `wp-missing-direct-access-check` on all `index.php` stubs | — | — | False positive. |

**Conclusion:** the current version you downloaded (**1.6.3**) already patches the known high‑severity Local File Inclusion. No new high‑impact vulnerability was found; what remains are two low‑severity hardening issues (missing authorization on a cosmetic AJAX action, and a CSRF on bulk delete).

---

## 1. (Patched) Local File Inclusion — CVE‑2025‑26760

### Root cause

In `admin/page-main.php` the plugin used the raw `tab` request parameter to build an include path:

```php
// 1.6.2
$current_tab = ( isset( $_REQUEST["tab"] ) ) ? sanitize_text_field( $_REQUEST["tab"] ) : 'list';
...
$current_tab = array_key_exists( $current_tab, $tabs ) ? 'page-' . $current_tab : $current_tab; // falls back to RAW input
$file        = apply_filters( CALCHUB_PLUGIN_SLUG . '_menu_file', $current_tab );
include_once( $file . '.php' );   // arbitrary path → LFI
```

When `tab` is **not** one of the known keys (`list`, `settings`, `tools`, `support`, `extensions`), `$current_tab` stays the attacker‑supplied string and is concatenated with `.php` and passed to `include_once()`. `sanitize_text_field()` does not neutralise path traversal (`/`, `..`), so an arbitrary local **`.php`** file can be included and executed in the request context.

### The 1.6.3 fix

```diff
-$current_tab = ( isset( $_REQUEST["tab"] ) ) ? sanitize_text_field( $_REQUEST["tab"] ) : 'list';
-
 $tabs_arr = array( 'list'=>..., 'settings'=>..., 'tools'=>..., 'support'=>..., 'extensions'=>... );
+$current_tab = 'list';
 $tabs = apply_filters( 'calchub_tab_menu', $tabs_arr );
+if ( isset( $_REQUEST["tab"] ) ) {
+    $tab = sanitize_text_field( wp_unslash( $_REQUEST["tab"] ) );
+    if ( array_key_exists( $tab, $tabs ) ) {   // allow-list
+        $current_tab = $tab;
+    }
+}
...
-		$current_tab = array_key_exists( $current_tab, $tabs ) ? 'page-' . $current_tab : $current_tab;
+		$current_tab = array_key_exists( $current_tab, $tabs ) ? 'page-' . esc_attr( $current_tab ) : 'list';
```

`tab` is now validated against the whitelist of tab keys, so the include path can only ever be `page-<known-tab>.php`.

### Verification (local lab)

Marker file created inside the web container: `/tmp/cb_lfi_marker.php` → `<?php echo "CB-LFI-MARKER-INCLUDED"; ?>`.

```
## 1.6.2  (vulnerable)
GET /wp-admin/admin.php?page=calchub&tab=/tmp/cb_lfi_marker   (as Administrator)
→ CB-LFI-MARKER-INCLUDED          # arbitrary file included

## 1.6.3  (patched)
GET /wp-admin/admin.php?page=calchub&tab=/tmp/cb_lfi_marker   (as Administrator)
→ (no marker; falls back to the list tab)

## Privilege check (1.6.2)
subscriber (low1) → HTTP 403 "Sorry, you are not allowed to access this page."
editor1          → HTTP 403
```

So in this plugin the LFI requires at least the `manage_options` capability (Administrator) — it is **not** reachable anonymously or by low‑privileged users. It still matters because an Administrator can be induced to click a crafted link (Patchstack flags it as “User Interaction Required”) and, combined with `allow_url_include=On`, the same sink becomes a Remote File Inclusion (RCE).

**Reference:** CVE‑2025‑26760 · fixed in 1.6.3. Reported by Dimas Maulana; disclosed via Patchstack (14 Feb 2025); CNA description labels it “PHP Remote File Inclusion”.

Files:
- vulnerable `admin/page-main.php` (1.6.2) — sha256 `259e48737220c7011e99d3d7b98d1cf91bcc6361a2ceb6d2efc248fcc85e01a7`
- patched `admin/page-main.php` (1.6.3) — sha256 `0c3c9b67c4e729d74ece97505cdd5c47408411eef6a034a19955e4b5000823a8`

---

## 2. Missing Authorization — AJAX `calchub_hide_notice` (still present)

`inc/class-calchub-notices.php`:

```php
add_action( 'wp_ajax_calchub_hide_notice', [ $this, 'deactivate_notice' ] );   // no nopriv → any logged-in user
...
public function deactivate_notice() {
    update_option( 'calchub_notice_status', 'read' );   // no current_user_can(), no check_ajax_referer()
    return [ 'status' => 'OK' ];
}
```

The handler runs `update_option()` without any capability or nonce check. Because it is registered on `wp_ajax_` (authenticated) but not `wp_ajax_nopriv_`, **any authenticated user — even a Subscriber — can call it**, and because there is no nonce it is also CSRF‑able against any logged‑in user.

**Impact:** very low — the only effect is flipping the plugin’s own promo‑notice option to `'read'`. Reported for completeness as an authorization bug (CWE‑862).

**Verification:** `findings/calculator-builder-audit/verify-ajax-missing-auth.sh`

```
## BEFORE
  wp option get calchub_notice_status   → (does not exist)
## Request as Subscriber 'low1' (no nonce)
  POST /wp-admin/admin-ajax.php  data: action=calchub_hide_notice
  → HTTP 200, body "0"
## AFTER
  wp option get calchub_notice_status   → read
```

---

## 3. CSRF — calculator bulk delete has no nonce (still present)

`inc/class-calchub-list-table.php`:

```php
public function process_bulk_action(): void {
    $ids    = isset( $_POST['ID'] ) ? ( map_deep( $_POST['ID'], 'absint' ) ) : false;
    $action = $this->current_action();
    ...
    foreach ( $ids as $id ) {
        if ( 'delete-items' === $this->current_action() ) {
            $wpdb->delete( $table, [ 'id' => $id ] );   // no nonce, no per-action auth
        }
    }
}
```

`process_bulk_action()` is invoked from the list‑table constructor on the calculators admin screen (`admin/page-list.php`). It deletes rows supplied in `$_POST['ID']` **without verifying a nonce**. WordPress’ own list tables call `check_admin_referer()` / `wp_verify_nonce()`; here there is none, so a logged‑in Administrator can be tricked into a cross‑site POST that deletes arbitrary calculator rows.

**Impact:** low–medium — data loss / denial of service of the site’s calculators, triggered via CSRF. Requires the victim to be an Administrator and to be lured to an attacker page.

**Verification:** `findings/calculator-builder-audit/verify-csrf-bulk-delete.sh`

```
## BEFORE
  wp_calculator_builder: id=2 CSRF-A, id=3 CSRF-B
## Cross-site-style POST as admin, NO nonce
  POST /wp-admin/admin.php?page=calchub   data: action=delete-items&ID[]=2
  → HTTP 200
## AFTER
  wp_calculator_builder: id=3 CSRF-B      # CSRF-A deleted by the nonce-less request
```

> Note: the sibling legacy class `Wow_List_Table` in `admin/class-list-table.php` has the same nonce‑less `process_bulk_action()`, but it is not instantiated anywhere (dead code).

---

## 4. Scanner hits that are not exploitable (analysed)

| Scanner rule | Location | Verdict |
|---|---|---|
| `tainted-sql-string` (p/php) | `inc/class-calchub-export-import.php:127`, `inc/class-calchub-list-table.php:273,278` (`"... WHERE tag='$x' ..."`) | Raw interpolation, **but** the value comes from `$_REQUEST` without `wp_unslash()`, so WordPress magic‑quotes backslash‑escape the quote needed to break out. Not exploitable in stock WP; still fix with `$wpdb->prepare()`. |
| `tainted-sql-string` | `inc/class-calchub-db.php:169`, `admin/settings/database.php:25,38` | `$id = absint( $_REQUEST['id'] )` → integer, safe. |
| `wp-open-redirect-audit` | `inc/class-calchub-export-import.php:159` | `header('Content-Disposition: ...' . $file_name)`, not a redirect; `$file_name` is a JSON export filename. No open redirect. |
| `wp-ajax-hook-missing-auth` | `admin/class-admin.php:87` (`admin_menu`), `calculator-builder.php:178` (`admin_init`), `inc/class-calchub-settings.php:49` (`admin_init`) | Not AJAX callbacks → false positives. |
| `wp-ajax-hook-missing-auth` | `inc/class-calchub-notices.php:50` | **True positive** → finding #2. |
| `wp-missing-direct-access-check` | 17 `index.php` stubs | `<?php // Silence is golden` — nothing to leak. False positive. |
| `echoed-request`, `tainted-filename` (p/php) | `inc/class-calchub-export-import.php:162`, `inc/class-calchub-list-table.php:396/401`, `inc/page-settings.php:29` | JSON output / WP escaping helpers / whitelist‑validated key. False positives. |

---

## 5. Encryption / other checks (summary)

- Capability + nonce are correctly enforced on the write path (`wp_ajax_calchub_save_calc`, `admin_init` delete, export/import).
- The calculator `form` HTML is sanitised with a `wp_kses()` allow‑list at save time; no `on*` attributes are permitted. The inline JS `formula` is only settable by `manage_options` users.
- `unserialize()`/`maybe_unserialize()` is used only on the plugin’s own DB `param` column, which is written from sanitised input.

---

## 6. Remediation

1. **`calchub_hide_notice`** — add a capability check and a nonce:
   ```php
   public function deactivate_notice() {
       check_ajax_referer( 'calchub_action', 'nonce' );
       if ( ! current_user_can( 'manage_options' ) ) { wp_send_json_error(); }
       update_option( 'calchub_notice_status', 'read' );
       wp_send_json_success();
   }
   ```
2. **Bulk delete** — verify a nonce before deleting (e.g. `check_admin_referer( 'calchub_action' )` or `wp_verify_nonce( $_REQUEST['_wpnonce'], 'bulk-' . $this->_args['plural'] )`), and add a capability check.
3. **SQL** — wrap the `tag`/`calculators_tags` filters in `$wpdb->prepare()` (defence in depth; today WP magic‑quotes masks it).
4. The LFI sink is already fixed in 1.6.3 — keep the whitelist approach.

## 7. Disclosure

- The LFI (CVE‑2025‑26760) is **already public and patched**; no new disclosure needed.
- Findings #2 and #3 are **new** low‑severity hardening issues. If you intend to publish them, notify the vendor (Wow‑Company / CalcHub) and the WordPress Plugin Security Team (`plugins@wordpress.org`) and allow time for a patch.

---

## Appendix: Files

| File | Description |
|---|---|
| `REPORT.md` / `REPORT.tr.md` | This report (EN / TR) |
| `verification-transcript.txt` | Raw before/after outputs |
| `verify-lfi.sh` | Reproduce CVE‑2025‑26760 on 1.6.2 (blocked on 1.6.3) |
| `verify-ajax-missing-auth.sh` | Reproduce the Subscriber‑reachable AJAX action |
| `verify-csrf-bulk-delete.sh` | Reproduce the nonce‑less bulk delete |
| `../../scan-results/calculator-builder.sarif` | Opengrep SARIF (WordPress ruleset) |
| `../../scan-results/calculator-builder.json` | Opengrep JSON (WordPress ruleset) |
| `../../scan-results/calculator-builder-php.json` | Opengrep JSON (`p/php` ruleset) |
