# Vulnerability Report — Animated Live Wall 1.2.8

**Broken Access Control / IDOR: Unauthorized post-title modification (missing per-item authorization in the `save_post` handler)**

> Turkish version: [REPORT.tr.md](REPORT.tr.md)

---

## Summary

| Field | Value |
|---|---|
| Plugin | Animated Live Wall (A WP Life) |
| Affected version | 1.2.8 (and likely earlier) |
| Vulnerability class | Broken Access Control — Insecure Direct Object Reference (IDOR) / Missing Authorization |
| CWE | CWE-862 (Missing Authorization), CWE-639 (Authorization Bypass Through User-Controlled Key) |
| OWASP | A01:2021 – Broken Access Control |
| Privileges required | Authenticated **Editor** (any role that can edit the gallery CPT) |
| Impact | Attacker can change the **title of any post / CPT item** (by numeric ID), even content they cannot edit |
| Severity | **Low–Medium** (requires a high-privilege account; only `post_title` is affected) |
| Verification | Reproduced with a PoC on a local Docker lab — WordPress 6.7.2, plugin 1.2.8 |
| Test date | 2026-12-10 |

> This report was produced during an authorized, ethical security test in an isolated local lab only. No live or third-party system was touched.

---

## 1. Root Cause

The vulnerable code is the `_alw_save_settings()` function in `animated-live-wall.php`, hooked to `save_post`:

```php
// animated-live-wall.php:73
add_action( 'save_post', array( &$this, '_alw_save_settings' ) );
```

```php
// animated-live-wall.php:231
public function _alw_save_settings( $post_id ) {
    if ( isset( $_POST['alw_save_nonce'] ) ) {
        if ( ! wp_verify_nonce( $_POST['alw_save_nonce'], 'alw_save_settings' ) ) {
            wp_die( 'Sorry, your nonce did not verify.' );
        }

        if ( ! current_user_can( 'edit_post', $post_id ) ) {   // (A) checks only the GALLERY
            return;
        }
        ...
        $image_ids_val = isset( $_POST['image-ids'] ) ? (array) $_POST['image-ids'] : array();
        $image_ids_val = array_map( 'absint', $image_ids_val );   // (B) IDs come from the user
        ...
        foreach ( $image_ids_val as $image_id ) {
            $image_ids[]    = sanitize_text_field( $_POST['image-ids'][ $i ] );
            $image_titles[] = sanitize_text_field( $_POST['image-title'][ $i ] );
            ...
            $single_image_update = array(
                'ID'         => $image_id,                 // (C) attacker-controlled
                'post_title' => $image_titles[ $i ],       // (C) attacker-controlled
            );
            wp_update_post( $single_image_update );        // (D) NO capability check
            $i++;
        }
        ...
    }
}
```

The core of the problem:

1. **(A)** The `current_user_can( 'edit_post', $post_id )` check is performed only on the **gallery post being saved** (`$post_id`).
2. **(B/C)** The `image-ids[]` and `image-title[]` arrays come straight from the HTTP request (`$_POST`) and are fully attacker-controlled. `absint()` only forces each value to a positive integer — it is **not** an authorization check.
3. **(D)** For each `$image_id` the loop calls `wp_update_post()`, but **never checks `current_user_can( 'edit_post', $image_id )` for that target post.**

`wp_update_post()` performs no capability check of its own — that is the caller's responsibility. Therefore, any user who can edit a gallery can inject an arbitrary post ID into the form and overwrite that post's title.

This is a textbook **IDOR**: an action is performed using a key (`image-ids[]`) that the user directly controls, without an authorization decision against that key.

### Why the nonce is not a mitigation

`alw_save_nonce` is generated on the gallery edit screen the attacker legitimately has access to, so the attacker holds a valid nonce. A nonce only prevents **CSRF** (that the request genuinely came from this user); it does **not** provide **authorization** (whether the user is allowed to modify the referenced object). The missing piece here is authorization.

---

## 2. Preconditions

- The attacker must have an account that can edit the gallery CPT (`animated_live_wall`). Because this CPT is registered with `capability_type => 'page'`, in practice **Editor** and above can reach this screen.
- The attacker must know or guess the target post's **numeric ID**. WordPress post IDs are sequential integers; enumeration is trivial.

> Note: Author/Contributor roles lack `edit_pages` and cannot reach this gallery screen, so the practical attacker is at least an Editor. This is the main factor that keeps the severity well below "critical."

---

## 3. Impact

A user who can edit a gallery can change the **title of any post / page / custom-post-type item** on the site, even without permission to edit that content. Examples:

- Changing titles of admin-only custom post types (e.g. orders, licenses, configuration records).
- Overwriting titles of other users' content — **content tampering / defacement**.
- Batch abuse: a single request can carry many IDs, changing many titles at once.

**Limitations (factors reducing severity):**

- Only `post_title` can be changed — body content, status, author, etc. cannot (the handler hard-codes the `wp_update_post` call to `ID` + `post_title`).
- The title is sanitized with `sanitize_text_field()`; HTML/script cannot be injected, so there is **no stored XSS** through this vector — only plain-text overwrite.
- The attacker needs at least Editor privileges (not exploitable by low-privileged/anonymous users).

### Secondary observation — possible recursive `save_post` / DoS

`wp_update_post()` re-triggers the `save_post` hook for the target post. If the target is a post the attacker **can** edit, the nested invocation passes check (A) and the loop runs again over the same `$_POST['image-ids']` → risk of infinite recursion / resource exhaustion (PHP fatal / 500 in a single request). In the PoC the target was a CPT the Editor **cannot** edit, so the nested call returned early and the request completed cleanly with HTTP 200. The recursion scenario was **not** actively triggered (to avoid resource exhaustion); it is noted here as a code-review observation.

---

## 4. Proof of Concept — Verification

**Environment:** WordPress 6.7.2 + Animated Live Wall 1.2.8, local Docker.
**Setup:** An Editor account (`editor1`) and an admin-only `secret_doc` CPT were created; an administrator added a record titled `ORIGINAL SECRET TITLE`.

The attacker (Editor) acts as if saving their own gallery, but injects the ID of the `secret_doc` record they have no permission to edit.

```
## Authorization boundary (WordPress core)
  editor edit_post(secret) = DENIED      <- the Editor cannot normally edit this record
  admin  edit_post(secret) = ALLOWED

## BEFORE
  secret #4 title = ORIGINAL SECRET TITLE

## Exploit (HTTP, authenticated as editor1)
  [+] Logged in as 'editor1' (editor).
  [+] Harvested 57 form fields incl. real _wpnonce + alw_save_nonce.
  [*] Submitting gallery save with injected image-ids[]=4 title='DEFACED-BY-EDITOR' ...
  [+] Server responded HTTP 200. Save submitted.

## AFTER
  secret #4 title = DEFACED-BY-EDITOR       <- the title changed
  editor edit_post(secret) still = DENIED   <- still no permission; the change came through the plugin
```

Negative control: when the same Editor tries to open the record the **normal way** (`wp-admin/post.php?post=4&action=edit`), WordPress blocks it with **"Sorry, you are not allowed to edit this item."** So the authorization boundary is real; the plugin bypasses it.

The PoC script (`poc.py`) does the following: (1) logs in as the Editor, (2) harvests the real `_wpnonce` and `alw_save_nonce` from the gallery edit page, (3) submits the form to `post.php` with added `image-ids[]=<target>` and `image-title[]=<payload>` fields. This is the exact equivalent of an attacker adding hidden fields to the form via browser dev tools.

---

## 5. Remediation

Add an authorization check for each target ID before acting on it:

```php
foreach ( $image_ids_val as $image_id ) {

    // Per-item capability check — this is what was missing.
    if ( ! current_user_can( 'edit_post', $image_id ) ) {
        continue; // or return an error
    }

    $image_titles[] = sanitize_text_field( $_POST['image-title'][ $i ] );
    wp_update_post( array(
        'ID'         => $image_id,
        'post_title' => $image_titles[ $i ],
    ) );
    $i++;
}
```

Additional hardening:

- **Validate the expected post type:** ensure target IDs are only `attachment` (media) or the gallery's own post. Since the plugin is meant to work with attachment IDs, a check like `get_post_type( $image_id ) === 'attachment'` shrinks the attack surface.
- **Harden the nonce read:** validate the incoming value with `isset()` + `sanitize_text_field()` before `wp_verify_nonce()` (the current code uses the raw `$_POST['alw_save_nonce']`).
- **Recursion guard:** prevent re-entry inside `save_post` (static flag or `remove_action`/re-add), and bail early on autosave/revision (`wp_is_post_autosave()`, `wp_is_post_revision()`).

---

## 6. Disclosure

This finding has **not** yet been coordinated with the vendor at the time of writing. Before relying on this publicly, the following parties should be notified and given time to patch:

- Vendor: **A WP Life** (awplife.com)
- **WordPress Plugin Security Team** (`plugins@wordpress.org`)

Coordinated/responsible disclosure is recommended: notify the vendor, allow a reasonable remediation window, then publish.

---

## Appendix: Files

| File | Description |
|---|---|
| `poc.py` | PoC script that triggers the IDOR as an Editor |
| `verification-transcript.txt` | Before/after verification output |
| `../../lab/docker-compose.yml` | Test environment (WordPress 6.7.2 + MariaDB) |
| `../../scan-results/animated-live-wall.sarif` | Full static-analysis result for the plugin |

Plugin SHA-256 (`animated-live-wall.php`, v1.2.8): `60f2ef9e771eda52e12ff5e392cb2ba8bee69757b60a0a87b42157c802be4473`
