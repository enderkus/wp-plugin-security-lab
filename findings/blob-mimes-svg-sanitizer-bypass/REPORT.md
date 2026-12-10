# Vulnerability Report — Lord of the Files: Enhanced Upload Security 1.5.0 (blob-mimes)

**SVG sanitizer bypass → Stored XSS (weak scheme check on SMIL `<set>`/`<animate>` href)**

> Turkish version: [REPORT.tr.md](REPORT.tr.md)

| Field | Value |
|---|---|
| Plugin | Lord of the Files: Enhanced Upload Security (blobfolio) — slug `blob-mimes` |
| Affected version | 1.5.0 |
| Vulnerability class | Security-control bypass → Stored Cross-Site Scripting (XSS) |
| CWE | CWE-79 (XSS), CWE-184 (Incomplete denylist) |
| OWASP | A03:2021 – Injection |
| Privileges required | Authenticated user who can upload files (Author+) — **in the scenario where the site allows SVG uploads** |
| User interaction | Required (victim opens the SVG directly and clicks the link) |
| Verification | WordPress 6.7.2 + blob-mimes 1.5.0, local Docker, **end-to-end XSS execution confirmed in Chrome** |
| Severity | **Medium** (defeats the plugin's core security function, but requires interaction) |
| Test date | 2026-12-10 |

> This plugin's entire job is to sanitize uploaded SVGs and stop XSS. This finding shows the sanitizer misses a specific vector — so a site relying on it gets a false sense of security.

---

## 1. Root Cause

The sanitizer (`lib/blobfolio/wp/bm/svg/svg_dom.php`) is whitelist-based and robust against most vectors (event handlers are stripped, and **IRI attributes** such as `href`/`xlink:href` go through WordPress's hardened `wp_kses_bad_protocol`). However, **non-IRI** attribute values pass only through this weak regex:

```php
// svg_dom.php — for non-IRI attributes
elseif (\preg_match('/(?:\w+script):/xi', $attribute_value)) {
    $attribute_value = '';
}
```

The regex requires a **word character immediately before** "script:". Insert a control character (TAB `0x09` or LF `0x0A`) — `java⇥script:` — and there is no word char before "script:", so the regex does not match and the value **survives un-stripped**.

These values become critical in SMIL animation elements: when a `<set>` / `<animate>` element has `attributeName="xlink:href"` (or `href`), its `to`/`values` attribute sets the anchor's href at runtime. That `to`/`values` is **not in the IRI list**, so it only gets the weak check above.

The sanitizer then collapses all whitespace (`preg_replace('/\s+/u',' ',$svg)`), so the stored file keeps `to="java script:…"`. A browser strips whitespace/control chars from a `javascript:` URL and executes it.

**In short:** static `href="javascript:…"` is blocked (IRI → KSES), but href assigned at runtime via SMIL bypasses that defense.

---

## 2. Proof of Concept

Input to the sanitizer, and the **plugin-produced** output:

```
Input : <set attributeName="xlink:href" to="javascript:alert(1)">        → output: to=""                         (blocked, correct)
Input : <set attributeName="xlink:href" to="java&#9;script:alert(1)">    → output: to="java&#9;script:alert(1)" (SURVIVED)
```

The plugin's `svg::sanitize()` output, saved and served as `image/svg+xml`:

```xml
<svg xmlns="http://www.w3.org/2000/svg" xmlns:xlink="http://www.w3.org/1999/xlink" width="300" height="80">
  <a><set attributeName="xlink:href" to="java&#9;script:document.title='XSS-FIRED';void(...)"/>
  <text x="10" y="45">CLICK ME</text></a>
</svg>
```

**Browser verification (Chrome):** opening the SVG URL, the SMIL `<set>` applied to the href (`a.href.animVal` starts with "java…script:"). Clicking "CLICK ME" **executed** the `javascript:` — `document.title` became "XSS-FIRED" and the background turned red. Arbitrary JavaScript ran in the site's origin.

A battery of 27 classic vectors was also run: the sanitizer blocks **26/27** (only the dead-IE-only CSS `expression()` survives, harmless in modern browsers). The only real, browser-executing bypass is this SMIL / control-character vector.

Artifacts: `test_svg_sanitizer.php` (main battery), `test_svg_sanitizer2.php` (focused evasion test), `gen_stored_svg.php` (produces the stored file).

---

## 3. Attack Scenario & Impact

1. The site allows SVG uploads (common; via another plugin or a snippet) and relies on Lord of the Files to sanitize them.
2. A user with upload capability (Author/Editor), or such an account compromised via another bug, uploads the crafted SVG. The plugin "sanitizes" it but the payload survives.
3. If a victim (e.g. an admin inspecting the file in the media library) opens the SVG URL directly and clicks the link, the attacker's JS runs in the site's origin → session/cookie access, actions as the admin, account takeover.

**Factors limiting severity:** (a) The plugin does not enable SVG uploads itself; the site must have enabled them some other way. (b) SVG embedded via `<img>` does not run script/SMIL — the victim must open the file **directly** (or it must be embedded via `<object>`/`<iframe>`). (c) A click is required. Hence Medium severity.

---

## 4. Remediation

For non-IRI attributes, normalize control characters (strip TAB/LF/CR before the URL-scheme check) or perform the whole scheme check with `wp_kses_bad_protocol`. Safest is to special-case SMIL `href` animations:

```php
// Strip control/space chars from non-IRI values before checking:
$probe = preg_replace('/[\x00-\x20]+/u', '', $attribute_value);
if (preg_match('/(?:\w+script|data):/i', $probe)) {
    $attribute_value = '';
}

// Even better: for <set>/<animate> elements whose attributeName is
// 'href'/'xlink:href', run 'to'/'from'/'values'/'by' through the full
// IRI (KSES) sanitizer.
```

---

## 5. Responsible Disclosure

Notify the vendor **blobfolio** (blobfolio.com, `hello@blobfolio.com`) and the **WordPress Plugin Security Team** (`plugins@wordpress.org`) and allow a reasonable time to patch. As this is a security plugin, coordinated disclosure is especially important.

---

blob-mimes 1.5.0 `svg_base.php` SHA-256: `8a3e3846895977fe0563b8d3aa21abd5d38605fe330f7c26e7759dafe38dee97`
