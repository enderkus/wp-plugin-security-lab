# Opengrep Rules for WordPress Plugins

This list contains [Opengrep](https://github.com/opengrep/opengrep) rules written to find common security vulnerabilities in WordPress Plugins.

> This is an Opengrep port of [muhanLuo/wordpress-plugin-semgrep-rules](https://github.com/muhanLuo/wordpress-plugin-semgrep-rules). See [Changes from the Semgrep version](#changes-from-the-semgrep-version) for details.

These rules are primarily based off the following resources:

- [WordFence - Common WordPress Vulnerabilities and Prevention Through Secure Coding Best Practices](https://www.wordfence.com/wp-content/uploads/2021/07/Common-WordPress-Vulnerabilities-and-Prevention-Through-Secure-Coding-Best-Practices.pdf)
- [WordFence - Alex Thomas' articles](https://www.wordfence.com/blog/author/wfalext/)
- [PatchStack Academy](https://patchstack.com/academy/welcome/)

## Example Usage

```sh
git clone https://github.com/muhanLuo/wordpress-plugin-semgrep-rules.git

opengrep scan --config="p/php" --config ./wordpress-plugin-semgrep-rules/ --timeout 60 --dataflow-traces --sarif --output scan_results.sarif ./plugin-directory/
```

**Explanation**

- ``--config="p/php"``: Also scans with the [default PHP ruleset](https://semgrep.dev/p/php) from the registry (can be replaced with a local copy of [opengrep-rules](https://github.com/opengrep/opengrep-rules), e.g. ``--config ./opengrep-rules/php``).
- ``--config ./wordpress-plugin-semgrep-rules/``: Configures Opengrep to also scan with the rules in this specific directory.
- ``--timeout 60``: Max amount of time (in seconds) a rule spends on a single file.
- ``--dataflow-traces``: Causes Opengrep to output detailed data flow for rules which performs [sources to sinks](https://www.youtube.com/watch?v=ZaOtY4i5w_U) analysis such as [``wp-php-object-injection-audit.yml``](deserialization/wp-php-object-injection-audit.yml).
- ``--sarif``: Outputs results in SARIF format, which is a standard output format for static analysis tools.
- ``--output scan_results.sarif``: File where the output will be saved
- ``./plugin-directory/``: Directory to scan

*Note: Opengrep sends no telemetry and needs no login, so Semgrep's ``--metrics=off`` and ``semgrep login`` are not needed (``--metrics`` is not even a valid Opengrep option).*

Additional CLI information can be found with ``opengrep scan --help``.

## Changes from the Semgrep version

| Rule | Change |
| ---- | ------ |
| ``wp-ajax-hook-missing-auth`` | Opengrep does not support ``mode: join``. The two join sub-rules were merged into one search-mode rule: the callback function is matched with ``pattern``, and the whole file (captured with ``pattern-regex``) is checked with ``metavariable-pattern`` + ``metavariable-comparison`` for an ``add_action()`` that registers a function with the same name. This matches the original join conditions (same ``path`` and same ``$CALLBACK``). |
| ``wp-ajax-hook-missing-auth``, ``wp-missing-auth-rest-route-closures`` | In Opengrep the pattern ``if (...) { ... }`` does **not** match an ``if`` that has an ``else`` branch (Semgrep does). An explicit ``if (...) { ... } else { ... }`` variant was added, otherwise checks such as ``if (current_user_can(...)) {...} else {...}`` were reported as false positives. |
| Taint rules | Comments now point to Opengrep's own options: ``taint_intrafile`` (intra-file inter-procedural taint, same as ``--taint-intrafile``) and ``interfile`` (cross-file taint, requires ``--enable-interfile``). Both are disabled by default, as in the original. |

## Local amendments (audit-driven false-positive fixes)

Made while auditing real plugins (Airworthy, CompatNav, Scrumptious, Ubersuggest); all covered by test fixtures.

| Rule | Change |
| ---- | ------ |
| ``wp-ajax-hook-missing-auth`` | Callbacks that only register an admin page (``add_management_page()``/``add_menu_page()``/... with a real capability argument — a literal admin cap or a wrapper like ``manage_cap()``) are no longer findings — WordPress enforces the capability when the page is requested. They are still reported when the callback also reads request data (``$_POST``/``$_GET``/...) itself, or when the capability is a weak one (e.g. ``read``). |
| ``wp-ajax-hook-missing-auth`` | Helper gates are recognized: a bare ``guard()``/``permission()``/``authorize()`` call (helpers that abort inside, like ``check_admin_referer()``) and helper calls whose result is used in an ``if`` (``can_*``, ``check_*``, ``verify*``, ``*nonce*``). Bare ``current_user_can()``/``wp_verify_nonce()`` still count as missing checks: their result is thrown away. |
| ``wp-ajax-hook-missing-auth`` | ``admin_init`` callbacks that only ``register_setting()`` are no longer findings (kept when they also read request data). |
| ``wp-missing-direct-access-check`` | ``defined( 'WP_UNINSTALL_PLUGIN' )`` is recognized as a guard (for ``uninstall.php``), comment-only ``index.php`` "Silence is golden" stubs are excluded, and WordPress-generated ``*.l10n.php`` translation data files (they only ``return`` an array) are skipped as noise. |
| ``wp-open-redirect-audit`` | Numeric sanitizers (``intval()``/``absint()``/``floatval()``) and ``strlen()`` are recognized as making a redirect/header value safe. ``esc_url()`` deliberately is **not**: it keeps the attacker's host, so it does not stop an open redirect. |

## 5 Tips to Get the Most out of the Rules

### 1. Test the Rules out Before You Run

Engine changes can sometimes break rules. Run this command in ``wordpress-plugin-semgrep-rules/`` before these rules are ran to ensure that the rules work.

```sh
opengrep validate .
opengrep test .
```

 Consider downgrading your version of Opengrep if these rules suddenly stop working after updating to a newer version.
### 2. Follow taint across functions

Opengrep can follow tainted data into functions defined in the same file (``--taint-intrafile``) or across files (``--enable-interfile``, for rules with ``interfile: true``). This catches cases such as ``my_echo($_GET['x'])`` where ``my_echo()`` echoes its argument, at the cost of more findings and a longer scan.

```sh
opengrep scan --config ./wordpress-plugin-semgrep-rules/ --taint-intrafile --timeout 60 --dataflow-traces --sarif --output scan_results.sarif ./plugin-directory/
```
### 3. Run these rules alongside a PHP ruleset

The rules in the current repository only covers certain WordPress-specific issues. For a more thorough scan, combine the rules in this repository with a general PHP ruleset such as [``p/php``](https://semgrep.dev/p/php) or the PHP rules in [opengrep-rules](https://github.com/opengrep/opengrep-rules).
### 4. Set a longer ``--timeout``

When running these rules in Opengrep, you may want to set a longer timeout using the following argument ``--timeout``. Some of these rules do take a bit longer to run and can sometimes timeout on larger files.
### 5. Use SARIF Explorer

Trail of Bits' VSCode extension [SARIF Explorer](https://github.com/trailofbits/vscode-sarif-explorer) is extremely useful for reviewing the output of the scan. The extension offers a lot of great features such as:

- Easy browsing and navigation of findings
- The ability to mark findings as false positives, already reviewed, or true vulnerabilities.
- A search and filter feature for the Opengrep output. 

![Alt text for screen readers](https://raw.githubusercontent.com/trailofbits/vscode-sarif-explorer/refs/heads/main/media/README/main_cropped.png)


## Rule Description

### Deserialization

| Rule(s)                           | Description                                                                                                                                                                                                                                                    |
| --------------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| ``wp-php-object-injection-audit`` | Identifies data flows from user input to ``unserialize()`` or ``maybe_unserialize()``. <br><br>For more information, see this [article](https://patchstack.com/academy/wordpress/vulnerabilities/php-object-injection/) by Patchstack on PHP Object Injection. |
### Missing Authorization

| Rule(s)                                | Description                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                  |
| -------------------------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| ``wp-ajax-hook-missing-auth``          | *Originally a Semgrep ``join mode`` rule; rewritten as a single search-mode rule for Opengrep (no login needed).*<br><br>Finds AJAX hooks whose callbacks don't perform capability or nonce checks.<br><br>For more information, read [this article from WordFence](https://www.wordfence.com/blog/2023/02/authorization-vs-intent-why-you-should-always-verify-both/). This rule was inspired by [Brandon Roldan](https://noob3xploiter.medium.com/automating-csrf-detection-in-wordpress-plugins-with-semgrep-52ece2c212b7).<br><br>*Side note: The callback lookup re-parses the file for every function definition, so this rule is heavier than the others. Avoid scanning too many plugins (hundreds) in a single run.* |
| ``wp-return-true-register-rest-route`` | Finds uses of ``register_rest_route()``  where ``'permission_callback' => '__return_true'``. This means that the associated callback doesn't include any authorization checks.<br><br>More information on the ``register_rest_route()`` function can be found here on [WPKama](https://wp-kama.com/function/register_rest_route).                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                            |
| ``wp-missing-auth-rest-route-*``       | Find uses of ``register_rest_route()`` uses where the callback function in ``'permission_callback'`` doesn't include ``current_user_can()``. This means that this REST route likely doesn't perform authorization checks.<br><br>More information on the ``register_rest_route()`` function can be found here on [WPKama](https://wp-kama.com/function/register_rest_route).                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                 |
| ``wp-missing-direct-access-check``     | Finds PHP files which do not prevent a user from directly navigating to the file via the URL. Marks All PHP files which do not call ``defined( 'ABSPATH' )``.<br><br>Further reading here from [Notes on Tech](https://notesontech.com/preventing-direct-access-to-php-files-in-wordpress/)                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                  |

### Cross-site Scripting (XSS)

| Rule(s)              | Description                                                                                                                                                                                                                                                                                                                                                                                                                                                                                                            |
| -------------------- | ---------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| ``wp-reflected-xss`` | Identifies data flows from the ``$_GET`` or ``$_REQUEST`` superglobal to a function which prints strings such as ``echo()``, ``print()``, ``printf()``, ect... Excludes all findings where data flows through a sanitizer such as ``esc_attr()`` or ``wp_kses()``.<br><br>For more information, see this article by WordFence on [how to find XSS vulnerabilities in WordPress plugins](https://www.wordfence.com/blog/2024/09/how-to-find-xss-cross-site-scripting-vulnerabilities-in-wordpress-plugins-and-themes/). |

### Miscellaneous

| Rule(s)                    | Description                                                                                                                                                                                                                                                    |
| -------------------------- | -------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------------- |
| ``wp-open-redirect-audit`` | Identifies data flows from the ``$_GET`` or ``$_REQUEST`` superglobal to ``wp_redirect()`` or ``header()``. <br><br>To learn more, read the following article [here](https://patchstack.com/academy/wordpress/vulnerabilities/open-redirect/) from Patchstack. |

