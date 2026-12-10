# Custom Opengrep rules — AI / MCP / public-surface WordPress plugins

> ⚠️ Authorized, ethical security testing and education only. Run these against
> plugins you own or are explicitly allowed to test (e.g. the WordPress.org
> distribution, in the local Docker lab). Never against a live third-party site.

These rules are **not** part of the ported `wordpress-plugin-opengrep-rules/`
set. They are written for the classes that actually produce WordPress bug-bounty
CVEs, aimed at modern AI / agent / MCP plugins and at the public (unauthenticated)
attack surface. All rules pass `opengrep validate .` and `opengrep test .`.

> This repo uses **Opengrep** throughout. Opengrep has **no `mode: join` and no
> call graph**, so every rule here is single-file / single-match. That shapes what
> is and is not detectable — see [Limitations](#limitations).

---

## 1. The rules

| # | Rule | Class / CWE | Fires when | Hit chance |
|---|---|---|---|---|
| 1 | `wpai-ajax-nonce-only` | Missing Authorization (CWE-862) | A handler hooked on `wp_ajax_*` / `admin_post_*` / `admin_init` verifies a nonce but never calls `current_user_can()`. The "Cost Calculator Builder" CVE class. | **High** — very common pattern in shipped plugins |
| 2 | `wpai-nopriv-handler-state-change` | Missing Authorization / CSRF (CWE-862, CWE-352) | `wp_ajax_nopriv_*` / `admin_post_nopriv_*` is registered in a file that performs a state-changing write. Unauthenticated by definition. | **High** — a top source of critical CVEs; raises 0–6 findings per public-AJAX plugin |
| 3 | `wpai-rest-permission-login-only` | Broken Access Control (CWE-285) | `register_rest_route(...)` with `permission_callback` of only `'__return_true'` / `'is_user_logged_in'`. | **High** on REST-heavy plugins |
| 4 | `wpai-lfi-include-request` | LFI / RFI (CWE-98) | Request data flows into `include`/`require`/`readfile`/`file_get_contents`. | **Medium–High** — caught CVE-2025-26760 (Calculator Builder) |
| 5 | `wpai-ssrf-remote-request` | SSRF (CWE-918) | Request data flows into `wp_remote_get/post/request/head` or `download_url` (the non-`wp_safe_*` variants). | **Medium** |
| 6 | `wpai-arbitrary-file-write` | Path traversal / arbitrary write (CWE-22) | Request data flows into `file_put_contents`/`fopen`/`copy`/`rename`. | **Medium** |
| 7 | `wpai-unserialize-user-input` | PHP Object Injection (CWE-502) | Request data flows into `unserialize`/`maybe_unserialize`. | **Medium** |
| 8 | `wpai-dynamic-call-user-input` | Code injection (CWE-95) | A dynamic call whose callee comes from `$_GET`/`$_POST`/`$_REQUEST`, or `call_user_func($request[...])`. | **Low–Medium** (rare, instant win) |
| 9 | `wpai-shell-exec` | OS Command Injection (CWE-78) | Any `exec`/`shell_exec`/`system`/`passthru`/`popen`/`proc_open`/`pcntl_exec`. | **Low frequency, high impact** |
| 10 | `wpai-register-ability-weak-permission` | Broken Access Control (CWE-285) | `wp_register_ability(...)` whose `permission_callback` is `'__return_true'` / `'is_user_logged_in'`. | **Medium** on newer (Abilities API) plugins |
| 11 | `wpai-mcp-public-ability` | Improper Access Control (CWE-284) | An ability carries `meta.mcp.public => true` (exposed on the bundled MCP adapter's default server). | **Low** per plugin, high signal on AI plugins |
| 12 | `wpai-mcp-default-transport-read` | Improper Access Control (CWE-284) | A plugin ships the `mcp-adapter` default server at the `read` transport floor (any logged-in user can reach it). | **Low** — audit pointer, not a verdict |

The taint rules (4–7) understand `--taint-intrafile`: a source in one function
and the sink in a helper in the same file is caught only when the flag is on.

---

## 2. How to run

### One plugin, full sweep (copy-paste)

```sh
cd ~/Desktop/labforwp

# 1. fetch + unpack the plugin (vendor sources live in targets/, git-ignored)
slug=ubersuggest-seo-tools
curl -sSL -o "targets/$slug.zip" "https://downloads.wordpress.org/plugin/$slug.zip"
unzip -o -q "targets/$slug.zip" -d "targets/$slug-src"

# 2. scan: our rules + the ported WP set + the generic PHP ruleset
opengrep scan \
  --config ./custom-rules/ \
  --config ./wordpress-plugin-opengrep-rules/ \
  --config p/php \
  --timeout 60 --taint-intrafile --dataflow-traces \
  --no-git-ignore \
  --json --output "scan-results/$slug.json" \
  "targets/$slug-src/"

# 3. summarise (which rule, which file, which line)
python3 - "scan-results/$slug.json" <<'PY'
import json, sys, collections
d = json.load(open(sys.argv[1]))
print(collections.Counter(r['check_id'].split('.')[-1] for r in d['results']))
for r in d['results']:
    print(r['extra']['severity'], r['check_id'].split('.')[-1],
          r['path'].split('/')[-1]+':'+str(r['start']['line']))
PY
```

Notes:
- `--no-git-ignore` is required: `targets/` is git-ignored, so Opengrep would
  otherwise report "nothing to scan".
- Use `--sarif --output x.sarif` instead if you want SARIF Explorer.
- Rules alone are cheap; add `--enable-interfile` only deliberately (much
  slower, much noisier).

### Just the highest-yield rules (fast triage pass)

```sh
opengrep scan --no-git-ignore --timeout 60 \
  --config custom-rules/wpai-nopriv-handler-state-change.yml \
  --config custom-rules/wpai-ajax-nonce-only.yml \
  --config custom-rules/wpai-lfi-include-request.yml \
  --config custom-rules/wpai-ssrf-remote-request.yml \
  --config custom-rules/wpai-arbitrary-file-write.yml \
  --json --output scan.json targets/<plugin>-src/
```

### Keeping the rules honest

```sh
cd custom-rules
opengrep validate .     # syntax / schema
opengrep test .         # every ruleid:/ok: annotation must hold
```

Every rule ships a sibling `*.php` test file with `// ruleid:` / `// ok:`
annotations. **A rule without a passing test is a rule you cannot trust** — the
two bugs fixed here (a capability check the negative pattern missed, and a
nonce check the positive pattern missed) were both found by writing tests.

---

## 3. The bug-hunter workflow

1. **Fetch & unpack** the plugin into `targets/<slug>-src/`.
2. **Scan** with the full sweep above.
3. **Triage** every finding — the rules are *surfaces*, not verdicts. Expect a
   lot of noise (the reference work behind rule 1 reported 455 false positives
   for 43 accepted bugs).
4. **Read the code** around each true-looking hit and decide who can reach the
   sink: anonymous → Subscriber → Author → Editor → Admin.
5. **Verify in the lab** (`lab/docker-compose.yml`, WordPress on
   `localhost:8090`) with a real HTTP request before calling it a bug. Prior
   findings in `findings/` show the pattern (PoC + before/after transcript).
6. Only then write it up.

### Triage playbook (per rule)

- **`wpai-nopriv-handler-state-change`** — read the hooked function. Is the
  write public *by design* (a vote, a view counter, a newsletter signup) or
  should it be privileged? If the handler only reads, or delegates to a helper,
  open the helper. The finding sits at the `add_action` line; the write may be
  anywhere in the file.
- **`wpai-ajax-nonce-only`** — is there truly no `current_user_can()` anywhere in
  the handler, including a helper it calls? If the capability is checked in a
  helper, it is a false positive (Opengrep cannot see across functions).
- **`wpai-rest-permission-login-only`** — is the route genuinely public by
  design (a storefront, a public API)? If it changes state, it is a bug.
- **Taint rules (4–7)** — trace the value back to `$_GET/$_POST/$_REQUEST` and
  forward to the sink. Common sanitizers that neutralise them are already
  excluded; a custom wrapper they do not know about may still be safe.
- **`wpai-shell-exec`** — any hit is worth a look; note that a plugin which
  *blocks* these functions (a snippet engine) will include the names in a
  denylist array and be flagged — check it is a call, not a string list.
- **MCP rules (11–12)** — exposure does not equal exploitability. Verify that a
  lower-privileged user can actually run something (the zip-ai audit found the
  default server reachable by a Subscriber, but its abilities were not public).

### Known false-positive sources

| Pattern | Why it is usually safe |
|---|---|
| Raw SQL with `'$x'` and no `prepare()` on `$_REQUEST` | WordPress magic-quotes backslash-escapes the quote needed to break out — confirm before reporting |
| `absint` / `intval` / `(int)` before the sink | The value is an integer; taint rules already treat these as sanitizers |
| `wp_kses` / `esc_*` / `sanitize_*` | The value is sanitized; if a rule still fires, the sanitizer is applied to the wrong value or the wrong sink |
| `current_user_can()` in a helper | The authorization exists, just outside the matched function |
| Capability check with the **wrong** cap | A semantic gap no linter catches — read it |
| Public endpoint by design | Votes, view counters, login, signup |

---

## 4. Limitations

- **No join mode / no call graph.** Opengrep cannot follow a function call, so a
  handler that delegates its write or its authorization check to a helper is
  either missed (write) or falsely flagged (authorization). Rule 2 works around
  the first by matching the write anywhere in the file — at the cost of some
  precision. Cross-file flows need `--enable-interfile`, which is slow and noisy.
- **No semantic authorization model.** No rule can tell "is this the *right*
  capability for this action" — that is a code-reading question.
- **`array(...)` and `[...]` both matter.** WordPress callback arrays come in
  both spellings (`array( $this, 'method' )` and `[ $this, 'method' ]`), and both
  nonce shapes exist (`wp_verify_nonce(...)` bare and inside `if ( ! … )`). The
  rules cover both because missing either silently halves coverage — this was
  found the hard way (rules 1 and 2).
- **The ported `wp-ajax-hook-missing-auth`** in `wordpress-plugin-opengrep-rules/`
  still only matches the short `[...]` callback form; prefer the custom rules
  when auditing AJAX handlers.

---

## 5. Reference

The technique behind the AJAX/CSRF rules — and the reason they are written as
single-file search rules here — comes from Brandon Roldan's
["Automating CSRF Detection in WordPress Plugins with Semgrep"](https://noob3xploiter.medium.com/automating-csrf-detection-in-wordpress-plugins-with-semgrep-52ece2c212b7).
That article uses Semgrep **join mode + recursive join + a patched `!!` operator**
to detect "this handler does *not* reach a nonce check" across functions.
Opengrep offers none of those, so these rules approximate the same signal within
a single file, and the tests document exactly where that approximation is blind.
