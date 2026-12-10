# WordPress Plugin Security Lab

A small, reproducible lab for auditing WordPress plugins with [Opengrep](https://github.com/opengrep/opengrep), plus the findings from the audits done so far.

> 🇹🇷 Türkçe: [README.tr.md](README.tr.md)

> ⚠️ **For authorized, ethical security testing and education only.** Everything here was produced in an isolated local Docker lab. Do not run the PoCs against systems you do not own or are not explicitly authorized to test.

---

## What's inside

| Path | Description |
|---|---|
| [`wordpress-plugin-opengrep-rules/`](wordpress-plugin-opengrep-rules/) | WordPress-specific security rules, **ported to Opengrep** from [muhanLuo/wordpress-plugin-semgrep-rules](https://github.com/muhanLuo/wordpress-plugin-semgrep-rules) (MIT). |
| [`custom-rules/`](custom-rules/) | **Rules written for this project**, aimed at the bug classes modern AI / agent / MCP plugins get hit on: weak REST/ability permissions, MCP exposure, nonce-without-capability, SSRF, LFI, arbitrary file write, object injection, shell execution. Not part of the ported upstream set. |
| [`lab/`](lab/) | `docker-compose.yml` for a throwaway WordPress + MariaDB test site. |
| [`scan-results/`](scan-results/) | Raw Opengrep output (SARIF + JSON) for the plugins audited. |
| [`findings/`](findings/) | Verified vulnerability reports with proof-of-concept. |

## Audited plugins

| Plugin | Version | Result |
|---|---|---|
| [ZIP AI](https://wordpress.org/plugins/zip-ai/) | 0.0.26 | No exploitable flaw in the plugin's **own** code (snippet engine gated on `edit_plugins`, MCP ingress on `manage_options`, abilities/routes/media/SSRF hardened). **Low–medium hardening:** the vendored `mcp-adapter` enables a default MCP server reachable by any logged-in user (`read` floor). See [findings/zip-ai-audit](findings/zip-ai-audit/REPORT.md) and the [custom rules](custom-rules/). |
| [Animated Live Wall](https://wordpress.org/plugins/animated-live-wall/) | 1.2.8 | **Broken Access Control / IDOR** — an Editor can change the title of any post by ID. See [findings/animated-live-wall-idor](findings/animated-live-wall-idor/REPORT.md). |
| [Calculator Builder](https://wordpress.org/plugins/calculator-builder/) | 1.6.3 | **No new high-impact flaw.** The known **Local File Inclusion (CVE-2025-26760)** affecting ≤ 1.6.2 is **already patched in 1.6.3** (reproduced on 1.6.2, blocked on 1.6.3; requires Administrator). Remaining low-severity issues: missing authorization on the `calchub_hide_notice` AJAX action (reachable by a Subscriber) and CSRF on bulk delete. See [findings/calculator-builder-audit](findings/calculator-builder-audit/REPORT.md). |
| [Lord of the Files (blob-mimes)](https://wordpress.org/plugins/blob-mimes/) | 1.5.0 | **SVG sanitizer bypass → Stored XSS.** The SVG sanitizer blocks 26/27 classic vectors, but `javascript:` split by a TAB/LF inside a SMIL `<set>`/`<animate>` href survives its weak non-IRI scheme check. End-to-end execution confirmed in Chrome (click-triggered). Requires a site that allows SVG uploads + an upload-capable user. See [findings/blob-mimes-svg-sanitizer-bypass](findings/blob-mimes-svg-sanitizer-bypass/REPORT.md). |

---

## The Opengrep ruleset

The original ruleset was written for Semgrep. This repo contains an Opengrep-compatible port. Key changes:

- **`wp-ajax-hook-missing-auth`** — Opengrep has no `mode: join`, so the two join sub-rules were merged into one search-mode rule (match the callback, then confirm via `pattern-regex` + `metavariable-pattern` + `metavariable-comparison` that the same file registers that callback on a sensitive hook).
- **if/else matching** — in Opengrep `if (...) { ... }` does not match an `if` that has an `else` branch (Semgrep does), so explicit `if/else` variants were added to avoid false positives.
- **Taint options** — comments point to Opengrep's `taint_intrafile` (same as `--taint-intrafile`) and `interfile` (needs `--enable-interfile`).

All 6 rules pass `opengrep validate .` and `opengrep test .`.

### Usage

```sh
opengrep scan \
  --config "p/php" \
  --config ./wordpress-plugin-opengrep-rules/ \
  --timeout 60 --dataflow-traces \
  --sarif --output scan.sarif \
  ./path-to-plugin/
```

Opengrep sends no telemetry and needs no login, so Semgrep's `--metrics=off` / `semgrep login` are not needed.

---

## Reproducing the lab

The vendor plugin sources and Docker volumes are intentionally **not** committed (see `.gitignore`). To rebuild:

```sh
# 1. Start a throwaway WordPress site
cd lab && docker compose up -d

# 2. Install WordPress + the plugin under test (see findings/ for exact steps)
#    e.g. download the plugin:
curl -sSL -o alw.zip https://downloads.wordpress.org/plugin/animated-live-wall.1.2.8.zip

# 3. Scan it with Opengrep (see "Usage" above)
```

Exact setup and PoC steps are documented per finding under [`findings/`](findings/).

---

## Status

Active / work in progress — more plugins will be added. This is a research scratchpad, not a finished product.

## Responsible disclosure

The Animated Live Wall finding has not (yet) been coordinated with the vendor. If you act on it, please notify **A WP Life** and the **WordPress Plugin Security Team** (`plugins@wordpress.org`) and allow time for a patch.

## License & attribution

- `wordpress-plugin-opengrep-rules/` is a derivative of [muhanLuo/wordpress-plugin-semgrep-rules](https://github.com/muhanLuo/wordpress-plugin-semgrep-rules), © 2025 Muhan Luo, MIT — its `LICENSE` is preserved in that directory.
- Everything else in this repo is provided as-is for research and educational purposes.
