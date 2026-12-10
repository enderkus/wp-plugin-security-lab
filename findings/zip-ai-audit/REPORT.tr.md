# Güvenlik Denetimi — ZIP AI 0.0.26 (bug bounty odaklı)

**Eklenti:** [ZIP AI – AI Website Builder & AI Agent](https://wordpress.org/plugins/zip-ai/) (Brainstorm Force)
**Denetlenen sürüm:** 0.0.26 (güncel; 2026‑12‑10 yayınlandı)
**Test tarihi:** 2026‑12‑10
**Ortamlar:**
- Statik: Opengrep 2.1.0 — `wordpress-plugin-opengrep-rules/` + `custom-rules/` + `p/php`, `--taint-intrafile`
- Dinamik: WordPress **7.2** + MariaDB (`docker-test/zipai/docker-compose.yml`) — çünkü Abilities API (`wp_register_ability`) yalnız yeni WP'de var; ana lab'daki WP 6.7'de yok.

> İngilizce sürüm: [REPORT.md](REPORT.md)

> ⚠️ Yalnızca izinli, etik test kapsamında, izole yerel laboratuvarda. Hiçbir canlı/üçüncü taraf sisteme dokunulmadı.

---

## Kısa Özet

| # | Bulgu | Sınıf / CWE | Gerekli yetki | Önem |
|---|---|---|---|---|
| 1 | **Paketlenmiş `mcp-adapter` varsayılan MCP sunucusu tüm giriş yapmış kullanıcılara açık** (`POST /wp-json/mcp/mcp-adapter-default-server`, transport tabanı `read`). Bir Subscriber `mcp-adapter/execute-ability` çağırabiliyor; bu da `mcp.public => true` olan her ability'i çalıştırır. | CWE‑284 / CWE‑862 | Subscriber+ | **Düşük–Orta** (saldırı yüzeyi; zip-ai'nin kendi ability'leri korumalı) |
| 2 | ZIP AI'nin **kendi** kodunda yeni istismar edilebilir zafiyet yok (snippet motoru, MCP girişi, ability'ler, REST, medya, SSRF/import) | — | — | Bilgilendirme |

**Özet sonuç:** zip-ai'nin kendi saldırı yüzeyi çok sıkı kurulmuş — ancak WordPress'in **mcp-adapter** kütüphanesini paketleyip otomatik etkinleştirerek, tabanı **giriş yapmış oturum** (`read`) olan site geneli bir MCP endpoint'i açıyor. Güven sınırının `manage_options`'un altına indiği tek yer burası.

---

## 1. Bulgu — paketlenmiş MCP varsayılan sunucusu `read` ile erişilebilir

### Kök neden

`loader.php`, paketlenmiş `lib/mcp-adapter/mcp-adapter.php` dosyasını yüklüyor; bu da `WP\MCP\Plugin::instance()` → `McpAdapter::instance()` çalıştırıyor. `init`'te adaptör, bir filtre kapatmadıkça **varsayılan bir sunucu** kuruyor:

```php
// lib/mcp-adapter/includes/Core/McpAdapter.php:114
if ( ! apply_filters( 'mcp_adapter_create_default_server', true ) ) { return; }
```

ZIP AI `mcp_adapter_create_default_server = false` filtresini **kaydetmiyor**. Varsayılan sunucu şu şekilde kurulur:

- namespace/route: `mcp` / `mcp-adapter-default-server`
- araçlar: `mcp-adapter-discover-abilities`, `mcp-adapter-get-ability-info`, `mcp-adapter-execute-ability`
- transport izni: **özel callback yok** → taban `HttpTransport::check_permission()` varsayılanı:

```php
// lib/mcp-adapter/includes/Transport/HttpTransport.php:119
$user_capability = apply_filters( 'mcp_adapter_default_transport_permission_user_capability', 'read', $context );
return current_user_can( $user_capability );   // 'read' == giriş yapmış her kullanıcı
```

`mcp-adapter/execute-ability` ise `mcp.public => true` meta'sına sahip her ability'i (o ability'nin kendi `permission_callback`'ine tabi olarak) çalıştırır:

```php
// lib/mcp-adapter/includes/Abilities/ExecuteAbilityAbility.php:163-199
self::validate_user_access();                    // is_user_logged_in() + current_user_can('read')
self::check_ability_mcp_exposure($ability_name); // meta.mcp.public === true gerekir
$ability->check_permissions($parameters);        // hedef ability'nin kendi callback'i
```

### ZIP AI'nin kendisi neden doğrudan istismar edilemiyor

ZIP AI, kaydettiği her ability'den `mcp` ve `show_in_rest` meta anahtarlarını **kasten siliyor**; yani kendi ability'leri `mcp.public` değil:

```php
// inc/abilities/ability-loader.php:168-180
/*
 * Both keys route around REST_API::check_permission(): `show_in_rest`
 * makes the ability EXECUTABLE ... `mcp.public` exposes it on
 * the bundled adapter's default server, whose floor is `read`.
 */
unset( $meta['show_in_rest'], $meta['mcp'] );
```

Canlı doğrulama: bir Subscriber adaptör sunucusuna erişip `execute-ability` çağırdı, ama:
- `mcp-adapter-discover-abilities` → `{"abilities":[]}` (sitede public ability yok)
- `execute-ability` (`ability_name = zipai/get-site-context`) → `"Ability "zipai/get-site-context" is not exposed via MCP (mcp.public!=true)"`

Ve ZIP AI'nin kendi REST yüzeyi Subscriber'ı doğru şekilde 403 ile reddediyor:

```
sub POST /zip-ai/v1/mcp          -> 403
sub GET  /zip-ai/v1/snippets     -> 403  "You do not have permission to manage snippets."
sub POST /zip-ai/v1/browser-token-> 403
sub POST /zip-ai/v1/site-scan    -> 403
```

### Kalan risk (neden yine de önemli)

Endpoint **site geneli**, ZIP AI'ye özel değil. ZIP AI etkinken, `meta.mcp.public => true` ve zayıf `permission_callback` (`__return_true`, `is_user_logged_in` veya Subscriber'ın sahip olduğu bir cap) ile ability kaydeden **başka bir eklenti**, her giriş yapmış kullanıcı tarafından **çalıştırılabilir** hale gelir. Yüzeyi açan şey kütüphane; gönderen ZIP AI. Bu meşru bir sertleştirme bulgusudur (ve böyle bir eklenti olan bir sitede doğrudan yetki yükseltmeye dönüştüğü için avcı için değerlidir).

### Yeniden üretim

`findings/zip-ai-audit/verify-mcp-default-server.sh` ve `verification-transcript.txt` dosyalarına bakın.

```
## WP 7.2, zip-ai 0.0.26 aktif, saldırgan = Subscriber 'sub1' (Application Password)
POST /index.php?rest_route=/mcp/mcp-adapter-default-server
     {"jsonrpc":"2.0","id":1,"method":"initialize","params":{}}
-> HTTP 200 + Mcp-Session-Id başlığı                     # subscriber kabul edildi
tools/list      -> ["mcp-adapter-discover-abilities",
                    "mcp-adapter-get-ability-info",
                    "mcp-adapter-execute-ability"]
discover-abilities -> {"abilities":[]}                    # burada public bir şey yok
execute-ability(zipai/get-site-context)
                 -> "not exposed via MCP (mcp.public!=true)" # zip-ai savunması tutuyor
```

### Düzeltme (ZIP AI için)

Şunlardan birini seçin:

1. Kütüphanenin varsayılan sunucusunu açıkça kapatın:
   ```php
   add_filter( 'mcp_adapter_create_default_server', '__return_false' );
   ```
   (ZIP AI zaten `/zip-ai/v1/mcp` adresinde `manage_options` zorlayan kendi MCP girişini sunuyor; adaptör varsayılan sunucusu gereksiz.)
2. Ya da tabanı yükseltin:
   ```php
   add_filter( 'mcp_adapter_default_transport_permission_user_capability', fn() => 'manage_options' );
   ```
3. Ya da hangi ability'lerin `mcp.public` olacağını allow-list'e alın (kütüphane tabanı, açılan her ability'nin `permission_callback`'i kadar güçlüdür).

---

## 2. ZIP AI'nin kendi yüzeylerinin kod incelemesi (hiçbiri zafiyetli değil)

| Yüzey | İncelenen | Sonuç |
|---|---|---|
| **Code Snippet motoru** (tasarım gereği RCE) | REST (`snippet-rest-api.php`) + ability (`manage-code-snippet.php`) | create/update/enable/import/restore, `Snippet_Store::manage_capability()` = **`edit_plugins`** (dosya düzenleyici sınırı) ile korunuyor; hem REST `check_write_permission()` hem ability `execute()` içinde. Read/disable/delete bilerek `manage_options`'ta. Rastgele dizin adları, deny dosyaları, ABSPATH sarmalayıcı, sha256 bütünlük, `validate_slug`, blocklist, lint. |
| **MCP girişi** `/zip-ai/v1/mcp` | `rest-api.php::check_permission` | `manage_options` gerektirir; kimlik gerçek bir Application Password'dan gelir (App Password sahibi çözülüp `wp_set_current_user()` yapılır). Ability başına cap ikinci tabandır. |
| **Ability'ler** | `abstract-ability.php`, tüm `capability=` değerleri | Varsayılan cap `manage_options` (fail-closed); düşük capler yalnızca *açılmayan* ability'lerde (`execute-rest-request` = `edit_posts`, `mcp`/rest'ten arındırılmış). |
| **REST route'ları** | `connection`, `browser-token`, `plugin-update`, snippets | `manage_options` / `update_plugins`; hesap relay'i site token'ını PHP'de tutar. |
| **Medya yükleme** | `zip_ai_upload_media` + `media-service.php` | `upload_files` + nonce; MIME allow-list **ve** `wp_get_image_mime()` bayt sniff; 5 MB cap. |
| **Uzak görsel içe aktarma** | `import-media.php` | yalnız https, literal-IP private-range blok, `wp_safe_remote_get`, streaming 25 MB cap, görsel bayt sniff. |
| **OAuth callback** | `ajax-handlers.php::verify_authorization` | `manage_options` + kullanıcıya özel transient state (CSRF) + sunucu tarafı token doğrulama; token şifreli saklanır. |
| **Snippet executor** | `snippet-executor.php` | Yol containment + dosya başına sha256 + try/catch + fatal'da otomatik kapatma; `include $filepath` yalnız bunlar geçince. |

### Tarayıcı sonuçları (neden önemsiz)

Birleşik tarama (wp kuralları + özel + p/php, `--taint-intrafile`) → **258 bulgu**:

- `wp-missing-direct-access-check` × **251** — neredeyse her dosyada (paketlenmiş kütüphaneler dahil) tetikleniyor; ihtiyacı olan kendi dosyaları `defined('ABSPATH')` çağırıyor. Yanlış pozitif.
- `wp-ajax-hook-missing-auth` × **4** — okundu: hepsi ya `zip_ai_iframe` nonce **ve** `manage_options` doğruluyor, ya da AJAX olmayan hook. Yanlış pozitif.
- `wp-open-redirect-audit` × **1** — dahili `admin_url()`'a `wp_safe_redirect()`. Yanlış pozitif.
- `wpai-mcp-default-transport-read` × **2** — §1'deki bulgu (`McpAdapter.php:114`, `HttpTransport.php:119`).

Artefaktlar: `scan-results/zip-ai.json`, `scan-results/zip-ai.sarif`, `scan-results/zip-ai-custom.json`.

---

## 3. `--taint-intrafile` avantaj sağlar mı? (ölçülmüş)

**Evet — bu hedefin ürettiği hata sınıfı için.** Opengrep'in *dosya-içi fonksiyonlar arası* taint analizini açar: bir istek işleyicideki source, aynı dosyada tanımlı bir helper içindeki sink'e ulaşabilir. Varsayılan taint (intra-procedural) tam da bu ayrımı kaçırır.

Gösterim (`findings/zip-ai-audit/taint-intrafile-demo.sh`, kural `wp-reflected-xss`):

```php
// bir fonksiyonda source, başka birinde sink — aynı dosya
function zipai_render_value( $value ) { echo ( $value ); }      // sink
function zipai_handle_request() { zipai_render_value( $_GET['q'] ); } // source
```

| Çalıştırma | Sonuç |
|---|---|
| `opengrep scan --config .../wp-reflected-xss.yml intrafile.php` | **bulgu yok** |
| `opengrep scan --taint-intrafile --config .../wp-reflected-xss.yml intrafile.php` | **1 bulgu** (`echo` sink'inde) |

Ancak **tam token** üzerinde zip-ai'de hiçbir şey değişmedi:

| Konfigürasyon | Bulgu |
|---|---|
| wp kuralları, varsayılan | 256 |
| wp kuralları, `--taint-intrafile` | 256 (0 eklendi, 0 silindi) |

Sebep: zip-ai'nin kendi source/sink'leri ya aynı fonksiyonda ya da sanitizer arkasında, ve istek işleyicileri **başka dosyalardaki** fonksiyonlara delege ediyor (bu `--enable-interfile` gerektirir; çok daha ağır bir mod). Yani bayrak AI/agent eklentileri için uygun maliyetli bir kapsam artışı; gümüş kurşun değil. Dosyalar arası akışlar için `--enable-interfile` ile birleştirin (runtime/gürültü maliyetini göze alarak).

---

## 4. Bu hedef için yazılan özel kurallar

`custom-rules/` — 11 kural (hepsi `opengrep validate` + `opengrep test` geçiyor):

`wpai-rest-permission-login-only`, `wpai-register-ability-weak-permission`, `wpai-mcp-public-ability`, `wpai-ajax-nonce-only` ("nonce var ama cap yok" sınıfı; kardeş bir eklentideki CVE‑2026‑7753'e bkz.), `wpai-unserialize-user-input`, `wpai-ssrf-remote-request`, `wpai-arbitrary-file-write`, `wpai-lfi-include-request`, `wpai-shell-exec`, `wpai-dynamic-call-user-input`, `wpai-mcp-default-transport-read`.

Gerçek kod üzerinde kural motoru doğrulaması:

- `wpai-lfi-include-request`, **Calculator Builder 1.6.2**'nin CVE‑2025‑26760 include sink'inde tetikleniyor (`admin/page-main.php`), 1.6.3'ün artık beyaz listelenmiş sink'inde de (beklenen — triyaj gerektiren bir denetim kuralı).
- `wpai-mcp-default-transport-read`, ZIP AI'nin paketlenmiş adaptöründe tetikleniyor (§1).

---

## 5. Sorumlu açıklama

§1 bulgusu, paketlenmiş bir kütüphanede (WordPress'in kendi `mcp-adapter`) bir **sertleştirme / saldırı yüzeyi** konusudur. Bildirmek isterseniz muhatap Brainstorm Force (ZIP AI) ve/veya WordPress MCP Adapter bakımcılarıdır; eklentinin Patchstack VDP'si üzerinden:
`https://patchstack.com/database/vdp/061cc4b0-f0cf-4088-8556-e84ba3872c4e`.
§1 için bir CVE gerekmez; "paketlenen kütüphane `read` tabanlı bir MCP endpoint'i etkinleştiriyor" olarak çerçeveleyin. Başka bir konu açıklama gerektirmez.

---

## Ek: Dosyalar

| Dosya | Açıklama |
|---|---|
| `REPORT.md` / `REPORT.tr.md` | Bu rapor |
| `verification-transcript.txt` | Ham önce/sonra çıktıları (WP 7.2, subscriber = MCP erişimi) |
| `verify-mcp-default-server.sh` | §1'i yeniden üretir |
| `taint-intrafile-demo.sh` | `--taint-intrafile` gösterimini yeniden üretir (§3) |
| `../../custom-rules/` | Yeni 11 kural |
| `../../scan-results/zip-ai.json`, `zip-ai.sarif`, `zip-ai-custom.json` | Tarama artefaktları |
