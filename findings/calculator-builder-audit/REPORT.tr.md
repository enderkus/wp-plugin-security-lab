# Güvenlik Denetimi — Calculator Builder 1.6.3

**Eklenti:** [Calculator Builder – Create an Online Calculator](https://wordpress.org/plugins/calculator-builder/) (Wow-Company / CalcHub)
**Denetlenen sürüm:** 1.6.3 (Stable tag, 2025‑02‑03; wordpress.org'daki güncel sürüm)
**Karşılaştırılan sürüm:** 1.6.2 (CVE‑2025‑26760 yamasını doğrulamak için)
**Test tarihi:** 2026‑12‑10
**Ortam:** yerel Docker lab — WordPress 6.7‑php8.2, MariaDB 10.11 (`lab/docker-compose.yml`)
**Araçlar:** Opengrep 2.1.0 (`wordpress-plugin-opengrep-rules/` + `p/php`), manuel inceleme ve canlı HTTP doğrulaması.

> İngilizce sürüm: [REPORT.md](REPORT.md)

> ⚠️ Yalnızca izinli, etik test kapsamında, izole yerel laboratuvarda. Hiçbir canlı/üçüncü taraf sisteme dokunulmadı.

---

## Kısa Özet

| # | Bulgu | Sınıf / CWE | Gerekli yetki | 1.6.3'teki durum |
|---|---|---|---|---|
| 1 | **Test 1 (yamalı): Local File Inclusion (LFI)** — `tab` parametresi üzerinden `admin/page-main.php` içindeki `include_once()` | CWE‑98 (Include/Require dosya adı kontrolü) | Administrator (`manage_options`) | **1.6.3'te düzeltildi.** 1.6.2'de yeniden üretildi, 1.6.3'te engellendi. Yayınlanmış **CVE‑2025‑26760** (CVSS 7.5). |
| 2 | **Eksik Yetkilendirme** — `wp_ajax_calchub_hide_notice` AJAX aksiyonu | CWE‑862 | Kimliği doğrulanmış herhangi bir kullanıcı (örn. Subscriber) | **Hâlâ var.** Subscriber hesabıyla doğrulandı. |
| 3 | **CSRF** — hesaplayıcı toplu silme işleminde nonce kontrolü yok | CWE‑352 | Administrator (CSRF ile zorlanır) | **Hâlâ var.** Doğrulandı. |
| 4 | Sömürülemez: `tag`/`calculators_tags` filtresinde ham SQL (`'$x'`) | CWE‑89 | Administrator | Tarayıcı bulgusu; pratikte WordPress magic‑quotes (`wp_unslash()` yok) sayesinde etkisiz. Yine de `$wpdb->prepare()` kullanılmalı. |
| 5 | Sömürülemez: tüm `index.php` stub'larında `wp-missing-direct-access-check` | — | — | Yanlış pozitif (false positive). |

**Sonuç:** İndirdiğiniz güncel sürüm (**1.6.3**) bilinen yüksek önem dereceli Local File Inclusion açığını **zaten yamalıyor**. Yeni, yüksek etkili bir açık bulunamadı; geriye iki düşük önemli sertleştirme konusu kaldı (kozmetik bir AJAX aksiyonunda eksik yetkilendirme ve toplu silmede CSRF).

---

## 1. (Yamalı) Local File Inclusion — CVE‑2025‑26760

### Kök neden

`admin/page-main.php` eklentisi ham `tab` parametresini include yolunu oluşturmak için kullanıyordu:

```php
// 1.6.2
$current_tab = ( isset( $_REQUEST["tab"] ) ) ? sanitize_text_field( $_REQUEST["tab"] ) : 'list';
...
$current_tab = array_key_exists( $current_tab, $tabs ) ? 'page-' . $current_tab : $current_tab; // HAM girdiye düşer
$file        = apply_filters( CALCHUB_PLUGIN_SLUG . '_menu_file', $current_tab );
include_once( $file . '.php' );   // keyfi yol → LFI
```

`tab` bilinen anahtarlardan biriyse (`list`, `settings`, `tools`, `support`, `extensions`) sorun yok; **değilse** `$current_tab` saldırganın verdiği dizge olarak kalır, sonuna `.php` eklenir ve `include_once()`'a verilir. `sanitize_text_field()` yol geçişini (`/`, `..`) temizlemez; dolayısıyla isteğin bağlamında keyfi bir yerel **`.php`** dosyası çalıştırılabilir.

### 1.6.3'teki düzeltme

```diff
-$current_tab = ( isset( $_REQUEST["tab"] ) ) ? sanitize_text_field( $_REQUEST["tab"] ) : 'list';
-
 $tabs_arr = array( 'list'=>..., 'settings'=>..., 'tools'=>..., 'support'=>..., 'extensions'=>... );
+$current_tab = 'list';
 $tabs = apply_filters( 'calchub_tab_menu', $tabs_arr );
+if ( isset( $_REQUEST["tab"] ) ) {
+    $tab = sanitize_text_field( wp_unslash( $_REQUEST["tab"] ) );
+    if ( array_key_exists( $tab, $tabs ) ) {   // beyaz liste (allow-list)
+        $current_tab = $tab;
+    }
+}
...
-		$current_tab = array_key_exists( $current_tab, $tabs ) ? 'page-' . $current_tab : $current_tab;
+		$current_tab = array_key_exists( $current_tab, $tabs ) ? 'page-' . esc_attr( $current_tab ) : 'list';
```

Artık `tab`, sekme anahtarlarının beyaz listesine karşı doğrulanıyor; include yolu yalnızca `page-<bilinen-sekme>.php` olabilir.

### Doğrulama (yerel lab)

Web container'ı içinde işaret (marker) dosyası oluşturuldu: `/tmp/cb_lfi_marker.php` → `<?php echo "CB-LFI-MARKER-INCLUDED"; ?>`.

```
## 1.6.2  (zafiyetli)
GET /wp-admin/admin.php?page=calchub&tab=/tmp/cb_lfi_marker   (Administrator)
→ CB-LFI-MARKER-INCLUDED          # keyfi dosya include edildi

## 1.6.3  (yamalı)
GET /wp-admin/admin.php?page=calchub&tab=/tmp/cb_lfi_marker   (Administrator)
→ (marker yok; liste sekmesine düşüyor)

## Yetki kontrolü (1.6.2)
subscriber (low1) → HTTP 403 "Sorry, you are not allowed to access this page."
editor1          → HTTP 403
```

Yani bu eklentide LFI en az `manage_options` yetkisi (Administrator) gerektiriyor — anonim veya düşük yetkili kullanıcılarla **erişilemez**. Buna rağmen önemli çünkü bir Administrator hazırlanmış bir bağlantıya tıklamaya kandırılabilir (Patchstack “User Interaction Required” olarak işaretlemiş) ve `allow_url_include=On` iken aynı sink Remote File Inclusion'a (RCE) dönüşür.

**Referans:** CVE‑2025‑26760 · 1.6.3'te düzeltildi. Bildiren: Dimas Maulana; Patchstack üzerinden açıklandı (14 Şub 2025); CNA açıklaması bunu “PHP Remote File Inclusion” olarak etiketliyor.

Dosyalar:
- zafiyetli `admin/page-main.php` (1.6.2) — sha256 `259e48737220c7011e99d3d7b98d1cf91bcc6361a2ceb6d2efc248fcc85e01a7`
- yamalı `admin/page-main.php` (1.6.3) — sha256 `0c3c9b67c4e729d74ece97505cdd5c47408411eef6a034a19955e4b5000823a8`

---

## 2. Eksik Yetkilendirme — AJAX `calchub_hide_notice` (hâlâ var)

`inc/class-calchub-notices.php`:

```php
add_action( 'wp_ajax_calchub_hide_notice', [ $this, 'deactivate_notice' ] );   // nopriv yok → giriş yapmış her kullanıcı
...
public function deactivate_notice() {
    update_option( 'calchub_notice_status', 'read' );   // current_user_can() YOK, check_ajax_referer() YOK
    return [ 'status' => 'OK' ];
}
```

İşleyici hiçbir yetki veya nonce kontrolü olmadan `update_option()` çalıştırıyor. `wp_ajax_` (kimliği doğrulanmış) olarak kayıtlı, `wp_ajax_nopriv_` değil; bu yüzden **giriş yapmış her kullanıcı — Subscriber dahi — çağırabilir** ve nonce olmadığından aynı zamanda CSRF'ye açıktır.

**Etki:** çok düşük — tek etkisi eklentinin kendi tanıtım bildirimi opsiyonunu `'read'` yapmak. Bütünlük açısından yetkilendirme hatası (CWE‑862) olarak raporlanmıştır.

**Doğrulama:** `findings/calculator-builder-audit/verify-ajax-missing-auth.sh`

```
## ÖNCE
  wp option get calchub_notice_status   → (yok)
## Subscriber 'low1' ile istek (nonce yok)
  POST /wp-admin/admin-ajax.php  data: action=calchub_hide_notice
  → HTTP 200, gövde "0"
## SONRA
  wp option get calchub_notice_status   → read
```

---

## 3. CSRF — hesaplayıcı toplu silmede nonce yok (hâlâ var)

`inc/class-calchub-list-table.php`:

```php
public function process_bulk_action(): void {
    $ids    = isset( $_POST['ID'] ) ? ( map_deep( $_POST['ID'], 'absint' ) ) : false;
    $action = $this->current_action();
    ...
    foreach ( $ids as $id ) {
        if ( 'delete-items' === $this->current_action() ) {
            $wpdb->delete( $table, [ 'id' => $id ] );   // nonce yok, işlem başına yetki yok
        }
    }
}
```

`process_bulk_action()` liste tablosu yapıcısından (hesaplayıcı yönetim ekranı `admin/page-list.php`) çağrılır. `$_POST['ID']` içindeki satırları **nonce doğrulamadan** siler. WordPress'in kendi liste tabloları `check_admin_referer()` / `wp_verify_nonce()` çağırır; burada yok. Bu nedenle giriş yapmış bir Administrator, siteler arası (cross‑site) bir POST ile kandırılırsa keyfi hesaplayıcı satırları silinebilir.

**Etki:** düşük–orta — veri kaybı / sitenin hesaplayıcılarının hizmet dışı kalması (CSRF ile). Kurbanın Administrator olması ve saldırgan sayfasına yönlendirilmesi gerekir.

**Doğrulama:** `findings/calculator-builder-audit/verify-csrf-bulk-delete.sh`

```
## ÖNCE
  wp_calculator_builder: id=2 CSRF-A, id=3 CSRF-B
## admin olarak, cross-site tarzı POST, nonce YOK
  POST /wp-admin/admin.php?page=calchub   data: action=delete-items&ID[]=2
  → HTTP 200
## SONRA
  wp_calculator_builder: id=3 CSRF-B      # CSRF-A nonce'suz istekle silindi
```

> Not: `admin/class-list-table.php` içindeki eski `Wow_List_Table` sınıfı da aynı nonce'suz `process_bulk_action()` mantığına sahip, ancak hiçbir yerde örneklenmiyor (ölü kod).

---

## 4. Sömürülemez olan tarayıcı bulguları (analiz edildi)

| Tarayıcı kuralı | Konum | Karar |
|---|---|---|
| `tainted-sql-string` (p/php) | `inc/class-calchub-export-import.php:127`, `inc/class-calchub-list-table.php:273,278` (`"... WHERE tag='$x' ..."`) | Ham interpolasyon, **ancak** değer `wp_unslash()` yapılmadan `$_REQUEST`'ten geliyor; WordPress magic‑quotes çıkış için gereken tırnağı ters bölü ile kaçışlıyor. Stock WP'de sömürülemez; yine de `$wpdb->prepare()` ile düzeltilmeli. |
| `tainted-sql-string` | `inc/class-calchub-db.php:169`, `admin/settings/database.php:25,38` | `$id = absint( $_REQUEST['id'] )` → tamsayı, güvenli. |
| `wp-open-redirect-audit` | `inc/class-calchub-export-import.php:159` | `header('Content-Disposition: ...' . $file_name)`, yönlendirme değil; JSON dışa aktarma dosya adı. Open redirect yok. |
| `wp-ajax-hook-missing-auth` | `admin/class-admin.php:87` (`admin_menu`), `calculator-builder.php:178` (`admin_init`), `inc/class-calchub-settings.php:49` (`admin_init`) | AJAX callback değil → yanlış pozitif. |
| `wp-ajax-hook-missing-auth` | `inc/class-calchub-notices.php:50` | **Gerçek pozitif** → bulgu #2. |
| `wp-missing-direct-access-check` | 17 adet `index.php` stub'ı | `<?php // Silence is golden` — sızdırılacak bir şey yok. Yanlış pozitif. |
| `echoed-request`, `tainted-filename` (p/php) | `inc/class-calchub-export-import.php:162`, `inc/class-calchub-list-table.php:396/401`, `inc/page-settings.php:29` | JSON çıktısı / WP kaçış fonksiyonları / beyaz liste ile doğrulanan anahtar. Yanlış pozitif. |

---

## 5. Diğer kontroller (özet)

- Yazma yollarında yetki + nonce doğru uygulanıyor (`wp_ajax_calchub_save_calc`, `admin_init` silme, içe/dışa aktarma).
- Hesaplayıcı `form` HTML'i kayıt anında `wp_kses()` beyaz listesiyle temizleniyor; `on*` niteliklerine izin verilmiyor. Satır içi JS `formula` yalnızca `manage_options` kullanıcıları tarafından ayarlanabiliyor.
- `unserialize()`/`maybe_unserialize()` yalnızca eklentinin kendi veritabanı `param` sütununda; bu sütun temizlenmiş girdiden yazılıyor.

---

## 6. Düzeltme önerileri

1. **`calchub_hide_notice`** — yetki kontrolü ve nonce ekleyin:
   ```php
   public function deactivate_notice() {
       check_ajax_referer( 'calchub_action', 'nonce' );
       if ( ! current_user_can( 'manage_options' ) ) { wp_send_json_error(); }
       update_option( 'calchub_notice_status', 'read' );
       wp_send_json_success();
   }
   ```
2. **Toplu silme** — silmeden önce nonce doğrulayın (örn. `check_admin_referer( 'calchub_action' )` veya `wp_verify_nonce( $_REQUEST['_wpnonce'], 'bulk-' . $this->_args['plural'] )`) ve yetki kontrolü ekleyin.
3. **SQL** — `tag`/`calculators_tags` filtrelerini `$wpdb->prepare()` içine alın (savunma katmanı; bugün WP magic‑quotes maskeliyor).
4. LFI sink'i 1.6.3'te zaten düzeltildi — beyaz liste yaklaşımını koruyun.

## 7. Açıklama (disclosure)

- LFI (CVE‑2025‑26760) **zaten kamuya açık ve yamalı**; yeni bir bildirim gerekmez.
- #2 ve #3 bulguları **yeni** düşük önemli sertleştirme konularıdır. Yayınlamak isterseniz satıcıyı (Wow‑Company / CalcHub) ve WordPress Eklenti Güvenlik Ekibi'ni (`plugins@wordpress.org`) bilgilendirip yama için süre tanıyın.

---

## Ek: Dosyalar

| Dosya | Açıklama |
|---|---|
| `REPORT.md` / `REPORT.tr.md` | Bu rapor (EN / TR) |
| `verification-transcript.txt` | Ham önce/sonra çıktıları |
| `verify-lfi.sh` | CVE‑2025‑26760'ı 1.6.2'de yeniden üretir (1.6.3'te engellenir) |
| `verify-ajax-missing-auth.sh` | Subscriber ile erişilebilen AJAX aksiyonunu yeniden üretir |
| `verify-csrf-bulk-delete.sh` | Nonce'suz toplu silmeyi yeniden üretir |
| `../../scan-results/calculator-builder.sarif` | Opengrep SARIF (WordPress kural seti) |
| `../../scan-results/calculator-builder.json` | Opengrep JSON (WordPress kural seti) |
| `../../scan-results/calculator-builder-php.json` | Opengrep JSON (`p/php` kural seti) |
