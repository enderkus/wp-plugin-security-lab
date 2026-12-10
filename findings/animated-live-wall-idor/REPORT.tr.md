# Zafiyet Raporu — Animated Live Wall 1.2.8

**Broken Access Control / IDOR: Yetkisiz yazı başlığı değiştirme (`save_post` işleyicisinde eksik yetki kontrolü)**

---

## Özet

| Alan | Değer |
|---|---|
| Eklenti | Animated Live Wall (A WP Life) |
| Etkilenen sürüm | 1.2.8 (ve muhtemelen önceki sürümler) |
| Zafiyet tipi | Broken Access Control — Insecure Direct Object Reference (IDOR) / Missing Authorization |
| CWE | CWE-862 (Missing Authorization), CWE-639 (Authorization Bypass Through User-Controlled Key) |
| OWASP | A01:2021 – Broken Access Control |
| Gerekli yetki | Kimliği doğrulanmış **Editor** (veya galeri CPT'sini düzenleyebilen herhangi bir rol) |
| Etki | Saldırganın normalde düzenleyemeyeceği **herhangi bir yazının / CPT kaydının başlığını** (numerik ID ile) değiştirebilmesi |
| Önem | **Düşük–Orta** (yüksek yetki gerektirir; yalnızca `post_title` alanı etkilenir) |
| Doğrulama | Yerel Docker — WordPress 6.7.2, eklenti 1.2.8 üzerinde PoC ile doğrulandı |
| Test tarihi | 2026-12-10 |

> Bu rapor, izinli ve etik bir güvenlik testi kapsamında, yalnızca yerel bir laboratuvar ortamında hazırlanmıştır. Herhangi bir canlı/üçüncü taraf sisteme müdahale edilmemiştir.

---

## 1. Teknik Kök Neden

Zafiyetli kod `animated-live-wall.php` içindeki `_alw_save_settings()` fonksiyonundadır. Bu fonksiyon `save_post` kancasına bağlıdır:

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

        if ( ! current_user_can( 'edit_post', $post_id ) ) {   // (A) yalnızca GALERİ için kontrol
            return;
        }
        ...
        $image_ids_val = isset( $_POST['image-ids'] ) ? (array) $_POST['image-ids'] : array();
        $image_ids_val = array_map( 'absint', $image_ids_val );   // (B) ID'ler kullanıcıdan geliyor
        ...
        foreach ( $image_ids_val as $image_id ) {
            $image_ids[]    = sanitize_text_field( $_POST['image-ids'][ $i ] );
            $image_titles[] = sanitize_text_field( $_POST['image-title'][ $i ] );
            ...
            $single_image_update = array(
                'ID'         => $image_id,                 // (C) saldırgan kontrolünde
                'post_title' => $image_titles[ $i ],       // (C) saldırgan kontrolünde
            );
            wp_update_post( $single_image_update );        // (D) yetki kontrolü YOK
            $i++;
        }
        ...
    }
}
```

Sorunun özü:

1. **(A)** `current_user_can( 'edit_post', $post_id )` kontrolü yalnızca **kaydedilen galeri yazısı** (`$post_id`) için yapılır.
2. **(B/C)** `image-ids[]` ve `image-title[]` dizileri doğrudan HTTP isteğinden (`$_POST`) gelir ve tamamen saldırganın kontrolündedir. `absint()` yalnızca değerin pozitif tamsayı olmasını sağlar — bu bir **yetki** kontrolü değildir.
3. **(D)** Döngüde her `$image_id` için `wp_update_post()` çağrılır; ancak **o hedef yazı için `current_user_can( 'edit_post', $image_id )` kontrolü hiç yapılmaz.**

`wp_update_post()` kendi başına hiçbir yetki (capability) kontrolü yapmaz — bu, çağıran kodun sorumluluğundadır. Dolayısıyla galeriyi düzenleyebilen bir kullanıcı, forma istediği herhangi bir yazı ID'sini enjekte ederek o yazının başlığını değiştirebilir.

Bu, klasik bir **IDOR**'dur: yetki kararı, kullanıcının doğrudan kontrol ettiği bir nesne anahtarına (`image-ids[]`) göre verilmeden işlem yapılmaktadır.

### Nonce neden koruma sağlamıyor?

`alw_save_nonce`, saldırganın zaten meşru olarak eriştiği galeri düzenleme ekranında üretilir. Yani saldırgan geçerli bir nonce'a sahiptir. Nonce yalnızca **CSRF**'yi (isteğin gerçekten o kullanıcıdan geldiğini) engeller; **yetkilendirmeyi** (kullanıcının o nesneyi değiştirmeye hakkı olup olmadığını) sağlamaz. Burada eksik olan yetkilendirmedir.

---

## 2. Saldırı Önkoşulları

- Saldırganın, galeri içerik tipini (`animated_live_wall`) düzenleyebilen bir hesabı olmalıdır. Bu CPT `capability_type => 'page'` ile kayıtlı olduğundan, pratikte **Editor** ve üzeri roller bu ekrana erişebilir.
- Saldırgan, hedef yazının **numerik ID'sini** bilmeli veya tahmin etmelidir. WordPress'te yazı ID'leri ardışık tamsayılardır; numaralandırma (enumeration) önemsizdir.

> Not: Author/Contributor rolleri `edit_pages` yetkisine sahip olmadığından bu galeri ekranına normalde erişemez; bu nedenle zafiyetin pratik istismarcısı en az Editor seviyesindeki bir kullanıcıdır. Bu, önemi "kritik" olmaktan uzaklaştıran ana etkendir.

---

## 3. Etki

Galeriyi düzenleyebilen bir kullanıcı, **sitedeki herhangi bir yazının / sayfanın / özel içerik tipinin başlığını**, bu içeriği düzenleme yetkisi olmasa bile değiştirebilir. Örnekler:

- Yalnızca yöneticinin düzenleyebileceği özel içerik tiplerinin (ör. sipariş, lisans, yapılandırma kayıtları gibi admin-only CPT'ler) başlıklarının değiştirilmesi.
- Başka kullanıcılara ait içeriklerin başlıklarının üzerine yazılarak **içerik tahrifatı / defacement**.
- Toplu istismar: tek bir istekte birçok ID gönderilerek çok sayıda yazının başlığı aynı anda değiştirilebilir.

**Sınırlamalar (önemi düşüren etkenler):**

- Yalnızca `post_title` alanı değiştirilebilir — içerik gövdesi, durum (status), yazar vb. değiştirilemez (işleyici `wp_update_post` çağrısını yalnızca `ID` + `post_title` ile sabitlemiştir).
- Başlık `sanitize_text_field()` ile temizlenir; HTML/script enjekte edilemez, dolayısıyla bu vektör üzerinden **stored XSS yoktur** — sadece düz metin üzerine yazma vardır.
- Saldırgan en az Editor yetkisi gerektirir (düşük ayrıcalıklı/anonim kullanıcı istismar edemez).

### İkincil gözlem — olası özyinelemeli (recursive) `save_post` / DoS

`wp_update_post()`, hedef yazı için `save_post` kancasını yeniden tetikler. Hedef, saldırganın **düzenleyebildiği** bir yazı ise, iç içe çağrıda (A)'daki kontrol geçer ve aynı `$_POST['image-ids']` üzerinde döngü yeniden çalışır → sonsuz özyineleme / kaynak tükenmesi (tek istekte PHP fatal / 500) riski doğar. PoC'de hedef olarak Editor'ün **düzenleyemediği** bir CPT seçildiği için iç çağrı erkenden `return` etti ve istek temiz biçimde HTTP 200 döndü. Kaynak tüketimi riski nedeniyle özyineleme senaryosu aktif olarak tetiklenmemiştir; kod incelemesine dayalı bir uyarı olarak not edilmiştir.

---

## 4. Kavram Kanıtı (PoC) — Doğrulama

**Ortam:** WordPress 6.7.2 + Animated Live Wall 1.2.8, yerel Docker.
**Kurulum:** Bir Editor hesabı (`editor1`) ve yalnızca yöneticinin düzenleyebileceği bir `secret_doc` içerik tipi (admin-only CPT) oluşturuldu; yönetici tarafından `ORIGINAL SECRET TITLE` başlıklı bir kayıt eklendi.

Saldırgan (Editor), kendi galerisini kaydeder gibi davranır ama forma düzenleme yetkisi olmayan `secret_doc` kaydının ID'sini enjekte eder.

```
## Yetki sınırı (WordPress çekirdeği)
  editor edit_post(secret) = DENIED      <- Editor bu kaydı normalde düzenleyemez
  admin  edit_post(secret) = ALLOWED

## ÖNCE
  secret #4 title = ORIGINAL SECRET TITLE

## İstismar (HTTP, editor1 kimliğiyle)
  [+] Logged in as 'editor1' (editor).
  [+] Harvested 57 form fields incl. real _wpnonce + alw_save_nonce.
  [*] Submitting gallery save with injected image-ids[]=4 title='DEFACED-BY-EDITOR' ...
  [+] Server responded HTTP 200. Save submitted.

## SONRA
  secret #4 title = DEFACED-BY-EDITOR       <- başlık değişti
  editor edit_post(secret) still = DENIED   <- yetki hâlâ yok; değişiklik eklenti üzerinden geldi
```

Negatif kontrol: Aynı Editor, aynı kaydı **normal yoldan** (`wp-admin/post.php?post=4&action=edit`) açmaya çalıştığında WordPress **"Sorry, you are not allowed to edit this item."** diyerek engeller. Yani yetki sınırı gerçektir; eklenti bu sınırı atlatmaktadır.

PoC betiği (`alw_idor_poc.py`) şunları yapar: (1) Editor olarak giriş yapar, (2) galeri düzenleme sayfasından gerçek `_wpnonce` ve `alw_save_nonce` değerlerini toplar, (3) forma `image-ids[]=<hedef>` ve `image-title[]=<yük>` alanlarını ekleyerek `post.php`'ye gönderir. Bu, bir saldırganın tarayıcı geliştirici araçlarıyla forma gizli alan eklemesinin birebir karşılığıdır.

---

## 5. Düzeltme Önerisi

Döngü içinde, her hedef ID için işlem yapmadan önce yetki kontrolü eklenmelidir:

```php
foreach ( $image_ids_val as $image_id ) {

    // Her hedef için ayrı yetki kontrolü — eksik olan buydu.
    if ( ! current_user_can( 'edit_post', $image_id ) ) {
        continue; // veya hata döndür
    }

    $image_titles[] = sanitize_text_field( $_POST['image-title'][ $i ] );
    wp_update_post( array(
        'ID'         => $image_id,
        'post_title' => $image_titles[ $i ],
    ) );
    $i++;
}
```

Ek sağlamlaştırmalar:

- **Beklenen içerik tipini doğrula:** Hedef ID'lerin yalnızca `attachment` (medya) veya galerinin kendi yazısı olduğundan emin olun. Eklentinin amacı medya eki ID'leriyle çalışmak olduğundan, `get_post_type( $image_id ) === 'attachment'` gibi bir kontrol saldırı yüzeyini daraltır:
  ```php
  if ( get_post_type( $image_id ) !== 'attachment' ) {
      continue;
  }
  ```
- **Nonce'ı sıkılaştırın:** `wp_verify_nonce()` çağrısından önce `isset()` + `sanitize_text_field()` ile gelen değeri doğrulayın (mevcut kod ham `$_POST['alw_save_nonce']` kullanıyor).
- **Özyineleme koruması:** `save_post` içinde `remove_action`/yeniden ekleme veya bir statik bayrak ile yeniden girişi engelleyin; ayrıca autosave/revision (`wp_is_post_autosave()`, `wp_is_post_revision()`) durumlarında erken çıkın.

---

## 6. Zaman Çizelgesi / Notlar

- Zafiyet, statik analiz (opengrep, WordPress'e özel kurallar) sırasında `wp-ajax-hook-missing-auth` ve `p/php` bulgularının elle incelenmesi sonucu tespit edildi; otomatik kurallar bu özel IDOR'u doğrudan işaretlemedi (kök neden döngü içi eksik yetki kontrolüdür).
- Doğrulama tamamen izole bir yerel Docker ortamında yapılmıştır.
- Sorumlu açıklama (responsible disclosure) uygulanacaksa, satıcı: A WP Life (awplife.com) ve WordPress Plugin Security Team (plugins@wordpress.org) bilgilendirilmelidir.

---

## Ek: Dosyalar

| Dosya | Açıklama |
|---|---|
| `poc/alw_idor_poc.py` | Editor hesabıyla IDOR'u tetikleyen PoC betiği |
| `poc/verification-transcript.txt` | Öncesi/sonrası doğrulama çıktısı |
| `docker-test/docker-compose.yml` | Test ortamı (WordPress 6.7.2 + MariaDB) |
| `results/animated-live-wall.sarif` | Eklentinin tam statik tarama sonucu |
