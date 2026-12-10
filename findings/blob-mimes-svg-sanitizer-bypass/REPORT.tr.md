# Zafiyet Raporu — Lord of the Files: Enhanced Upload Security 1.5.0 (blob-mimes)

**SVG Sanitizer Atlatma → Stored XSS (SMIL `<set>`/`<animate>` href'inde zayıf şema kontrolü)**

| Alan | Değer |
|---|---|
| Eklenti | Lord of the Files: Enhanced Upload Security (blobfolio) — slug `blob-mimes` |
| Etkilenen sürüm | 1.5.0 |
| Zafiyet tipi | Güvenlik kontrolü atlatma → Stored Cross-Site Scripting (XSS) |
| CWE | CWE-79 (XSS), CWE-184 (Eksik/yetersiz kara-liste filtreleme) |
| OWASP | A03:2021 – Injection |
| Gerekli yetki | Dosya yükleyebilen kimlik doğrulamalı kullanıcı (Author+) — **sitenin SVG yüklemeye izin verdiği senaryoda** |
| Kullanıcı etkileşimi | Gerekli (kurbanın SVG'yi doğrudan açıp bağlantıya tıklaması) |
| Doğrulama | WordPress 6.7.2 + blob-mimes 1.5.0, yerel Docker, **Chrome'da uçtan uca XSS yürütmesi onaylandı** |
| Önem | **Orta** (eklentinin asıl güvenlik işlevini yeniyor; ama etkileşim gerektirir) |
| Test tarihi | 2026-12-10 |

> Bu eklentinin tek işi yüklenen SVG'leri temizleyip XSS'i engellemek. Bu bulgu, o temizleyicinin belirli bir vektörü kaçırdığını gösteriyor — yani eklentiye güvenen bir site yanlış bir güvenlik hissine kapılıyor.

---

## 1. Kök Neden

Temizleyici (`lib/blobfolio/wp/bm/svg/svg_dom.php`) whitelist tabanlıdır ve çoğu vektöre karşı sağlamdır (event handler'lar siliniyor, `href`/`xlink:href` gibi **IRI attribute'ları** WordPress'in sağlam `wp_kses_bad_protocol`'ünden geçiyor). Ancak **IRI olmayan** attribute değerleri yalnızca şu zayıf regex'ten geçer:

```php
// svg_dom.php — IRI olmayan attribute'lar için
elseif (\preg_match('/(?:\w+script):/xi', $attribute_value)) {
    $attribute_value = '';
}
```

Bu regex, "script:" kelimesinin **hemen önünde bir word-char** (`\w`) olmasını ister. Araya bir kontrol karakteri (TAB `0x09` veya LF `0x0A`) sokulursa — `java⇥script:` — "script:" öncesinde word-char kalmaz, regex eşleşmez ve değer **silinmeden geçer**.

Bu değerler SMIL animasyon elemanlarında kritik hale gelir: `<set>` / `<animate>` elemanının `attributeName="xlink:href"` (veya `href`) olduğunda, `to`/`values` attribute'u çalışma zamanında bağlantının href'ini belirler. Bu `to`/`values` **IRI listesinde değildir**, dolayısıyla yalnızca yukarıdaki zayıf kontrolden geçer.

Temizleyici ardından tüm boşlukları teke indirir (`preg_replace('/\s+/u',' ',$svg)`), yani saklanan dosyada `to="java script:…"` kalır. Tarayıcı bir `javascript:` URL'sinden boşluk/kontrol karakterlerini atarak çalıştırır.

**Özet:** Statik `href="javascript:…"` engelleniyor (IRI → KSES), ama SMIL ile çalışma-zamanında atanan href bu savunmayı atlıyor.

---

## 2. Kavram Kanıtı (PoC)

Temizleyiciye verilen girdi ve **eklentinin ürettiği** çıktı:

```
Girdi : <set attributeName="xlink:href" to="javascript:alert(1)">        → çıktı: to=""          (engellendi, doğru)
Girdi : <set attributeName="xlink:href" to="java&#9;script:alert(1)">    → çıktı: to="java&#9;script:alert(1)"  (SAĞ KALDI)
```

Eklentinin `svg::sanitize()` çıktısı, `image/svg+xml` olarak kaydedilip servis edildi:

```xml
<svg xmlns="http://www.w3.org/2000/svg" xmlns:xlink="http://www.w3.org/1999/xlink" width="300" height="80">
  <a><set attributeName="xlink:href" to="java&#9;script:document.title='XSS-FIRED';void(...)"/>
  <text x="10" y="45">CLICK ME</text></a>
</svg>
```

**Tarayıcı doğrulaması (Chrome):** SVG'nin URL'si açıldı; SMIL `<set>` href'e uygulandı (`a.href.animVal` "java…script:" ile başlıyor). "CLICK ME"ye tıklandığında `javascript:` **çalıştı** — `document.title` "XSS-FIRED" oldu ve arka plan kırmızıya döndü. Yani sitenin kaynağında (origin) rastgele JavaScript yürütüldü.

27 klasik vektörlük bir batarya da çalıştırıldı: temizleyici **26/27'yi** engelliyor (yalnızca ölü-IE'ye özgü CSS `expression()` sağ kalıyor, modern tarayıcıda zararsız). Gerçek, tarayıcıda-yürüyen atlatma yalnızca bu SMIL/kontrol-karakteri vektörü.

Artefaktlar: `test_svg_sanitizer.php` (ana batarya), `test_svg_sanitizer2.php` (odaklı kaçış testi), `gen_stored_svg.php` (saklanan dosyayı üretir).

---

## 3. Saldırı Senaryosu ve Etki

1. Site, SVG yüklemeye izin veriyor (yaygın; başka eklenti/snippet ile) ve Lord of the Files'a temizleme için güveniyor.
2. Author/Editor gibi yükleme yetkili bir kullanıcı (veya XSS ile ele geçirilmiş böyle bir hesap) hazırlanmış SVG'yi yükler. Eklenti onu "temizler" ama payload sağ kalır.
3. Bir kurban (ör. medya kütüphanesinde dosyayı inceleyen bir yönetici) SVG'nin URL'sini doğrudan açıp bağlantıya tıklarsa, saldırganın JS'i sitenin origin'inde çalışır → oturum/çerez erişimi, yönetici adına işlem, hesap ele geçirme.

**Önemi sınırlayan etkenler:** (a) Eklenti SVG yüklemeyi kendi başına açmaz; site başka yolla açmış olmalı. (b) `<img>` ile gömülü SVG'de script/SMIL çalışmaz — kurbanın dosyayı **doğrudan** açması (veya `<object>`/`<iframe>` ile gömülü olması) gerekir. (c) Tıklama gerekir. Bu nedenle önem Orta.

---

## 4. Düzeltme Önerisi

IRI olmayan attribute'lar için de kontrol karakterlerini normalize edip (TAB/LF/CR'yi URL şema kontrolünden önce temizlemek) veya tüm şema kontrolünü `wp_kses_bad_protocol` ile yapmak gerekir. Ayrıca SMIL `href` animasyonlarını özel olarak ele almak en güvenlisi:

```php
// IRI olmayan değerlerde kontrol/boşluk karakterlerini sök, sonra kontrol et:
$probe = preg_replace('/[\x00-\x20]+/u', '', $attribute_value);
if (preg_match('/(?:\w+script|data):/i', $probe)) {
    $attribute_value = '';
}

// Daha da iyisi: attributeName değeri 'href'/'xlink:href' olan <set>/<animate>
// elemanlarında 'to'/'from'/'values'/'by' değerlerini IRI gibi tam KSES'ten geçir.
```

---

## 5. Sorumlu Açıklama

Satıcı **blobfolio** (blobfolio.com, `hello@blobfolio.com`) ve **WordPress Plugin Security Team** (`plugins@wordpress.org`) bilgilendirilmeli; yama için makul süre tanınmalıdır. Bu bir güvenlik eklentisi olduğundan koordineli açıklama ayrıca önemlidir.

---

İngilizce sürüm: `REPORT.md` (henüz yazılmadı — bkz. repo durumu). blob-mimes 1.5.0 `svg_base.php` SHA-256: `8a3e3846895977fe0563b8d3aa21abd5d38605fe330f7c26e7759dafe38dee97`
