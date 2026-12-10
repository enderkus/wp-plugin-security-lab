# WordPress Eklenti Güvenlik Laboratuvarı

WordPress eklentilerini [Opengrep](https://github.com/opengrep/opengrep) ile denetlemek için küçük, tekrar üretilebilir bir laboratuvar — ve şimdiye kadar yapılan denetimlerin bulguları.

> 🇬🇧 English: [README.md](README.md)

> ⚠️ **Yalnızca izinli, etik güvenlik testi ve eğitim amaçlıdır.** Buradaki her şey izole bir yerel Docker laboratuvarında üretildi. PoC'leri, sahibi olmadığınız veya test etme yetkiniz olmayan sistemlere karşı çalıştırmayın.

---

## İçerik

| Yol | Açıklama |
|---|---|
| [`wordpress-plugin-opengrep-rules/`](wordpress-plugin-opengrep-rules/) | WordPress'e özel güvenlik kuralları; [muhanLuo/wordpress-plugin-semgrep-rules](https://github.com/muhanLuo/wordpress-plugin-semgrep-rules) (MIT) deposundan **Opengrep'e uyarlandı**. |
| [`custom-rules/`](custom-rules/) | **Bu proje için yazılan kurallar**; modern AI / agent / MCP eklentilerinin çarptığı hata sınıflarına odaklı: zayıf REST/ability izinleri, MCP açıklığı, nonce'lı ama capsiz handler, SSRF, LFI, keyfi dosya yazma, obje injection, shell çalıştırma. Uyarlanan upstream set'in parçası değildir. |
| [`lab/`](lab/) | Tek kullanımlık WordPress + MariaDB test sitesi için `docker-compose.yml`. |
| [`scan-results/`](scan-results/) | Denetlenen eklentiler için ham Opengrep çıktısı (SARIF + JSON). |
| [`findings/`](findings/) | Kavram kanıtlı (PoC), doğrulanmış zafiyet raporları. |

## Denetlenen eklentiler

| Eklenti | Sürüm | Sonuç |
|---|---|---|
| [ZIP AI](https://wordpress.org/plugins/zip-ai/) | 0.0.26 | Eklentinin **kendi** kodunda istismar edilebilir açık yok (snippet motoru `edit_plugins` ile, MCP girişi `manage_options` ile korunuyor; ability/route/medya/SSRF sertleştirilmiş). **Düşük–orta sertleştirme:** paketlenmiş `mcp-adapter`, tüm giriş yapmış kullanıcılara (`read` tabanı) açık bir varsayılan MCP sunucusu etkinleştiriyor. Bkz. [findings/zip-ai-audit](findings/zip-ai-audit/REPORT.tr.md) ve [özel kurallar](custom-rules/). |
| [Animated Live Wall](https://wordpress.org/plugins/animated-live-wall/) | 1.2.8 | **Broken Access Control / IDOR** — bir Editor, ID vererek herhangi bir yazının başlığını değiştirebiliyor. Bkz. [findings/animated-live-wall-idor](findings/animated-live-wall-idor/REPORT.tr.md). |
| [Calculator Builder](https://wordpress.org/plugins/calculator-builder/) | 1.6.3 | **Yeni, yüksek etkili açık yok.** ≤ 1.6.2'yi etkileyen bilinen **Local File Inclusion (CVE-2025-26760)** açığı **1.6.3'te zaten yamalı** (1.6.2'de yeniden üretildi, 1.6.3'te engellendi; Administrator gerektirir). Kalan düşük önemli konular: `calchub_hide_notice` AJAX aksiyonunda eksik yetkilendirme (Subscriber erişebiliyor) ve toplu silmede CSRF. Bkz. [findings/calculator-builder-audit](findings/calculator-builder-audit/REPORT.tr.md). |
| [Lord of the Files (blob-mimes)](https://wordpress.org/plugins/blob-mimes/) | 1.5.0 | **SVG sanitizer atlatma → Stored XSS.** Sanitizer 26/27 klasik vektörü engelliyor, ama SMIL `<set>`/`<animate>` href'inde TAB/LF ile bölünmüş `javascript:` zayıf (IRI olmayan) şema kontrolünden sağ kalıyor. Chrome'da uçtan uca yürütme doğrulandı (tıklamayla tetikleniyor). SVG yüklemeye izin veren bir site + yükleme yetkili kullanıcı gerektirir. Bkz. [findings/blob-mimes-svg-sanitizer-bypass](findings/blob-mimes-svg-sanitizer-bypass/REPORT.tr.md). |

---

## Opengrep kural seti

Orijinal kural seti Semgrep için yazılmıştı. Bu depo, Opengrep uyumlu bir uyarlamayı içerir. Önemli değişiklikler:

- **`wp-ajax-hook-missing-auth`** — Opengrep'te `mode: join` yok; iki join alt kuralı tek bir search kuralında birleştirildi (callback eşleştirilir, sonra `pattern-regex` + `metavariable-pattern` + `metavariable-comparison` ile aynı dosyanın o callback'i kritik bir hook'a kaydettiği doğrulanır).
- **if/else eşleştirme** — Opengrep'te `if (...) { ... }` deseni `else` dalı olan bir `if`'le eşleşmez (Semgrep eşleşir); yanlış alarmları önlemek için açık `if/else` varyantları eklendi.
- **Taint seçenekleri** — yorumlar Opengrep'in `taint_intrafile` (`--taint-intrafile` ile aynı) ve `interfile` (`--enable-interfile` gerektirir) seçeneklerine işaret eder.

6 kuralın tümü `opengrep validate .` ve `opengrep test .` testlerinden geçer.

### Kullanım

```sh
opengrep scan \
  --config "p/php" \
  --config ./wordpress-plugin-opengrep-rules/ \
  --timeout 60 --dataflow-traces \
  --sarif --output scan.sarif \
  ./eklenti-dizini/
```

Opengrep telemetri göndermez ve giriş gerektirmez; bu yüzden Semgrep'teki `--metrics=off` / `semgrep login` gerekmez.

---

## Laboratuvarı yeniden kurma

Üçüncü taraf eklenti kaynakları ve Docker volume'ları bilinçli olarak **commit edilmedi** (bkz. `.gitignore`). Yeniden kurmak için:

```sh
# 1. Tek kullanımlık WordPress sitesini başlat
cd lab && docker compose up -d

# 2. WordPress'i ve test edilecek eklentiyi kur (tam adımlar findings/ altında)
#    ör. eklentiyi indir:
curl -sSL -o alw.zip https://downloads.wordpress.org/plugin/animated-live-wall.1.2.8.zip

# 3. Opengrep ile tara (yukarıdaki "Kullanım")
```

Her bulgunun tam kurulum ve PoC adımları [`findings/`](findings/) altında belgelenmiştir.

---

## Durum

Aktif / üzerinde çalışılıyor — daha fazla eklenti eklenecek. Bu bitmiş bir ürün değil, bir araştırma çalışma alanıdır.

## Sorumlu açıklama (responsible disclosure)

Animated Live Wall bulgusu satıcıyla henüz koordine edilmedi. Bu bulguya dayanarak işlem yapacaksanız lütfen **A WP Life**'ı ve **WordPress Plugin Security Team**'i (`plugins@wordpress.org`) bilgilendirin ve yama için zaman tanıyın.

## Lisans & atıf

- `wordpress-plugin-opengrep-rules/`, [muhanLuo/wordpress-plugin-semgrep-rules](https://github.com/muhanLuo/wordpress-plugin-semgrep-rules) deposunun türevidir (© 2025 Muhan Luo, MIT); orijinal `LICENSE` o dizinde korunmuştur.
- Depodaki diğer her şey, araştırma ve eğitim amaçlı olduğu gibi sunulmuştur.
