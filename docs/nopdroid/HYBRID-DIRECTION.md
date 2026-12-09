# Nopdroid / NopenOS · Hibrit mimari yönü

**9 Aralık 2026 · Tasarım tartışması kaydı / PROPOSED IMPLEMENTATION.** Kullanıcının ifade ettiği hedefler aşağıda kaydedilmiştir; uygulanmış ürün veya yeni dondurulmuş teknik sözleşme değildir. [NOS-ARCH-001](../architecture/NOS-ARCH-001.md) ve [NOS-ARCH-002](../architecture/NOS-ARCH-002.md) geçerlidir. Nopenium yerel görüntü protokolü korunur; Wayland/X11 yalnız olası uyumluluk köprüleridir.

## Amaç ve sınır

NopenOS farklı platformları destekleyen bağımsız işletim sistemidir. Android üzerinde sıradan bir Nopen uygulaması çalıştırmak, NopenOS'un asıl mimari amacını karşılamaz. Nopdroid, önceki Nopen Android cihaz deneyinin adı; uzun vadede NopenOS'un Android uyumluluk/cihaz entegrasyonu yönünde değerlendirilir. Önce çalışan Android fiziksel referansı sağlanır; ardından bağımsız NopenOS entegrasyonu ayrı iş olarak planlanır. Android 10/API29 tabanını sabit tutma fikri mevcut deney için geçerlidir; güvenli uzun vadeli taban seçimi ve modern APK uyumluluğu ayrıca incelenir. Nopdroid 32 / NopenOS API 31 yalnız örnek numaralardır, sürüm ilanı değildir.

Kullanıcı hedefi: ayrı yürütme ortamları, ortak arayüz, mümkün olan en yüksek yerel performans, en az açılış ve bellek yükü. Güvenlik hobi projesinde de topluluğa karşı sorumluluktur. NopenOS Android'in altında çalışan uygulama olmak zorunda değildir; Android de bağımsız uyumluluk ortamı olabilir.

## Katmanlar

```mermaid
flowchart TD
  UI[Nopenium / ortak Kabuk]
  A[Android uygulamaları / ART ve Android API]
  L[Linux uygulamaları / uygun ABI]
  N[Nopen uygulamaları / Nopen Runtime]
  M[Magma Core: ortak servisler ve güvenlik politikası]
  K[Linux çekirdeği ve donanım]
  UI --> A
  UI --> L
  UI --> N
  A --> M
  L --> M
  N --> M
  M --> K
  A --> K
  L --> K
  N --> K
```

Oklar mantıksal bağımlılıkları gösterir, tüm işlemler için merkezi IPC zorunluluğu değildir. Çekirdek → Magma → Kabuk sözleşmesi değişmez. Linux-Zen varsayılan masaüstü çekirdeğidir, donanıma uygun alternatifler kullanılabilir. ARM64 cihaz deneyinin LOS 4.19 kernel seçimi genel OS kernel kararı değildir.

- Her platformun kendi Runtime/ABI ve gereken uyumluluk katmanı korunur; CPU mimarisi uyumluysa makine kodu doğrudan yürütülebilir. Emülasyon, container veya farklı ABI ayrıntıları platforma göre seçilir.
- Tek işlev için mümkün olduğunca tek ortak altyapı: ses, ağ, giriş, güç, depolama, grafik/pencere, bellek ve güvenlik politikaları. Android Binder/ActivityManager, HAL, ART ve framework sözleşmeleri silinemez; köprü ve adaptörlerle eşdeğer davranış gerekir. Kamera, ses, donanım hizmetleri ve güvenlik doğrulaması gerçek servis gerektirebilir.
- NopenOS API doğrudan Runtime/kütüphane içinde, süreç içi çalışabilen fonksiyonlarda ek daemon gerektirmemeli. Yetki sınırı veya paylaşılan donanım gerekiyorsa mevcut ortak servis kullanılabilir; sıfır servis veya sıfır IPC mutlak vaat değildir.
- Nopenium ortak pencere/görüntü/girdi yönetimini hedefler; Android grafik köprüsü, buffer paylaşımı, senkronizasyon, güvenli input odağı ve GPU yolu ayrı tasarım konularıdır.
- Ortak kernel arızası tüm ortamları etkileyebilir. Android ortamının arızası NopenOS'un tamamını durdurmamalı; bunun için süreç izolasyonu ve kontrollü restart doğrulanmalıdır.

## Runtime: Hosted ve Native

Ortak API ve semantik, ayrı host backend'leri. Nopen Runtime'ın Android APK, Linux veya diğer OS üzerinde indirilebilir olması hedeflenebilir. Android'deki native CPU kodu yine Android sandbox ve host izinlerine bağlıdır; native kod emülasyon anlamına gelmez. Nopdroid/NopenOS Native entegrasyonunda runtime sistem bileşeni olarak uygun yerel servis/ABI'yi kullanır; uygulama için ayrıcalık yükseltmesi varsayılan değildir. Uygulamalar kernel destekli izolasyon, en az ayrıcalık ve güvenlik politikalarına tabidir. NopenScript v6 ve Runtime mevcut sözleşmeleri korunur; yeni API/ABI tasarımı ayrı kabul ister.

## RAM ve açılış

3 GB SM-T507 üzerinde birden fazla tam OS stack sürekli açık tutulması istenmez. Ortak servisler, ihtiyaca göre modül yükleme, paylaşılan salt okunur kod, cgroup ve merkezi kaynak politikası değerlendirilecek. Dondurma tek başına RAM boşaltmaz; reclaim/ZRAM/swap ve kontrollü yaşam döngüsü gerekir. Bellek baskısı altında kullanıcı uygulaması kapatılabilir; kesintisiz çalışma garantisi yok. Genel OS geliştirmesi için QEMU/host testleri önerilir, gerçek tablet donanım doğrulamasında kullanılır.

## Güvenlik ve kabul

Enforcing, neverallow, izolasyon, kimlik/izin doğrulaması ve güvenilir güncellemeler; eski Android framework/ART/Bionic/Binder/WebView/medya/Bluetooth ve kernel yamaları ayrı güvenlik borcu. Android 10 tabanı + yeni kernel Android 16 güvenlik seviyesi değildir. Yalnız firmware, uyumlu sürücü ve güvenlik politikalarının kaynağı doğrulanarak entegrasyon yapılır. Yayın öncesinde tehdit modeli ve gerçek testler gereklidir.

Önce cihaz açılışı. Ardından karşılaştırmalı ölçümler: aynı donanım, koşul ve iş yükünde stok Android12, LOS16 ve Nopdroid; PSS/RSS/available RAM, cold/warm launch, kare süreleri p50/p95/p99, enerji, sıcaklık, yeniden başlatma ve kararlılık. Ölçümden önce LineageOS'a üstünlük iddia edilmez.

Açık kararlar: ortak servis API/ABI, Android framework entegrasyon derinliği, Nopenium köprüleri, host runtime dağıtımı, platform izolasyonu, Android tabanının bakım politikası, bellek bütçeleri. Bu kayıt yeni uygulama görevini veya yayın yetkisini otomatik açmaz.
