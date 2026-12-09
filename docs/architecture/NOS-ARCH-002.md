# NOS-ARCH-002 · Nopenium ve ortak cihaz mimarisi

**Revizyon:** R2 · 9 Aralık 2026 (isim düzeltmesi; R1 teknik kararları 5 Aralık 2026)  
**Durum:** Yönetim kararı kaydı / planlama.  
**Ana sözleşme:** [NOS-ARCH-001](NOS-ARCH-001.md). Üç katman (Linux-Zen, Magma, Kabuk), yetki sınırları, Runtime ve Engine ayrımı aynen korunur.

**Terminoloji düzeltmesi:** Nopenium, NopenOS'un modüler grafik ortamının adıdır. Norella, gelecekte geliştirilecek Nopen bilgisayarlarının ve telefonlarının adıdır; grafik ortamının adı değildir. Bu düzeltme teknik kapsamı değiştirmez.

## 1. Yerel Nopen grafik ekosistemi

Nopenium, NopenOS'un görüntü sunucusu, compositor/pencere yönetimi, masaüstü arayüzü ve dosya gezgini bileşenlerini bir araya getiren modüler grafik ortamıdır. Nopen cihazlarının (bilgisayar, tablet, telefon) aynı işletim sistemi mimarisini ve yerel uygulama/grafik API'sini kullanması hedeflenir. Cihaz başına bağımsız işletim sistemi veya zorunlu ayrı uygulama API'si üretilmez.

**Yerel protokol Nopen'e aittir. Wayland ve X11 Nopenium'nın yerel görüntü protokolü veya zorunlu çalışma bağımlılığı değildir.** Önceki Wayland compositor önerisinin yerini bu karar alır. Linux-Zen donanım sürücüleri, DRM/KMS ve uygun Vulkan altyapısı korunur; yerel görüntü protokolü ile GPU API'si aynı şey değildir. Nopen Engine'in Vulkan backend'i ve Nopen Runtime ile sürümlü yerel köprü sözleşmesi korunur. Görüntü sunucusunun kendi render altyapısının ayrıntıları ayrı tasarlanır.

Üçüncü taraf Linux/Windows uygulamalarına uyum için isteğe bağlı Wayland/X11/Wine uyumluluk köprüleri Magma'da değerlendirilebilir. Bu, yerel Nopenium'nın bu protokollere bağımlı olması anlamına gelmez. Köprülerin seçimi ve uygulanabilirliği açık teknik karardır; Steam, FIFA veya diğer oyunların uyumluluğu garanti edilmez.

## 2. Modüler Nopenium ve arıza izolasyonu

Nopenium tek ürün, ayrı modül ve süreçler:
- Display Server / Compositor: görüntü birleştirme, yüzeyler, ekran çıktısı ve güvenilir giriş odağı.
- Window Manager: pencere/çalışma alanı ve yerleşim politikası; compositor ile arayüz sınırı tasarlanır.
- Desktop Shell, Taskbar ve File Manager: bağımsız kullanıcı arayüzleri.
- Donanım sabitleme (Input Dock önerilen çalışma adı): pencereye aygıt atama arayüzü.
- Dokunmatik giriş ve ortak cihaz görünümü.

Bir bileşenin arızası, teknik olarak zorunlu olmadıkça başka bileşeni durdurmamalıdır. Dosya gezgini çökerse masaüstü, compositor ve diğer uygulamalar çalışmaya devam etmelidir. Dosya tarama/küçük resim üretimi görüntü sunucusunun sıcak yolunu bloke etmemelidir. Görev çubuğu ve masaüstü bağımsız yeniden başlatılabilir. Compositor kaybının istemcileri etkileyebileceği kabul edilir; yeniden bağlantı, oturum kurtarma ve güvenli varsayılan davranış ayrı kabul kapısıdır, kesintisiz kurtarma henüz kanıtlanmamıştır.

Magma'da sınırlı ayrıcalıklı süreç gözetimi (Process Supervisor önerilen çalışma adı) değerlendirilir: hata kayıtları, kontrollü yeniden başlatma, geri çekilme, tekrar döngüsü sınırı ve bağımsız kurtarma. Nopen Security arayüzü Kabuk'ta, güvenlik hizmeti Magma Core'da, gerçek izolasyon kernel'de kalır. Normal Nopenium süreçleri root olarak çalışmaz.

## 3. Pencereye donanım sabitleme

Kullanıcı bir fiziksel giriş aygıtını belirli pencere/oturumla ilişkilendirebilir. Örnek: üst pencerede iki oyun kumandasıyla iki kişi oyun oynarken alt pencerede ayrı fare/klavye ile kod yazılır. İkinci fare için bağımsız imleç, pencereye bağlı klavye/kumanda, birden fazla eşzamanlı odak ve çoklu monitör senaryoları tasarım hedefidir. Aynı aygıtın istem dışı başka pencereye giriş göndermesi önlenir. Sabitlenmeyen aygıtlar normal odağı izler.

Nopenium atama arayüzü ve pencere odağı politikasını sağlar; Magma aygıt erişimi/yönlendirme hizmeti (Magma Input Manager çalışma adı), compositor ve kernel evdev/HID izinleriyle birlikte gerçek izolasyonu uygular. Sadece arayüzdeki bir kilit simgesi güvenlik değildir. Doğrudan ham aygıt okuyan uygulamalar için uygun erişim sınırı ve gerekirse izole oturum gerekir. Oyun kumandası yönlendirme, fare/klavye odağından ayrı teknik konudur.

Atamalar görünür, geri alınabilir ve yetkilendirilmiş olmalı. Aygıt çıkarıldığında, pencere kapanınca veya süreç çökünce güvenli serbest bırakma; ana kullanıcının acil kontrolü geri alabilmesi; kilit ekranı/güvenli onay yüzeylerinin üçüncü taraf girişinden korunması; aygıtlar arası tuş takılı kalma ve yanlış teslim kontrolü gerekir. Ses çıkışı/kulaklık, mikrofon ve dokunmatik alan atama önerileri ileri aşama olarak değerlendirilir; mikrofon erişimi açık izin gerektirir.

## 4. Üç bağımsız yapılandırma ekseni

**Görüntü tipi:** Otomatik / PC / Tablet / Phone.  
**DPI:** Otomatik / sayısal değer.  
**İşlemci hedefi:** x86-64 / ARM64; gelecekte diğerleri ayrıca değerlendirilir.

Görüntü tipi, Animatronic Tycoon yaklaşımındaki gibi yerleşim davranışını seçer. Otomatik cihaz/ekran özelliklerine göre politika uygular; PC pencereli çalışma, Tablet dokunmatik ağırlıklı yerleşim, Phone dar ekran yerleşimi. Manuel seçim işlemci türüne bağlı değildir; ARM64 PC veya x86-64 tablet geçerlidir. Telefon harici ekran/klavye/fare ile PC görünümüne geçebilir. Ortak API ve uygulama semantiği korunur. Görünüm değişimi işletim sistemi/uygulama değişimi değildir.

DPI, fiziksel ekran yoğunluğundan ayrı mantıksal UI ölçeğidir. Otomatik algılama ve kullanıcının sayısal override'ı bulunur; birim, varsayılan, geçerli aralık, çoklu ekran, kesirli ölçek ve güvenli geri alma politikaları ayrıntılı sözleşmede kesinleşir. Görüntü tipi ile DPI bağımsızdır.

| Bileşen | x86-64 / ARM64 sözleşmesi |
| --- | --- |
| Linux kernel, Magma, Nopen Runtime, Nopenium ve native kütüphaneler | Ortak kaynak hedefi, mimariye/donanıma uygun ayrı derlemeler |
| .app | Taşınabilir bytecode; uyumlu ABI/runtime ve bağımlılıklar koşuluyla ortak |
| .hardapp | Gelecekte mimariye özel makine kodu; Runtime zorunlu, doğru hedef ve ABI doğrulanır |
| Nopen uygulama/grafik API | Ortak sürümlü sözleşme; cihaz özellikleri sorgulanabilir |

Mobil Linux desteği, GPU/ekran/dokunmatik sürücüleri, güç yönetimi ve cihaz donanım uyumluluğu ayrı doğrulama gerektirir. Aynı API, her cihazda aynı sürücü veya aynı makine kodu demek değildir.

## 5. Açık protokol/performans tasarımı ve kabul

Yerel protokol: sürümlü istemci-sunucu iletişimi, güvenli yüzey/handle ömrü, tampon paylaşımı ve gerektiğinde kopyasız aktarım, GPU fence/senkronizasyonu, kare zamanlama, yenileme hızı, çoklu ekran, renk/HDR, ölçek, dokunma ve giriş izolasyonu. Ayrıcalıklı hizmet ve uygulama sınırları, kaynak bütçeleri, hasarlı istemci/protokol verisi ve kilit ekranı güvenliği belirlenmelidir. Modülerlik gereksiz merkezi IPC veya her çizim için Magma Core geçişi anlamına gelmez.

Kabul hedefleri:
1. Native Nopen grafik uygulaması Wayland/X11 olmadan çalışır.
2. Dosya gezgini arızası veya yoğun IO masaüstü/compositor'ı durdurmaz; kurtarma davranışı ölçülür.
3. Ayrı fiziksel aygıtlar eşzamanlı farklı pencerelere yönlendirilir; ham aygıt erişimi dahil yanlış teslim ve yetki atlama engellenir. Çıkartma/kapanma/çökme sonrası kurtarma çalışır.
4. PC/Tablet/Phone ve DPI değişimleri bağımsızdır; x86-64/ARM64 uyumlu build ve ortak uygulama API'si doğrulanır.
5. Kare gecikmesi, giriş gecikmesi, CPU/GPU bellek ve güç tüketimi ölçülür; kanıtsız üstünlük iddiası yoktur.

Bu ek, NopenOS/Engine/Nopenium geliştirmesine başlama emri değildir. Protokol wire formatı, compositor altyapısı, hizmet isimleri, ekran/girdi yetkisi uygulaması ve uyumluluk köprüleri ayrı normatif tasarım aşamasında seçilir. Nopen Script v6.0 işi yalnız host/ABI sınırını gözetir; mevcut görev kapsamı genişletilmez.
