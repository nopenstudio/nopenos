# NE-CURSOR-003 · NCP2

İmaj hazırlayıcı, paketin `manifest.json` ve `cursor_policy.json` zaman tabanını, katmanlarını ve hotspot değerlerini doğrular. Sistem varlıkları `/Magma/assets/cursors/nopenium` altında 0444 kipinde kurulur. Her katman için bir `static_idle.png` ve bir `frames.ncp2` bulunur. Paketteki temel PNG ile statik kare aynı baytları taşır.

NCP2, 24 baytlık little-endian başlıktan ve 40 baytlık kayıtlardan oluşur. Her kayıt birikimli RGBA kareye uygulanan XOR dikdörtgenini ve milisaniye süresini belirtir. Çözücü sıkıştırılmış dosyayı salt okunur eşler. PNG tabanı, RGBA çalışma kopyası, yama tamponu ve statik Zstd bağlamı başlangıçta hazırlanır. Çözücü kare düşse bile aradaki yamaları sırayla uygular. Dört saniye dolduğunda PNG tabanına döner. Hata halinde imleç statik kareye geçer.

Koltuk boşta 64 px statik kaynağı ve 32 DIP işaretçi boyutunu kullanır. Hareket, hıza ve DPI'ye göre 64 veya 128 px kaynağı 15 FPS hızında seçer. Birbirini izleyen yön değişimleri 256 px kaynağı 30 FPS hızında etkinleştirir. Büyüme 180 ms, küçülme 260 ms sürer. Küçülme tamamlandığında animasyon zamanlayıcısı durur. İşaretçi konumu evdev olaylarıyla ilerler.

DRM işaretçi düzlemi desteklendiğinde KMS bir etkin ARGB tamponu sunar ve güncellemeyi ikinci tampona hazırlar. Küçük düzlem veya yazılım bileşimi için Nopenium eski ve yeni işaretçi alanlarını hasar bölgesine ekler. İşçi RGBA'yı filtrelemeden önce premultiply eder. Orbit'in Vulkan sahnesi değişmedikçe tekrar çizilmez.

`make test-cursor` 240 RGBA özeti, bozuk veri, döngü, ölçülen sıcak tahsisler, hotspot ve animasyon geçişlerini denetler. `tests/nopenium_qemu.py --orbit --home-only --cursor-probe` yazılım imleci etkin bir konukta Ev ekranını, hareketi, sallamayı ve durağan imleci kaydeder. Test imajının Nopenium başlatma ortamında `NOPENIUM_CURSOR_SOFTWARE=1` kullanılır.
