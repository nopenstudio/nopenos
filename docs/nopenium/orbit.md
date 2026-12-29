# Nopenium Yörünge · NE-UI-004

NopenEngine `feat/nopenium-orbit-v1` ile eşlenir. Standart NPI v1 istemcileri mevcut yüzey ve çerçeve mesajlarını kullanmaya devam eder. `nopenium=orbit` açılış parametresi kabuk olarak `/bin/nopenium-orbit` seçer ve doğrudan evdev ile DRM/KMS kullanır. Önceki yerel modda uygulama yüzeyleri çerçevesizdir ve `F4` etkin uygulamayı kapatır.

## İmaj

[Önizleme imajı yönergesindeki](preview.md) komutları kullanın. `tools/stage-nopenium.py` komutuna NopenEngine'de `make orbit` ile derlenen dizini ekleyin.

```sh
python3 tools/stage-nopenium.py ... --orbit-engine ../NopenEngine/build
make nopenium-image NOPENIUM_ROOT=build/nopenium-root
```

Yörünge imajı `nopenium=orbit` ile açılır. NopenOS'un PID1 ve seri kurtarma yolu aynı kalır. Yerel QEMU girdi ve gezinme testi:

```sh
python3 tests/nopenium_qemu.py --orbit --kernel /path/to/vmlinuz \
  --image build/nopenium.cpio.gz --out build/orbit-qemu
```

Yörünge kipinde NPI v1 fare tekerleği, orta tık ve Super/F1/Q/E/Escape olayları ekler. Broker, Orbit kabuğuna kare ACK'ini DRM page-flip tamamlandıktan sonra gönderir. Boşta evdev, KMS ve yerel bağlantı için bloklanır. Magma telemetrisi okunabilir Linux sayaçlarından gelir ve süreç işlemleri yalnızca kabuğun başlattığı çocuklara uygulanır.

## Ev ekranı ve duvar kâğıdı

DRM/KMS, desteklenen çıkışlarda 1920×1080'yi seçer. Orbit ölçeği varsayılan olarak %100'dür.
Açılış parametresi olarak `nopenium.scale=1.25` veya `nopenium.scale=1.50` verilebilir.
Ölçekli KMS görüntüsü ve seri kayıt almak için QEMU testine `--orbit --home-only --scale 1.25` ekleyin.

Orbit imajı `assets/wallpapers/default-crimson.jpg` dosyasını salt okunur
`/Magma/assets/wallpapers/default-crimson.jpg` yoluna ve DejaVu Sans Bold yazı tipini
`/usr/share/nopenium` altına yerleştirir. Farklı bir yazı tipi yolu için hazırlama aracına `--bold-font` verilebilir.
Kişisel ayar için `/Kabuk/Kullanicilar/user-2100/wallpaper_path` dosyasına `/Kabuk` altındaki bir JPEG'in
mutlak yolu yazılır. Ortam değişkeni `NOPENIUM_WALLPAPER_PATH` bu ayarın önüne geçer. Özel görsel
okunamazsa Orbit sistem görselini kullanır. Orbit görseli açılışta çözümler ve Vulkan'a bir kez yükler.
