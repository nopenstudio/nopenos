# NE-CURSOR-002 · Nopenium imleci
Güncel çalışma biçimi [NE-CURSOR-003](ne-cursor-003.md) belgesinde açıklanır.


Nopenium varsayılan imleci koltuk düzeyinde yönetir. Orbit, NPI
`NPI_CURSOR_DELEGATE` yeteneğini seçtiğinde imleç çizimini Nopenium’a
bırakır. NPI işaretçi koordinatları, tıklama, sürükleme ve uygulama odağı
mevcut yoldan iletilir. Hareket animasyonu normal sürüklemede yeniden
başlatılmaz. Hedef fiziksel boyut, mantıksal boyut ve ekran ölçeğinden
hesaplanır. Kaynaktaki hotspot, her boyutta aynı işaretçi koordinatına
hizalanır.

## Paket ve biçim

Normal Nopenium imaj hazırlığı, `assets/cursors/nopenium` içinden çalışma
varyantlarını salt okunur `/Magma/assets/cursors/nopenium` dizinine kurar.
`tools/stage_cursor.py`, verilen bildirimin boyut, hotspot, kare sayısı
ve 4 saniyelik kare zamanlarını doğrulayarak çalışma kataloğunu hazırlar.
Fedora Xcursor dosyaları `assets/cursors/nopenium/linux` dizinindedir.

NCP1 başlığı 20 bayt, little-endian `<4sIIII>` dizisidir. Sırasıyla
`NCP1` imzası, sürüm 1, genişlik, yükseklik ve kare sayısını taşır. Her
32 baytlık `<6IQ>` kaydı `x, y, w, h, zstd_len, raw_len, absolute_offset`
alanlarını taşır. Temel PNG salt okunur RGBA’dır. Her kare için bir önceki
yama alanı başlangıç karesinden geri alınır, yeni yama baytları `REPLACE`
ile yazılır. Sıfır alfa dâhil dört kanal kayıpsız korunur. Ekranla
birleştirme sırasında standart alfa karışımı uygulanır.

Çözücü dosya türünü, sürümü, boyutları, tabloları, örtüşen veya dosya
dışına taşan yama alanlarını, Zstd kare ve açılmış veri ölçüsünü doğrular.
Yama doğrulanmadan çıktı tamponuna dokunmaz. Arşiv veya varyant
okunamazsa güvenli 16 px statik imleç gösterilir.

## Çizim ve hareket

32 DIP normal boyuttur. Art arda yön değişimleri 700 ms pencerede
değerlendirilir. Üç değişim 64 DIP, beş değişim 96 DIP seçer. Düz hızlı
hareket 48 DIP ile sınırlıdır. Büyüme 180 ms, bekleme 700 ms ve normal
boyuta dönüş 260 ms sürer. Varyantın görüntülediği sıra numarası tek
monotonik 4000 ms fazdan çıkarılır. Sürükleme sırasında sallama algılaması
askıya alınır.

Başlatma ortamındaki `NOPENIUM_REDUCE_MOTION=1` animasyonu devre dışı
bırakır. `NOPENIUM_LARGE_POINTER=1` 128 DIP erişilebilirlik boyutunu
seçer. 30 Hz ve altındaki çıkışta büyük imleç 20 FPS kaynağını kullanır.

Çözümleme ve yeniden örnekleme bir işçi iş parçacığında çalışır. En fazla
iki kaynak çözücüsü tutulur. Eski istekler kuyruğa yığılmadan son istekle
değiştirilir. DRM imleç düzlemi desteklediği boyutlarda çift tampon
kullanır. Düzlem yoksa veya imleç sığmazsa kompozitör, sadece eski ve yeni
imleç alanlarının hasarını ana çıkışa yazar. Sabit imleç için animasyon
zamanlayıcısı durur.

## Doğrulama

- Paket referansı `python3 tools/unpack_ndc.py --verify --no-write --all-variants`.
- `make test-cursor` bağımsız C çözücüyü 860 paket özeti, bozuk girdiler,
  alfa temizliği, hotspot, faz ve hareket ayrımıyla sınar. Native yükleyici
  performans kaydı, Zstd açma ve yeniden örnekleme sürelerini ayrı yazar.
- QEMU’da bir yazılım imleci test imajıyla `tests/nopenium_qemu.py --orbit
  --home-only --cursor-probe` düz hareketi, sallamayı ve sakinleşmeyi
  gerçek evdev giriş yolundan sınar. `NOPENIUM_CURSOR_SOFTWARE=1` test
  imajında kompozitör yolunu seçer.
- Fiziksel GPU ve fiziksel fare **NOT TESTED**. QEMU çıktısı bu kabulün
  yerine geçmez.
