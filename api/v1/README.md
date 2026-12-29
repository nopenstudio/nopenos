# NopenOS API 1 · Genel amaçlı standart kütüphane

`src/` ve `include/` taşınabilir C11 çekirdeğidir. İsteğe bağlı `host/` adaptörleri
Linux, Android ve Windows servislerini bağlar. Android uygulaması ayrıca kendi girdisini,
çıktısını ve sanal alanını `npa_host` callback'leriyle sağlayabilir. Çekirdek tek başına
C standart kütüphanesi ve platformun matematik kütüphanesiyle bağlanır.

```sh
make api1 api1-test api1-sanitize
cmake -S api/v1 -B build/api1-portable -DNPA_BUILD_HOST=OFF
cmake --build build/api1-portable
```

Android'de CMake'e NDK'nın `android.toolchain.cmake` dosyasını, `ANDROID_ABI=arm64-v8a`
ve `ANDROID_PLATFORM=android-24` değerlerini ver. Windows'ta C11 atomiklerini destekleyen
bir toolchain seç. CMake, işletim sistemine uygun adaptörü seçer. `NPA_RUNTIME_DIR` değerini
NopenScript'in `Runtime/` dizinine ayarlamak ABI 1.1 sağlayıcılarını ve SDK çıktılarını da
derler. Aynı sağlayıcı tanımlayıcıları `npa_script_register` ile süreç içinde bağlanabilir
veya `npa_script_load` ile SHA-256 doğrulaması sonrası `.so` / `.dll` olarak yüklenebilir.
Paylaşılan kitaplık dağıtımında `nopen_api1_script` ve `nopen_runtime` bağımlılıklarını
platformun güvenilir yükleme konumunda bulundur.

## C çağıranları

- `<nopen_os_api1.h>` ana sözleşmedir. Tek tek modül başlıkları da doğrudan eklenebilir.
  `npa_create` ile VM veya uygulama başına bir bağlam oluştur. Bağlam ve değerler sahibi
  olan iş parçacığında kullanılır. `npa_cancel` başka bir iş parçacığından çağrılabilir.
- `npa_span` uzunluk taşıyan ödünç görünümdür. `npa_buf` için `npa_buf_free` çağır.
  `npa_string`, `npa_get`, `npa_pop`, `npa_peek`, anlık görüntüler ve ayrıştırıcı
  sahip olunan değer döndürür. `npa_at`, `npa_member` ve `npa_member_at` ödünç sonuç
  döndürür. Sahipliği paylaşmak için `npa_retain`, bırakmak için `npa_drop` kullan.
  Başarısız çağrının çıktı parametresi değişmez. Çıktı içindeki eski sahipliği çağıran temizler.
- Handle'lar bağlam içinde geçerlidir. Sürüm sayaçlı slotlar kapanan handle'ın tekrar
  kullanılmasını engeller. Koleksiyonlarda depolanan metin ve değişmez değerler paylaşılır.
  Koleksiyon anlık görüntüleri JSON'a verilebilir. Küme ve sözlük anahtarları UTF-8 yazıdır.
- `npa_open` host yetkisini bir kez sorar. Sonraki işlemler handle'ın türünü ve geçerliliğini
  sabit zamanda denetler. `npa_close` yerel erişimi geri alır. VM tarafında korumalı bir
  fiil açılırken ödünç Ref'in tam `POLICY_REQUEST` yolu doğrulanır. Hizmetlerin kapsamı
  uygulama oturumudur. Varsayılan host politikası ret ile başlar.
- `assets` ve `save` host'un seçtiği özel kök dizinlerdir. `save` mevcut alt dizinlerine
  yazabilir. Yollar göreli UTF-8 ve `/` ayrımlıdır. Mutlak yollar, boş ve ebeveyn bileşenler,
  aygıt adları, veri akışı sözdizimi ve bağlantı kaçışları reddedilir. POSIX adaptörü
  dizin tanıtıcılarından, Windows adaptörü göreli NT tanıtıcılarından yürür. Dosya
  güncellemesi aynı dizindeki geçici dosyayı yeniden adlandırır. POSIX, veriyi ve dizini
  eşzamanlar. Son dizin eşzamanlaması hata verirse yeniden adlandırma gerçekleşmiş olabilir.
  Host kökleri ve bunların üst dizinlerini dış süreçlerin değiştirmesine karşı korur.
- `GeçenMs` ve `GeçenMikrosaniye` bağlamın monoton başlangıcına göredir. `ŞimdiUtc`,
  Unix epoch'tan itibaren işaretli mikrosaniye döndürür. `Bekle`, konsol okuması ve
  dosya aktarımı iptali kontrol eder. Sleep dilimleri 1 ms, dosya aktarım dilimleri en çok
  64 KiB'dir. Kernel çağrısının içindeki süre ve Windows zamanlayıcı çözünürlüğü platforma bağlıdır.
- Metin sıfır tabanlı Unicode skalerleriyle işlenir. Türkçe büyük/küçük harf kuralları ve
  Unicode 15 eşlemeleri kullanılır. JSON UTF-8 doğrular, yinelenen anahtarları reddeder ve
  varsayılan olarak 4 MiB, 100.000 değer ve 64 iç içe kapsayıcı ile sınırlıdır. Tam sayılar
  mümkün olduğunda 64 bit olarak korunur. Kalan sayılar sonlu IEEE 754 double olarak işlenir.
- `<nopen_net_api1.h>` Faz 2 için bağlantı, aktarım, yoklama ve kapatma sözleşmesini içerir.
  `os.ag` politikası `os:ag` host yoluna bağlanır. Varsayılan sistem adaptörleri ağ erişimini reddeder.

## NopenScript ve Editor

`make api1-sdk` her `os.*` sağlayıcısının `.npm2` dosyasını ve
`build/api1-sdk/api1.editor.json` Editor kataloğunu üretir. Katalogun kaynak tanımı
[`sdk/modules.tsv`](sdk/modules.tsv) dosyasıdır. Derleyiciye kullanılan semboller
`--native-manifest build/api1-sdk/os.metin.npm2 --native-import Metin.uzunluk os.metin "metin uzunluk"`
biçiminde verilir. Korumalı üç açma fiili, aynı nominal tipte `os:sandbox` Ref'i alır.
Derleyiciye `--host-ref "Varlık Yetkisi" os assets 3 os:sandbox` ve çalıştırıcıya
`nopenruntime run --assets /uygulama/assets örnek.app` verildiğinde bu fiil salt okunur
varlık handle'ı döndürür. `save` ve `konsol` için host yolları sırasıyla `os:save` ve
`os:konsol`, karşılık gelen çalıştırıcı seçenekleri `--save` ve `--console` olur.

```nopenscript
Sürüm: Sistem'deki Sürüm.
Ölçü: "İzmir" ile Metin'deki Uzunluk.
Sözlük Alanı: Koleksiyon'daki Sözlük'teki Oluştur.
Sözlük Alanı, "şehir", "İzmir" >> Koleksiyon'daki Sözlük'teki Koy.
Kök: 9.0 >> Matematik'teki Karekök.
100 >> Zaman'daki Bekle.
Dosya Yolu: "alt", "veri.json" >> Yol'daki Birleştir.
Belge: "[1,true]" >> JSON'daki Ayrıştır.
Özet: "İzmir" >> Kodlama'daki SHA256.
```

NopenScript ABI 1.1'de sayı ve liste türleri ayrı imza yuvalarıdır. Katalog her çağrının
yuvalarını gösterir. Dosya ve koleksiyon handle'ları `Tam Sayı` olarak taşınır. Mantık
sonuçları 0/1 olarak, ikili tamponlar bayt listesi olarak taşınır. `JSON Ayrıştır`,
durumu koruyan bir veri handle'ı döndürür. `Alan`, `Öğe`, `Tür` ve `Değer`
ondan okur. Bir JSON nesnesi VM sınırında handle alır. `JSON Üret`, JSON ve koleksiyon
handle'larını kabul eder. `ListeÜret` ve tektür serileştiricileri değerleri doğrudan alır.
JSON null değerinin türü `null`, VM'deki değer görünümü boş listedir.

[JSON ve sözlük örneği](examples/json-sozluk.ns), [NBL ile SHA-256 ve atomik kayıt](examples/ozet-kaydet.ns)
ve [çekirdek modül örneği](examples/cekirdek.ns) test hedefinde gerçek paketlere derlenir.
`make api1-e2e` statik Runtime bağlarını sınar. `make api1-e2e-shared` ayrıca
paylaşılan NPM2 sağlayıcısını, SHA-256 eşleşme reddini ve bekleyen bir VM fiilinin iptalini sınar.
