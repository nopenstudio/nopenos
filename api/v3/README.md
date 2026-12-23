# NopenOS API 3

ABI 1.1 üzerinde 3 sağlayıcı / 15 kanonik boşluklu fiil. Birleşik SDK:
18 sağlayıcı / 205 fiil. API 1 ve API 2A'nın 15 NPM2 bildirimi bayt bayt aynıdır.
API 1 sürüm çıktısı ve ikili sözleşmeleri değişmez.

```sh
make api3-parser api3 api3-test api3-sanitize api3-e2e
```

NopenScript checkout'u `../NopenScript` yolunda veya `NOPEN_SCRIPT_DIR` ile
verilmelidir. Her işçi kendi `nopen_runtime_t` ve `nopen_api_ctx_t` örneğine
sahiptir. İşçi içinde standart süreç-geneli `demo` I/O kancaları kaydedilmez.
İşçiye dosya, konsol, rastgelelik veya başka işçi başlatma izni aktarılmaz.

## Çağrılar

| Sağlayıcı | Fiil | Argüman → sonuç |
|---|---|---|
| Görev | İşçi Başlat | paket adı → işçi |
| Görev | Mesaj Gönder | bayt, işçi → boş |
| Görev | Mesaj Al | işçi → yeni bayt |
| Görev | Sonuç Bekle | işçi → yeni bayt |
| Görev | İşçi Durdur | işçi → boş |
| Görev | Durum Sor | işçi → 0 çalışıyor / 1 bitti / 2 iptal / 3 hata |
| Döngü | Süre Kur | milisaniye → zamanlayıcı |
| Döngü | Aralık Kur | pozitif milisaniye → zamanlayıcı |
| Döngü | Olay Bekle | boş → zamanı gelen zamanlayıcı |
| Döngü | İptal Et | zamanlayıcı → boş |
| Döngü | Nazik Uyu | milisaniye → boş |
| Çekirdek | Sayı Al | boş → çevrimiçi mantıksal CPU sayısı |
| Çekirdek | Yapı Sor | boş → [CPU, sınıf, kapasite/frekans] satırları |
| Çekirdek | Görev Sabitle | yetki, işçi, CPU → uygulandı (0/1) |
| Çekirdek | Sabit Çöz | yetki, işçi → uygulandı (0/1) |

`--native-import "Görev.İşçi Başlat" os.gorev "işçi başlat"` ile içe aktarılır.
Bitişik API 3 sembolleri ve fiil takma adları derleyicide reddedilir. Eski fiiller
aynı adlarıyla korunur. Argümanlar mevcut dil sözleşmesinde virgülle gruplanır:

```nopenscript
İşçi: "hesapla.ns" >> Görev'deki İşçi Başlat.
Veri, İşçi >> Görev'deki Mesaj Gönder.
Yanıt: İşçi >> Görev'deki Sonuç Bekle.
İşçi >> Görev'deki İşçi Durdur.
```

C11 VM kaynak derlemez: `hesapla.ns` adı önceden derlenmiş `hesapla.app` paketine
çözülür. NopenOS host'u bu paketi `--assets DİZİN` kökünden mevcut, bağlantı ve
kök dışı yol reddeden dosya bağdaştırıcısıyla okur. Başlangıç kotası 8'dir;
gömülü host `npa3_policy.max_workers` ile 0–64 seçer. İşçi paketinin bağımlılıkları
API 1/2/3 yerleşik sağlayıcılarıyla sınırlıdır; harici .nbl veya eklenti yüklenmez.

İşçi içinden `0 >> Görev'deki Mesaj Al` ebeveynin mesajını alır;
`Veri, 0 >> Görev'deki Mesaj Gönder` ebeveyne gönderir. Son geçerli `os.bayt` tanıtıcısı taşıyan `tut` yayınının içeriği sonuç
olarak kopyalanır; böyle bir yayın yoksa boş bayt verilir. Sonuç yalnız başarılı tamamlanmada yayımlanır. `Mesaj Al` kapanmış boş
kutuda `NPA_EMPTY`, iptalde `NPA_CANCELLED` verir. Baytlar her yönde kopyalanır;
hiçbir VM/API nesnesi paylaşılmaz. İki posta kutusunun her biri en fazla 16.384
mesaj ve 64 MiB taşır; dolu kutu bloklamadan `NPA_LIMIT` verir. Tüketilen baytlar
çağıranın sahipliğindedir ve `Bayt.Kapat` ile kapatılır. Durdurulan işçi yuvası
yeniden kullanılabilir; nesil numarası eski tanıtıcının yeni işçiye erişmesini önler.

Döngü tek sahip iş parçacığında monoton saat kullanır. Aynı tarihteki olaylar
kuruluş sırasıyla döner. Aralık taşmaları birleştirilir. Sıfır aralık reddedilir.
Bekleyen zamanlayıcı yoksa `NPA_EMPTY` döner. İşletim sistemi beklemesi boşta
CPU döngüsü üretmez; iptal en fazla yaklaşık 20 ms dilimlerle izlenir. Ağ API 2B
bu depoda henüz yoktur; `npa3_policy.poll` kancası aynı sahip döngüsünde host ağ
hazırlık bekleyicisini bağlamak içindir, bir ağ sağlayıcısı uygulanmış değildir.

Sabitleme için hem host `--affinity` seçeneği hem tam
`POLICY_REQUEST os.gorev.cekirdek` gerekir:
`--host-ref "Çekirdek Yetkisi" os gorev.cekirdek 3 os:cekirdek`.
Host izni yoksa VM isteği reddeder. C kapısında izin yoksa veya OS isteği
desteklemiyorsa maske değiştirilmez ve 0 döner. Linux pthread affinity,
Android NDK r27d gettid/sched_setaffinity ve Windows SetThreadAffinityMask
bağdaştırıcıları ayrıdır. İlk maskeye geri dönüş desteklenir. Sysfs bilgisi yoksa
CPU sınıfı `Bilinmiyor` olur; SMT kardeşleri için ayrı hız iddiası yapılmaz.

Motorun Job System/Work Stealing havuzu bu API'nin kapsamında değildir.
Tüm host'lar `npa3_destroy` ile işçileri iptal edip birleştirdikten sonra Runtime
ve API bağlamını kapatır. C API sahip iş parçacığından çağrılır; yalnız atomik
iptal girişleri başka iş parçacığından güvenlidir.
