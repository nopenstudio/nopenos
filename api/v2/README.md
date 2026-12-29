# NopenOS API 2A

`<nopen_os_api2.h>` mevcut API 1 başlıklarını içerir ve aynı `nopen_api_ctx_t`
örneğini kullanır. API 1'in 9 NPM2 bildirimi, 110 fiili ve `Sistem'deki Sürüm`
çıktısı korunur. NopenScript'te `Sistem'deki ApiUyumluluğu` ve C'de
`npa2_version()` API 2A desteğini bildirir.

## Derleme

```sh
make api2-test api2-sanitize api2-sdk
make api2 api2-e2e
```

`make api2` statik kütüphaneyi, paylaşılan kütüphaneyi ve altı ABI 1.1 NPM2 sağlayıcısını
`build/api2/` altında üretir. CMake ile `api/v2/` dizinini doğrudan derlerken
`NPA_RUNTIME_DIR` değerini NopenScript'in `Runtime/` dizinine vererek bağlama
katmanını ekle. Salt C11 çekirdeği için `-DNPA2_BUILD_HOST=OFF` kullanılabilir.
Windows bağdaştırıcısı sistemin BCrypt kitaplığını kullanır. POSIX/Android
bağdaştırıcısı işletim sisteminin rastgelelik ve saat servislerini kullanır.
Python standart kitaplığıyla yapılan tel uyumluluğu kontrolleri yalnız
test sırasında çalışır.

`make api2-sdk`, eski ve yeni `.npm2` dosyalarıyla birleşik
`build/api2-sdk/api2.editor.json` kataloğunu üretir. Bir NPM2 fiilini
`--native-manifest build/api2-sdk/os.bayt.npm2 --native-import Bayt.metinden os.bayt "bayt metinden"`
ile bağla. SDK kataloğundaki her sağlayıcı ve fiil aynı çalıştırıcıda doğrulanır.

Gömülü host, paylaşılan `nopen_api2_script` kitaplığını bağlayarak altı
sağlayıcıyı `npa2_script_register` ile aynı bağlama kaydedebilir. Bu giriş
noktası ABI 1.1 iptalini de bağlar.
NopenScript `8654bc9` Linux yükleyicisinde art arda yapılan ayrı `.so`
yüklemeleri ikinci sağlayıcının adı için NPM2 eşleşme hatası üretebilir.
Aynı süreçte birden çok sağlayıcı için birleşik SDK girişini kullan.

| Sağlayıcı | Örnek |
|---|---|
| `os.bayt` | `Tampon: "İzmir" >> Bayt'taki Metinden.` |
| `os.sikistirma` | `Paket: Tampon ile Sıkıştırma'daki GzipSıkıştır.` |
| `os.kripto` | `Özet: Anahtar, Tampon >> Kripto'daki HMACSHA256.` |
| `os.desen` | `Kural: "[A-Z]{2,4}" >> Desen'deki Derle.` |
| `os.gunluk` | `Saat: Ölçüm'deki KronometreBaşlat.` |
| `os.depo` | `Alan: Kayıt Yetkisi, "uygulama.nkv" >> Depo'daki Aç.` |

[Kripto ve depo](examples/kripto-depo.ns) ile [arşiv ve desen](examples/arsiv-desen.ns)
örnekleri gerçek `.app` paketlerine derlenir.

## Davranış ve sınırlar

- Bayt dilimleri aynı yazılabilir belleği paylaşır. Kopya bağımsızdır. Bağlamda
  bayt tamponları ve dilim tanımlayıcıları toplam 64 MiB ile, bir tampon 16 MiB
  ile sınırlıdır. NopenScript ikili fiillerinde endian argümanı `0` (little)
  veya `1` (big) değerini alır. `U64`, ABI 1.1 `Tam Sayı` değerinin 64 bit
  desenini kullanır. `F32` yazımında sonlu taşma reddedilir.
- DEFLATE kodlayıcısı sabit Huffman ve saklama blokları üretir. Açıcı ayrıca
  dinamik Huffman bloklarını okur. Gzip, CRC ve boyutu doğrular ve birleştirilmiş
  üyeleri destekler. ZIP klasik tek parçalı `store` ve `deflate` girişlerini
  destekler. `ZipYaz` arşivi bayta çevirir, `ZipAç` baytı doğrulayıp indeksler.
  ZIP64, şifreli girişler, bağlar ve birbirinin üstüne binen yerel kayıtlar
  reddedilir. Açma işlemlerinde çağıranın tavanı, 16 MiB genel tavan ve sıkışmış
  boyutun 256 katı artı 32 KiB oran tavanı uygulanır.
- Kripto anahtarı 32 bayt ve nonce 12 bayttır. Çağıran aynı anahtarla nonce
  tekrarını önler. `Şifrele` ve `Çöz` AAD alır. `ŞifreleSade` ile `ÇözSade`
  boş AAD kullanır. Paket, şifreli metnin ardına 16 baytlık etiket ekler.
  Çözme, düz metni ayırmadan önce etiketi doğrular. `Kripto.aç`, `os:kripto`
  yetkisi ve çalıştırıcıda `--random` ister. Rastgelelik kaynağı kullanılamazsa
  fiil hata döndürür. PBKDF2 çıktı tavanı 4096 bayt, toplam PRF iş tavanı
  10 milyon çağrıdır.
- Desen, UTF‑8 skalerleri üzerinde Thompson NFA yürütür. Arama en soldaki
  başlangıcın en uzun eşleşmesini seçer. `EşleşirMi` girdinin tamamını sınar.
  `Ara` ve `TümünüBul` eşleşmeleri `[bayt konumu, bayt uzunluğu, metin]`
  olarak taşır. `Değiştir` sabit metin ekler ve `Böl` ayraçları çıkarır.
  `\d`, `\w` ve `\s` ASCII sınıflarıdır. Derleyicinin desen, durum, yuvalama ve
  yineleme bütçeleri vardır. Tek arama girdi uzunluğundan bağımsız çalışma
  belleği kullanır. Çoklu işlemler her bayt konumu için 32 bit son konum tutar.
- Günlük kayıtları en eskiden yeniye `[monoton nanosaniye, seviye, kategori,
  mesaj]` biçimindedir. Varsayılan seviye Bilgi'dir. Tam halka tamponu en eski
  kaydı bırakır. Kronometre nanosaniye ve mikrosaniye döndürür. Ölçüm çözünürlüğünü
  host saati belirler.
- `Depo.aç` için `--host-ref "Kayıt Yetkisi" os save 3 os:sandbox` ve çalıştırıcıda
  `--save DİZİN` gerekir. Değerler ikili, anahtarlar UTF‑8'dir. Bir dosyayı aynı
  anda tek yazıcı kullanır. `TopluKaydet`, `Sıkıştır` ve başarılı `Kapat` eski
  anlık görüntüyü atomik olarak değiştirir. Açık bir deponun bağlamı kapatılırsa
  henüz yayımlanmamış değişiklikler bırakılır. Biçimin sürümü, boyutu, sıralı
  anahtarları ve CRC32'si açılışta doğrulanır.
