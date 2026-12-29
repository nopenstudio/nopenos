# NopenOS API 4 · Taşınabilir kabuk ve Üs

API 4, NopenScript SDK kataloğuna dört sağlayıcı ve 49 fiil ekler. Birleşik katalog 20 sağlayıcı ve 273 fiil içerir. API 1, 2A ve 3.5'in 16 NPM2 dosyası yeniden kodlanmadan kopyalanır. Birleşik manifestlerin baytları v2 SHA-256 mühür listesine bağlıdır.

| Sağlayıcı | SDK yüzeyi | İzin | Fiil |
| --- | --- | --- | ---: |
| `os.dosya.sistem` | Dizin, Dosya Sistemi | `os:dosya:sistem` | 15 |
| `os.surec` | Süreç, Ortam | `os:surec` | 15 |
| `os.ucbirim` | Uçbirim | `os:ucbirim` | 7 |
| `os.us` | Üs | `os:us` | 12 |

[Fiiller, NPM2 imzaları ve sözlük](sdk/modules.tsv) ayrı tutulur. Runtime politikaları `os` kökünde `dosya.sistem`, `süreç`, `uçbirim` ve `üs` yollarına bağlanır. NPM2 tür ve politika yolu ayrı biçimlere sahip olduğundan dosya yetkisinin nominal tür adı `os:dosya sistemi` şeklindedir. Yayımlanan fiiller v2 kataloğunda yer alır. NPM2 dosyaları bu adlarla yeniden üretilir.

## İlk oturum

Aşağıdaki örnek, NopenScript `main` derleyicisi ile iki NopenScript paketini üretir. Derleyici ve Runtime kaynakları bağımlılık olarak okunur.

```sh
make api4 NOPEN_SCRIPT_DIR=../NopenScript
build/nopenruntime run --shell --fs-root /path/to/workspace \
  --exec-allow /usr/bin/echo build/kabuk.app
```

`kabuk.app` NopenScript içinde komutları seçer, geçmişi ve son çıkış kodunu tutar. `yardım`, `konum`, `git`, `liste`, `oku`, `yaz`, `ortam`, `geçmiş`, `temizle` ve `çıkış` yeni süreç başlatmaz. `çalıştır /usr/bin/echo örnek` açık bir program yolu ve argüman listesi kullanır. İlk kabuk sözcükleri boşluklarda ayırır. Alt süreç çağrısında tırnak işleme, glob ve ikame uygulanmaz. Diziler üzerinden çağıran SDK istemcileri içinde boşluk bulunan argümanı tek öğe olarak gönderebilir. Betik SDK'sında başlatılamayan komut sıfır süreç handle'ı döndürür ve oturum sonraki komutu bekler.

Her API 4 oturumu ayrı `nopen_api_ctx_t` bağlamında çalışır. API 4 handle türleri 96–100 aralığındadır. Dosya işlemleri geçerli dizini bağlamda saklar. `--fs-root` ile başlangıç kökü bir dosya tanıtıcısına sabitlenir. Bileşen çözümü sembolik bağları izlemez ve `..` kökün üstüne çıkamaz. Dosya yazımı aynı dizindeki geçici dosyadan atomik ad değiştirme yapar. Bir okuma veya yazma en fazla 1 MiB aktarır.

Süreç bağlamı bir ortam tablosuyla başlar. `Ortam` fiilleri yalnızca bu tabloyu değiştirir. Linux başlatıcısı ELF dosyasını açıp `fork` ve açık `argv` ile `fexecve` kullanır. `--exec-allow` gerçek yol ile dosya kimliğini sabitler. Alt süreçlerin çalışma dizini çocuk içinde ayarlanır. Bir `--fs-root` bağımsız çalıştırılan bir ikilinin işletim sistemi erişim izinlerini değiştirmez. API 4 dosya yetkisi ve süreç yetkisi ayrı sınırlandırılır.

Uçbirim ham modu yerel TTY'ye uygular ve kapatırken eski ayarları geri yükler. Pipe ortamı belirlenimli 24 × 80 boyut döndürür. Boşta `poll` bekler. Bağlam iptali ayrı uyandırma tanıtıcısı kullanır. Ctrl+C, etkin alt süreç grubuna `SIGINT` iletilmesine ve kabuğun sonraki satırı beklemesine yol açar.

## Üs oturumu

Üs paketi ayrı bir `POLICY_REQUEST` ile bağlanır. VM politikaları program başlamadan doğruladığından standart paket için Üs yetkisi gerekmiyor.

```sh
nopenruntime run --console --terminal --us /path/to/kabuk-us.app
```

Bu çağrı NopenOS yönetici oturumunda kullanılır. C sağlayıcısı gerçek Nopenium yönetici aracını yerel sokette arar ve root eş kimliğini kontrol eder. Desteklenmeyen hostta `E_UNSUPPORTED_HOST`, yetki olmadan `E_DENIED` döner. Bir yönetici betiği açılırken normal root dosya veya süreç yetkisi verilmez.

`ortam durum`, `süreçler`, `servis durum`, `dondur PID`, `uyandır PID` ve `kritik` komutları mevcuttur. Kritik istek bağlama ait bir bilet oluşturur. Biletin süresi 45 saniyedir. `onayla ID` ve `iptal` ayrı adımlardır. PID 1 uygulama yönetimi grubuna dahil edilmez. Ayrıcalıklı kapatma ve yeniden başlatma, yönetici aracının yalnızca açık bilet onayıyla kabul ettiği sistem istekleridir.

## Platformlar ve doğrulama

Linux x86-64 yerel C11, Clang ve NopenScript E2E koşularının hedefidir. Android API 28+ için POSIX CMake hedefi ayrıdır ve Android derlemesi bu doğrulamada çalıştırılmadı. Windows için `CreateProcessW` ve uçbirim adaptörleri bu sürümde yer almıyor. Üs gerçek NopenOS yönetici aracına özgüdür.

```sh
make api4-test api4-sanitize api4-e2e NOPEN_SCRIPT_DIR=../NopenScript
make CC=clang BUILD_DIR=build/clang-api4 api4-test
python3 scripts/ns-style-check.py --self-test
python3 scripts/ns-style-check.py
cmake -S api/v4 -B build/cmake-api4
cmake --build build/cmake-api4
ctest --test-dir build/cmake-api4 --output-on-failure
```

Linux C testlerinde Üs için izole sahte IPC eşine bağlanılır. Testlerde gerçek kapatma veya yeniden başlatma işlemi uygulanmaz. `api4-e2e` gerçek `kabuk.app` paketini normal ve bellek denetimli Runtime ile çalıştırır, sonra 16 alt katman manifestini ve birleşik v2 mühürlerini doğrular.
