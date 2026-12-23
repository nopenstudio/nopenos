# API 3 doğrulama kaynakları

- Sözleşme: NS-API3-EMIR-01, API 1/2A ve ABI 1.1 dondurması.
- Kanonik katalog: api/v3/sdk/modules.tsv; birleşik SDK 18 sağlayıcı, 205 fiil.
- Ayrıştırıcı kapısı: NopenScript/Tests/api3-spaced-verbs.py (6 PASS).
- Bellek/izolasyon: api/v3/tests/core.c; 8 gerçek VM, 10.000 mesaj çevrimi;
  ASan/UBSan/LSan ve TSan PASS. TSan derlemesinde mevcut API 1 POSIX
  bağdaştırıcısının GCC maybe-uninitialized uyarısı hata olmaktan çıkarıldı;
  çalışan testte yarış raporu yok. Başlangıç öncesi iptal, boş kutuda durdurma ve zamanlayıcılar.
- Gerçek host: api/v3/tests/e2e.py; NopenOS .app işçi, sonuç, zamanlayıcı,
  topoloji, bitişik ad reddi ve POLICY_REQUEST varsayılan ret PASS.
- Android: NDK r27d arm64-v8a C11 çekirdek temiz çapraz derleme PASS.
- Linux-Zen 7.3.9 QEMU pid=1, Windows smoke ve cihazdaki Android smoke henüz
  doğrulanmadı. Bu nedenle iş emrinin tüm DoD kapıları geçilmiş sayılmaz;
  main dalına birleştirme yapılmaz.
