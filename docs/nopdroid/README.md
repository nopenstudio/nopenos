# Nopdroid (eski adı: Nopen Android)

**Kayıt:** NOPDROID-001 · 9 Aralık 2026 · Proje geçmişi ve güncel yön  
**Durum:** DEVICE BRING-UP / DIAGNOSTIC / NOT RELEASE-READY.

Nopdroid, önceki Nopen Android deneyinin yeni adıdır. NA-001…NA-004 ve yerel `~/NopenAndroid` yolları tarihsel kimlik olarak korunur. NopenOS ana projesi ayrı kalır; Android'in NopenOS/Magma içerisinde desteklenen bir platform olması uzun vadeli mimari yöndür. Bu kayıt ROM yayınlama, ürün sürümü ilanı veya fiziksel flash yetkisi değildir.

## Tarihsel kaynaklar

- [NA-004-R2 checkpoint (7 Aralık)](../android/NA-004-R2/CHECKPOINT.md): NA-001 cihaz envanteri, NA-002 AOSP, NA-003 entegrasyon, R2.3 hibrit imaj ve USB/recovery geçmişi.
- [R3–R5-A checkpoint](../android/NA-004-R2/R3-R5A-CHECKPOINT.md): ilk fiziksel deneyler, minimal PID1, eski R5-A. Bu tarihsel R4-B, sonraki BOOT TRACE R4B ile aynı deney değildir.
- [NOS-ARCH-001](../architecture/NOS-ARCH-001.md) ve [NOS-ARCH-002](../architecture/NOS-ARCH-002.md): mevcut NopenOS mimari sözleşmeleri korunur.
- [8 Aralık deney ve kanıt defteri](NA-004-BOOT-TRACE.md).
- [Hibrit mimari yönü](HYBRID-DIRECTION.md).
- [BOOT TRACE üretim betikleri](scripts/README.md).

## Cihaz ve öncelik

Samsung Galaxy Tab A7 LTE **SM-T507** (LineageOS ortak gta4l kimliği recovery'de SM-T505 olarak görünüyor; kullanıcı fiziksel modeli SM-T507 olarak doğruladı). Snapdragon 662, Adreno 610, 3 GB RAM. Bootloader T507JXS7CXG1 / binary 7; mevcut deneyde LineageOS Android 16 kökenli 4.19.325-cip132-st16-perf-g3d7a3051bc3c kernel/DTB, Android 10 (API29) tabanı ve karma vendor kullanılıyor. Android 16 etiketi kernelin ana sürümünün 16 olduğu anlamına gelmez. Kesin kaynak revizyonu ve kullanıcı alanı bileşenlerinin tam uyumu açık.

**Birincil hedef:** Android ana ekranına ulaşmak, kendiliğinden reboot olmamak, ADB erişimi ve tekrarlanabilir açılış. 10 dakikalık kararlı çalışma önerilen ilk kabul kapısıdır. Performans, GPU hızlandırma, kamera, ses, ağ ve ek platform desteği ilk açılışın önünde değildir. Enforcing ve gerçek kullanıcı veri güvenliği yayın için zorunludur; tanısal deney başarıları yayın onayı değildir.

## Stok ROM referansı

7 Aralık'taki mevcut GitHub kaydı, şu iki paketin daha önce yerel WSL üretiminde bulunduğunu kaydediyor:
- SAMFW.COM_SM-T507_TUR_T507JXU2ATL1_fac.zip (Android 10/Q, binary 2).
- SAMFW.COM_SM-T507_TUR_T507JXS7CXG1_fac.zip (Android 12/S, binary 7).

9 Aralık itibarıyla yerel dosyaların halen mevcut olduğu yeniden kontrol edilmedi. Önce yerel envanter/hash, gerekirse yeniden edinim. Drive'da Nopen Studio/Nopen Android klasöründeki firmware-inventory.json, source-inventory.json, NA-001-stock-q.txt ve NA-001-link-audit.json önceki arşivlerdir; ilgili klasörde ROM imajı görülmedi. Üç referans ayrı tutulur: Q stok ve AOSP10, S stok donanım referansı, LOS16 kernel/modül kaynağı. Stok ROM'dan firmware, HAL, init, VINTF, SELinux, DTB/DTBO, modül ve bölüm yapısı çıkarılabilir; ikili sürücüler kaynak kodu değildir. Q/S modülleri LOS kernelinde otomatik uyumlu değildir. Android 12 HAL'leri Q ile körlemesine karıştırılmaz. BL/CP/TEE/PIT/EFS/rollback korumasına dokunulmaz. İlk iş salt okunur karşılaştırmadır.


## Güncel checkpoint · 11 Aralık 2026

[NKA-047 araştırma ve mühendislik checkpoint'i](NKA-047-CHECKPOINT.md) güncel devam noktasıdır. Genel ARM64 emülatöründe boot_completed gözlendi (NKA-034); hedef user politika varyantı tarihsel baseline ile birebir eşleşti (NKA-043); yedi native bileşen çevrimdışı System payload'ına entegre edildi (NKA-046). Temiz ramdisk ayrı bileşendir. NKA-047 katı politika derlemesi başarılı ancak son kapsam değerlendirmesi exit 3; NKA-047R1 sonucu bekleniyor. FCM, cihaz AVB güven zinciri ve fiziksel normal boot açık. **Dağıtım onayı yok.** Yeni mühendisler önce bu kaydı okumalıdır; aşağıdaki eski checkpoint tarihsel olarak korunur.

## Güncel checkpoint · 9 Aralık 2026, gece

[R5-ABGH checkpoint](NA-004-R5ABGH-CHECKPOINT.md) ve [yeniden kullanılabilir salt okunur denetim araçları](scripts/na004-audit/README.md). R5-AB fiziksel boot gözleminde init yaklaşık 5,67 saniyede sona erdi; BinderFS uyumsuzluğu hipotezi için çevrimdışı R5-ABGH adayı hazır. Fiziksel test yapılmadı. AVB hashtree FAIL, cihaz güven zinciri BLOCKED, SELinux farkı 37/38 (allowxperm eksik). Sonraki aşama 45D/45G; aşağıdaki eski R5 planı tarihsel olarak korunmuştur.

## Sonraki aşama: R5 (önerilen NOPEN SECURITY INTEGRATION)

1. Kullanılan Android 10 CIL politikasını ve gerçek kernel kaynak revizyonunu doğrula.
2. R4B kayıtçısının SELinux yükleme sonrası erişimlerini bağımsız bir kanalla ölç; AVC/errno ve PID1 geçişlerini yakala. Kayıt kaybı Android çökmesi ile aynı şey değildir.
3. Nopen Shell/Trace için ayrı, en az ayrıcalıklı domain ve etiketler tasarla; erken boot kayıtçısı ile normal init servisi geçişini ayır. Enforcing, neverallow ve veri güvenliği korunacak; gerekirse yalnız geliştirme ortamında kontrollü karşılaştırma.
4. Init fatal/reboot/second_stage, vendor/kernel ABI, FBE/Keymaster, VINTF ve modül/firmware uyumu doğrulanacak.
5. Android'i ayağa kaldır, sonra güvenlik borcunu ve performansı ölçüp gider.

Mevcut cihazı veya arşivi değiştiren bir fiziksel işlem bu kayıt kapsamında yapılmadı. Kullanıcı terminali ve önceki kayıtlar kaynak; yerel imajlar GitHub ajanı tarafından okunmadı. Ham firmware, özel loglar ve cihaz kimlikleri paylaşılmaz.

## NPSR güvenlik yama sicili

[NPSR-001](security/README.md): Android 10–18 kaynak indeksi, 88 aylık inceleme takvimi ve güvenlik/ürün politikası ayrımı. İlk kayıt; CVE bazında inceleme ve backport henüz tamamlanmadı. NA-004 fiziksel dağıtım kapılarını değiştirmez.
