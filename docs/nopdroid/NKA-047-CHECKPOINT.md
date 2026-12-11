# Nopdroid | NKA-047 araştırma ve mühendislik checkpoint'i

**Tarih:** 11 Aralık 2026  
**Durum:** OFFLINE DEVELOPMENT / REVIEW REQUIRED / NOT FOR FLASH  
**Kapsam:** NA-004 sonrası NKA-001–047 ve henüz sonucu alınmamış NKA-047R1.

Bu kayıt, yeni mühendislerin ve genç araştırmacıların projeyi devralabilmesi için başarıları, başarısız deneyleri, kanıtların sınırlarını ve sonraki kabul kapılarını bir araya getirir. ROM yayını veya fiziksel dağıtım onayı değildir.

## 1. Hedef ve mimari

Nopdroid, eski Nopen Android hattının devamıdır. NopenOS bağımsız işletim sistemi projesidir; Magma içerisinde Android desteği uzun vadeli mimari yöndür. Nopdroid'in ilk hedefi fiziksel cihazda Android ana ekranı, yetkili ADB, boot_completed ve en az 10 dakika kararlı çalışma; ardından tekrarlanabilir açılış ve donanım doğrulamasıdır.

- Hedef: Samsung Galaxy Tab A7 LTE SM-T507 (ortak gta4l recovery kimliği SM-T505), Snapdragon 662, Adreno 610, 3 GB RAM.
- Kernel: LineageOS kökenli 4.19.325-cip132-st16-perf-g3d7a3051bc3c. Güncel NKA çalışmalarında kernel ikilisi değiştirilmedi.
- Kullanıcı alanı: Android 10 / API29; tarihsel Q tabanlı Vendor/Product/ODM ile uyumluluk araştırması. Q, S ve LOS HAL/modülleri otomatik uyumlu değildir.
- İki ayrı derleme ortamı: genel ARM64 userdebug emülatör hattı ve hedef için ayrılmış aosp_arm64-user çıktı dizini.
- WSL ana derleme ortamı; Fedora gerektiğinde ayrı Linux/donanım laboratuvarı; Termux yardımcı ortam.
- Özgün girdiler korunur. Yerel çıktılar hash ile tanımlanır. Geçici kaynak değişiklikleri geri alınır. Native derlemelerde iki paralel iş, 25 GiB disk rezervi ve süre sınırı kullanıldı.

Tarihsel bağlam: [önceki checkpoint](NA-004-R5ABGH-CHECKPOINT.md), [boot trace](NA-004-BOOT-TRACE.md), [hibrit mimari](HYBRID-DIRECTION.md), [güvenlik sicili](security/README.md). Bu kayıt NopenOS mimari sözleşmelerini değiştirmez.

## 2. Başlangıç problemi

9 Aralık R5-AB fiziksel normal boot recovery'ye dönmüştü. Tarihsel kayıt first-stage, switch-root, second-stage ve SELinux yüklenmesini gösteriyordu. Son belirgin InitBinder işaretini PID1 sonlanması izledi. Kesin kök neden kanıtlanmadı.

BinderFS ile Android 10'un eski Binder aygıt yolları arasındaki uyumsuzluk güçlü hipotezdir. Init sıralaması, dinamik linker ve vendor uyumluluğu gibi alternatif nedenler dışlanmış değildir. Recovery'de BinderFS çalışması normal Android sürecinin erişim yetkisini veya açılışını kanıtlamaz.

## 3. NKA-001–039: araştırma geçmişi

Bu bölüm geçmiş mühendislik oturumlarının özeti ve mevcut GitHub kayıtlarına dayanır. Bu checkpoint hazırlanırken bütün eski ham raporlar yeniden erişilebilir değildi. Ayrıntılar yerel kanıt arşivinden doğrulanmalıdır.

| Aşama | Bulgular ve dersler |
|---|---|
| NKA-006/009 | Binder sürüm doğrulamasında başarısız FD ile devam etmeyen hata yönetimi; InitBinder çevresine aşama ve stat teşhisi. Mock testleri fiziksel kök nedeni kanıtlamaz. |
| NKA-011R1/012R1 | Stok Q ve tarihsel hibrit System/Vendor/Product/ODM karşılaştırmaları. Metadata VINTF başarısı kernel/runtime uyumunun yerine geçmez. |
| NKA-013/014 | FCM4 gereksinimleri ile kernel config karşılaştırması: RT_GROUP_SCHED ve SECURITY_PERF_EVENTS_RESTRICT karşılanmıyor. FCM matrisi gevşetilmedi. |
| NKA-016/017R1 | Yetkili recovery ortamında BinderFS gözlemi ve sınırlı sürüm sorgusu: protokol 8. Normal Android domain davranışı doğrulanmadı. |
| NKA-019–022 | Önceki geniş politika modelinin incelemesi, eski değiştirilmiş System hashtree uyumsuzluğu; sentetik AVB laboratuvarında doğru/yanlış anahtar ve değişmiş veri ayrımı. Yerel doğrulama cihaz güveni değildir. |
| NKA-024/026/027 | Native servis yöneticileri derlendi; kernel kaynak revizyonu ve toolchain araştırıldı. Kernel yeniden derlenmedi; kaynak-ikili yeniden üretilebilirliği kanıtlanmadı. |
| NKA-028–034 | Genel ARM64 System ve emülatör hattı. NKA-034 sys.boot_completed=1, zygote, system_server ve boot animation çıkışı raporlandı; Enforcing korunmuştu. Fiziksel cihaz, görsel kararlılık ve HAL kapsamı doğrulanmadı. |
| NKA-035/R1/R2 | İlk ext4 değiştirme yöntemlerinde external EA blok muhasebesi hataları bulundu. R2 yerinde yazma ve metadata koruma fixture'larını geçti; yedi native userdebug bileşeni çevrimdışı payload'a alındı. |
| NKA-036/037 | Init bağımlılıkları ve rc sıralaması incelendi; ayrı rc taslağı paketlendi; tarihsel CIL seti katı derlendi. |
| NKA-038/038R1 | Çevrimdışı BinderFS modelinde 1421 erişim kombinasyonu. Bu geniş model onaylanmadı. Sınırsız sediff yerine ölçülü sorgular kullanıldı. |
| NKA-039 | Boot header v2, ramdisk ve Init/Vendor charger tetikleyicileri çevrimdışı incelendi. Statik rc sırası tam runtime import zinciri değildir. |

Emülatör ile fiziksel tablet ayrı kanıt hatlarıdır. NKA-034 başarısı hedef GPU, kamera, ses, modem, FBE veya AVB başarısı değildir.

## 4. NKA-040–047: doğrudan incelenen terminal raporları

| Görev | Ölçülen sonuç | Sınır |
|---|---|---|
| NKA-040 | Yetkili ADB recovery, kernel 4.19.325, Enforcing, pil %89 ve Charging, verifiedbootstate orange, pstore boş. Tarihsel ramdisk /init 13.312 bayt R4B teşhis wrapper'ı. | Yeni aday açılmadı. Orange bağımsız güven zinciri onayı değildir. |
| NKA-041 | Özgün 2.132.496 bayt first-stage Init yeniden kullanıldı. Temiz ramdisk 13 → 12 kayıt; 11 kayıt, fstab ve üç AVB public key içeriği korundu. | Init'in tarihsel arşiv dışı kökeni kesinleşmedi. Boot imajı üretilmedi. |
| NKA-042 | BinderFS kaynak politikası generic userdebug ile derlendi (90,28 s); kaynak ve staging geri yüklendi (55,9 s). Hedef katı link exit 255. | Samsung Vendor ile neverallow çakışmaları. |
| NKA-043 | Yamasız userdebug aynı 40 neverallow imzasında başarısız; adayla ortak 40, aday/yamasız tekil fark 0. Ayrı user politika derlemesi 165,7 s, katı link 11,92 s, exit 0. Tarihsel platform CIL ve derlenmiş baseline hash'leri birebir eşleşti. | Yalnız politika modülü, tam System değil. |
| NKA-044 | user BinderFS aday derlemesi 150,99 s; Samsung Vendor katı link 11,82 s; ikisi exit 0. Sembolik TE +14/-0, genfs +4, permissive domain yok. | Sembolik kural sayısı efektif izin sayısı değil. |
| NKA-045 | Init, ARM64/ARM32 Libbinder: 7720/7720 adım, 396,51 s, exit 0. ELF yapısal farkı ve export kaybı yok. Init userdebug'a göre sigfillset importunu artık taşımıyor. | Statik envanter: 472 eski open tüketicisinden 5'inde search, 467 eksik; BinderFS allow tuple +975, node open farkı 0. |
| NKA-046 | Dört VNDK/APEX Libbinder varyantı: 1159/1159 adım, 156,58 s. Yedi user native dosya yeni ext4 payload'a entegre edildi; e2fsck beş aşama temiz. | Tarihsel init.rc ve platform policy bilerek değişmedi. Tam user System değil; runtime linker doğrulanmadı. |
| NKA-047 | Kaynak derleme 87,73 s, katı link 11,43 s, ikisi exit 0. 472/472 tüketicide statik search, eksik 0, +469 dizin erişim kombinasyonu; node open farkı yok; permissive yok. | Son değerlendirme exit 3: same_other_symbolic_rules=false, sembolik TE -4/+2. REVIEW REQUIRED. NKA-044'ten miras +975 tuple bu karşılaştırmayla onaylanmadı. |
| NKA-047R1 | Plan: mevcut derlenmiş politikalar arasında somut erişim farkı, yeniden derleme gerektirmeden. | Bu checkpoint sırasında rapor alınmadı; sonuç PENDING. |

### Araştırma dersi: doğru build variant

NKA-042/043 kontrollü negatif deneydir. Yamasız ve yamalı userdebug aynı 40 hata imzasına sahipti; user baseline tarihsel politika ile byte-identical oldu ve katı Vendor link geçti. Gözlenen çakışmalar build variant ile ilişkiliydi. Bu, BinderFS yamasının genel güvenliği veya fiziksel açılışı için kanıt değildir. Neverallow kaldırılmadı, permissive kullanılmadı.

### Araştırma dersi: NKA-047 exit 3

Derleyici kuralları birleştirdiğinde sembolik gösterim değişebilir. Bu farkın gerçekten eşdeğer olduğu henüz kanıtlanmadı. Kontrol hatası sessizce PASS'e çevrilmemelidir. R1 sonucu ve NKA-044'ten miras erişimlerin bağımsız incelemesi gereklidir. Statik search kapsamı çalışma zamanı SELinux/DAC/constraint/etiket doğrulaması değildir.

## 5. Kaynak ve artifact kimlikleri

Kaynak revizyonları (önceki oturum kayıtlarından; bu checkpoint sırasında yeniden checkout edilmedi):

| Kaynak | Commit |
|---|---|
| AOSP system/core | 1dea9a052b7f214c10a77d5ed6ffd3602722a817 |
| frameworks/native | 013eb744f289c70e6d3fe180500d9a414ac55539 |
| bionic | 290c0cb5044b643e5d6cbcb1a5b275541ca3a89e |
| system/sepolicy | 6ec9b2e9e20213a19f8a05d0c20e903399cfd581 |
| libvintf | b97e5e203e886abdad78f6589943262a3a4aa94a |
| build/make | 475fb5e5aa709812a799c2c411568b3cd12bf50e |
| Lineage kernel kaynak referansı | 3d7a3051bc3c0e4cfad81761ac00e4bfaedcfd05 |

Commit kimliği çalışma ağacındaki yerel yamaları kapsamaz. Kaynak yamaları ayrı sürümlenmelidir.

SHA-256 değerleri NKA raporlarında kayıtlı içerik kimlikleridir. Yerel ikililer repo ajanı tarafından doğrudan okunmadı. Hash eşleşmesi cihaz güveni değildir.

| Artifact | SHA-256 |
|---|---|
| Tarihsel boot (NKA-041 girdisi) | 0ef72db3d52f71d4c7ba572048e95bbbd123a9c7464edd58e8e7243d3ceec423 |
| Korunan kernel | 43abb9b3613c24af3820bc9b869b7fefa625d44aeb79a8adbd04b99c08d3c3f7 |
| Özgün first-stage Init | 47660a3844f92a4a4e7e25cb68a3a60c7a96d605a9517b320087ee7cf00d45a5 |
| NKA-041 clean ramdisk | f7b29c390ae8dab9ffb129fc79f7c5b563501ff2e1e93a038e8436754ba2ffa0 |
| NKA-043 user baseline CIL | ac972b66c4827c28149a8de84d2cf03dbd3b9698f6de99b5b4533535702c9880 |
| NKA-043 user baseline merged | bf5fe65f565231535995af155c128073cacdab49c26a6b4638cd5b5e5684e264 |
| NKA-044 platform CIL | d77659cfb3f294430564a4c65a1b80be540dc2843829834cea48cc681c51f4ca |
| NKA-044 merged policy | fde92f7cacf56e01c5566b60e0bc4830e4b81dbcbcad7c3ca0d2f8a8ce7cea92 |
| NKA-046 System ext4 (1.384.886.272 bayt) | 4dcbacfa27d1ecf1b997a7017fc08698c8f8c5cb5e14498f3d6745dcb51e8d1b |
| NKA-047 platform CIL | b1e74e3dac7d67bee2e385931715a8b8d43dacdae172f438800f98977845f243 |
| NKA-047 merged policy | 07639ebc41d45c2546b53e7ca85befb2154a372e56f0984ab66f926c41ea6fbf |

NKA-046 native manifest:

| System yolu | Bayt | SHA-256 |
|---|---:|---|
| system/bin/init | 726064 | e3a2783f65284c902d510c2065a426c160dfc1d6039abf3287632c9b586587d0 |
| system/lib64/libbinder.so | 638808 | ffba6f50fb25a5cf7f7c6e37251517b8002fbaf9712976b98bc4e4eac304130d |
| system/lib/libbinder.so | 437452 | 55cd873385fcf90dab7d9b54f4035a76b79a791d58eab53bf5b22a7fa1420fe0 |
| system/lib64/vndk-29/libbinder.so | 497952 | d1e8e77a9ef0d5759900404d396873b33cba23d14ef297e64dfd0fe55ad81921 |
| system/lib/vndk-29/libbinder.so | 345648 | c4c76945e8a52bd0f607187c976f9981935049d000206bc6876c8f936bf63e10 |
| system/apex/com.android.media/lib64/libbinder.so | 638808 | e88ae6267824a725d065c3a719f41f29d2046c702925ff54ee440257280b8d4a |
| system/apex/com.android.media.swcodec/lib64/libbinder.so | 497952 | b6749a318970058505a0699a4dc0c0a57538aab3513e1362d6eb9f3b359d75f2 |

Yedi dosyada ELF yapı farkı, export kaybı ve ek import raporlanmadı. Inode ve security.selinux xattr korundu. Ext4 4519/4576 inode, 321712/338107 blok. Bu imaj imzalı dağıtım ürünü değildir.

## 6. Açık kabul kapıları

| Kapı | Durum | Gerekli kanıt |
|---|---|---|
| Kaynak politika ve tarihsel Vendor katı link | PASS (NKA-047) | Aynı girdilerle tekrar üretilebilirlik |
| Politika kapsamı | REVIEW REQUIRED | R1 somut farkı, miras izinler, constraints, ioctl, etiketler, gerçek erişim yolları |
| Native System | OFFLINE PASS | Runtime linker namespace/APEX uyumu ve tutarlı kaynak tabanlı paketleme |
| Temiz first-stage | COMPONENT ONLY | Köken, runtime ve tutarlı boot seti |
| Kernel FCM | BLOCKED | RT_GROUP_SCHED ve SECURITY_PERF_EVENTS_RESTRICT gereksinimlerinin desteklenen platform/kernel eşleşmesiyle karşılanması |
| AVB cihaz güveni | BLOCKED | Desteklenen imzalama/dağıtım modeli, bağımsız güven kökü, bütünlük ve rollback doğrulaması |
| Fiziksel normal boot | NOT TESTED (güncel aday) | boot_completed, ana ekran, yetkili ADB, 10 dakika stabilite ve tekrar açılış |
| HAL ve şarj | NOT VALIDATED | GPU, ses, kamera, ağ, pil/charger ayrı testleri |
| Yayın güvenliği | NOT RELEASE READY | Güncel güvenlik yamaları, veri güvenliği, tehdit incelemesi ve yayın onayı |

Sonraki adım: NKA-047R1 raporunu incele; onaylanmamış miras izinleri değerlendir; rc, platform policy ve native parçaların tutarlı kaynak tabanlı entegrasyonunu planla. FCM ve cihaz güven zinciri çözülmeden fiziksel dağıtım onayı yoktur. Kernel değişikliği ayrı karar gerektirir. BL/CP/TEE/PIT/EFS ve rollback korumasına dokunulmaz. Güvenlik kontrolleri kaldırılmaz. Aynı pahalı derlemeyi değişmeyen girdilerle gereksiz yere tekrarlama.

## 7. Şarj ve görsel çalışmalar

Kablo takıldığında kapalı cihazın recovery'ye dönmesi kullanıcı gözlemidir. NKA-040 recovery'de şarj olduğunu doğruladı; normal Android charger ekranını doğrulamadı. Şarj modu ayrı kabul senaryosudur. Nopdroid animasyon tasarımları prototiptir; gerçek pil yüzdesi, ekran çözünürlüğü, ekran kapanması ve native entegrasyon testleri açık. MP4 prototip, ROM entegrasyonu değildir.

## 8. Yeni mühendisler ve araştırmacılar için yöntem

1. Hipotez, gözlem ve sonuç ayrı yazılır. Bir log satırı kesin kök neden değildir.
2. Kontrollü deney kurulur: NKA-043 gibi önce yamasız baseline, sonra tek değişken. Negatif sonuçları sakla.
3. Derlenebilirlik, neverallow, permissive domain kontrolü ve efektif izin incelemesi ayrı kapılardır. Kural sayısı güvenlik metriği değildir.
4. ELF statik uyum, runtime linker namespace ve HAL uyumunu tek başına kanıtlamaz.
5. Dosya sisteminde içerik kadar inode, sahiplik, mode, SELinux xattr ve blok muhasebesi önemlidir. Başarısız fixture'ı gizleme.
6. SHA-256 içerik kimliği; AVB hashtree veri bütünlüğü; bağımsız güven kökü yetkilendirme hakkında farklı kanıtlardır.
7. Kaynak revizyonu, yerel patch, build variant, hedefler, çıktı hash'i, exit code, süre ve test kapsamını kaydet.
8. Ayrı OUT_DIR, incremental build ve sınırlı analiz ile kaynak bütçesini koru.
9. Fiziksel test yalnız yetkili laboratuvar cihazında, güvenli ve desteklenen dağıtım kapıları tamamlandıktan sonra yapılır.
10. Bir başarı başka bir katmanın başarısı olarak sunulmaz. Emülatör boot'u, recovery gözlemi, statik link ve fiziksel Android boot farklıdır.

Terimler: Binder Android IPC mekanizması; BinderFS aygıtları sunan dosya sistemi; SELinux zorunlu erişim denetimi; neverallow derleme kısıtı; VINTF/FCM platform-vendor uyumluluk sözleşmeleri; VNDK vendor arayüz kitaplıkları; APEX platform bileşen paketleme biçimi; AVB doğrulanmış açılış; ext4 dosya sistemi; pstore kalıcı crash kaydı.

## 9. Kanıt defteri ve sınırlamalar

11 Aralık tarihli doğrudan incelenen raporlar:

| Rapor | Kayıt zamanı | Sonuç |
|---|---|---|
| NKA-040 | 14:13:42 | FIRST_STAGE_EVIDENCE_READY |
| NKA-041 | 14:16:09 | CLEAN_RAMDISK_COMPONENT_PREPARED_NOT_FOR_FLASH |
| NKA-042 | 14:20:09 | SOURCE_POLICY_BUILT_OFFLINE_NOT_FOR_FLASH; strict link 255 |
| NKA-043 | 14:27:06 | USER_BASELINE_LINKS_OFFLINE |
| NKA-044 | 14:32:33 | USER_CANDIDATE_STRICT_LINK_PASS_OFFLINE |
| NKA-045 | 14:38:58 | USER_NATIVE_CORE_BUILT_NOT_FOR_FLASH |
| NKA-046 | 14:49:16 | USER_NATIVE_FILESYSTEM_READY_NOT_FOR_FLASH |
| NKA-047 | 14:55:51 | DIRECTORY_CONTRACT_REVIEW_REQUIRED; exit 3 |
| NKA-047R1 | — | PENDING |

Saatler rapor dosyası adlarından alınmıştır; tamamlanma saati olarak yorumlanmamalıdır. NKA-001–039 tarihsel özetlerinin bütün ham kayıtları yeniden incelenmedi. Bu commit ikili, firmware, ham özel log, cihaz seri numarası, kişisel dosya yolu, özel anahtar veya uygulanabilir dağıtım betiği içermez. Yerel raporların kişisel veriden arındırılmış kanıt paketleri ve sürümlenmiş kaynak yamaları ayrıca arşivlenmelidir. Bu doküman tek başına bağımsız bir yeniden üretim paketi değildir.

## 10. NKA-047R1 ek sonuç (11 Aralık 2026)

15:00:08 raporu sonradan incelendi. INCREMENTAL_DIRECTORY_DELTA_PASS_OFFLINE, exit 0, 2,0 s. NKA-044 → NKA-047: 4 kaldırılan/2 eklenen sembolik kuralın değişim evreni 947 tuple; koşulsuz somut fark yalnız 467 dir:search eklemesi, 0 kaldırma. Yukarıdaki PENDING durumu bu sonuç için tarihsel kalmıştır. İlk 975 BinderFS erişim kombinasyonu henüz onaylanmadı; sonuç tam efektif politika eşdeğerliği veya runtime yetkilendirme değildir. FCM, AVB ve fiziksel açılış kapıları değişmedi. Yeniden derleme, imaj değişikliği ve cihaz işlemi yapılmadı.
