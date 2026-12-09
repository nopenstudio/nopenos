# Nopdroid · tarihsel BOOT TRACE betikleri

Eski proje adı: Nopen Android. Bu dizin 8 Aralık 2026 NA-004 deneylerinin **orijinal host üretim betiklerini** arşivler. Bash sözdizimi kontrolü altısı için PASS; GitHub geri okuması altısı için metin eşleşmesi PASS. Yeni üretim veya fiziksel flash yapılmadı.

| Betik | Tarihsel durum | SHA-256 (arşivdeki orijinal dosya) |
|---|---|---|
| [R1](nopen-boottrace-r1.sh) | PID1 ENTER fiziksel PASS | 4e8519713c47403a93ec1e6efa22f8d39c934b804dcfa1ae91ae61339211e667 |
| [R2](nopen-boottrace-r2.sh) | İlk derleme memset link FAIL, tarihsel | d28566d0fe8027cf14b25bcc86047a7ffd7aeb8d4e1fd5e4ee68cab9446c7050 |
| [R2 fix1](nopen-boottrace-r2-fix1.sh) | Build ve kalıcı kayıt PASS | f00c2284629884dea3cc2f7f7e1f4c971f0f25de38aacfffe51387dec29959ff |
| [R3](nopen-boottrace-r3.sh) | SELinux aşamasına kadar kayıt PASS | 63ecd75ea00d6cc5e866a9ac1cf12ea04c9589f7714cbc16409a2ccd6b94da4a |
| [R4](nopen-boottrace-r4.sh) | Build PASS, fiziksel marker yok; tarihsel | d2c37ee1758f188a8f3dc657ea18428071111117eda4f5076bb83b9be2c06573 |
| [R4B](nopen-boottrace-r4b.sh) | ELF düzeltmesi, fiziksel teşhis PASS, normal Android boot FAIL | be23b5f617aade8bd241f1342d115f99330af0f711523adce19ea067fe899294 |

Fedora, aarch64-linux-gnu-gcc, Python3, mkbootimg, unpack_bootimg, avbtool, cpio, gzip ve readelf gerekir. Yerel `~/NopenAndroid/NA-004-R2/nopen-shell/evidence/BOOT-TRACE.PX0FNl` girdileri ve sabit imaj hash'leri gerekir. Betikler özgün cihaz deneyine özeldir; cache bölümünün sabit kimliği/UUID denetimi korunur. Başka cihazlarda çalıştırılacak genel ROM üreticisi değildir. Boot imajı üretirler, flash yapmazlar. R2 ve R4 bilinen eski kusurları nedeniyle tekrar kullanılması önerilmez. AVB NONE paketleme üretim güvenliği veya OEM imzası değildir.

Çalıştırmadan önce bağımlılıkları, imajları ve hedef cihazı kontrol edin. R4B güncel tarihsel üretimdir; R5 henüz uygulanmadı. Ham firmware, ROM imajları, özel loglar, seri numaraları ve kullanıcı verisi burada yok. Nopen Shell standalone R1–R9 kaynaklarının tamamı erişilebilir yüklemelerde bulunmadığından bu arşiv yalnız altı gerçek BOOT TRACE betiğini içerir; eski tarihsel [Fedora komutları](../../android/NA-004-R2/reproduce-fedora.sh) ve [checkpoint](../NA-004-BOOT-TRACE.md) ayrıca korunur.
