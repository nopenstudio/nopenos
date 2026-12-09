# NOPEN STUDIO | NopenOS mimari sözleşmesi

**Kayıt:** NOS-ARCH-001 · R1  
**Tarih:** 5 Aralık 2026  
**Karar:** OWNER APPROVED / ARCHITECTURE BASELINE  
**Uygulama durumu:** PLANNING — üretim geliştirmesi başlamadı.

Üst yönetim, üç katmanlı NopenOS mimarisini ve bu görüşmede sunulan güvenlik, modülerlik, çekirdek, performans ve kurtarma önerilerinin tamamını kabul etti. Bu belge kabul edilen mimari yönü kaydeder; henüz ölçülmemiş performans iddiası, bitmiş ürün veya belirli bir uygulama tekniğinin kesin seçimi değildir.

## 1. Kimlik ve temel ilkeler

NopenOS, Linux çekirdeği üzerinde kendi çalışma ortamı, uygulama ekosistemi, sistem kütüphaneleri ve güvenlik yönetimi bulunan bir işletim sistemi olarak tasarlanır. Nopen Script v6.0 ve Nopen Runtime, Nopen uygulama ekosisteminin temelidir. Linux çekirdeğini sıfırdan yeniden geliştirmek amaç değildir.

- Üç ana katman: **Çekirdek → Magma → Kabuk**. Magma içindeki Core/Environments ayrımı yeni bir ana katman değildir.
- **Merkezi yönetim, dağıtılmış yürütme.** Tek bir global Runtime süreci, global kilit veya her işlem için merkezi IPC zorunluluğu yoktur.
- Normal uygulama için normal kullanıcı yetkisi; yönetim işlemleri için kontrollü yükseltme; çekirdek ayrıcalıkları ayrı.
- Yüksek Runtime performansı, yüksek optimizasyon, modülerlik, yüksek yapay zekâ destekliliği, güvenlik ve deterministik Nopen Script semantiği.
- Derleme maliyetindeki makul artış, çalışma zamanı optimizasyonu uğruna kabul edilebilir. Ölçüm olmadan performans üstünlüğü iddia edilmez.
- NopenOS, Nopen Script ve Nopen Engine birbirine uyumlu fakat ayrı sürümlendirilen projelerdir. Nopen Runtime, NopenOS dışındaki desteklenen host sistemlerde de çalışabilmelidir.

## 2. Üç katman

```mermaid
flowchart TD
    subgraph S["KABUK — normal kullanıcı alanı"]
        AP["Nopen Apps / Nopen Desktop"]
        SE["Nopen Security arayüzü"]
        OT["Nopen ve uyumlu diğer uygulamalar"]
    end
    subgraph M["MAGMA — çalışma ortamları ve sistem hizmetleri"]
        CO["Magma Core — sınırlı ayrıcalıklı hizmetler"]
        subgraph E["Magma Environments — izole çalışma ortamları"]
            NR["Nopen Runtime"]
            NE["Nopen Engine / Vulkan backend"]
            PY["Python / .NET"]
            WI["Windows uyumluluk ortamı"]
            NL["Native Linux ve diğer ortamlar"]
        end
    end
    subgraph K["ÇEKİRDEK — kernel ayrıcalıkları"]
        L["Linux-Zen varsayılan; uyumlu alternatif çekirdekler"]
    end
    H["CPU / RAM / GPU / depolama"]
    AP --> NR
    OT --> E
    SE <--> CO
    NR <--> NE
    CO <--> L
    E <--> L
    L <--> H
```

Oklar mantıksal ilişkiyi gösterir; her uygulama çağrısının Magma Core üzerinden IPC yapması gerektiği anlamına gelmez.

### 2.1. Çekirdek (Kernel)

Linux-Zen varsayılan çekirdektir. Çekirdek katmanı donanım, fiziksel bellek, işlemci zamanlama, kesmeler, süreç izolasyonu, sürücüler ve dosya sistemi altyapısından sorumludur. Çekirdek kodu kernel ayrıcalıklarında çalışır; çekirdek kurulum/değişim işlemleri ise yetkili yönetim işlemleridir. Yönetici kullanıcı alanı yetkisi kernel modu ile aynı değildir.

Alternatif çekirdek eklenebilir: Linux LTS, standart Linux ve uyumluluğu doğrulanmış özel çekirdekler. Magma belirli bir Linux-Zen sürümüne sıkı bağlı kalmamalı; kararlı Linux kullanıcı alanı ABI'lerine dayanmalıdır. Çekirdeğe özel sürücü ve modüllerin uyumluluğu ayrıca test edilir. Her çekirdeğin her donanımda çalışacağı varsayılmaz.

Son çalışan çekirdek saklanır. Açılış seçenekleri ve bağımsız kurtarma ortamı, Magma/Runtime/Kabuk çalışmasa dahi kurtarmayı mümkün kılmalıdır. Çekirdek değişimi sırasında geri dönüş yolu korunur. Linux tabanlı yaklaşım, daha önceki bağımsız Nopen Kernel varsayımının yerine geçer; yeni bir kernel yazma görevi yoktur.

### 2.2. Magma (ortam ve sistem hizmetleri)

Magma; Nopen Runtime, Windows uyumluluk ortamı, Python, .NET, yerel Linux yazılımları ve diğer bağımsız çalışma ortamlarını barındırır. Nopen Engine ve sistem API/kütüphaneleri de bu çalışma katmanıyla bütünleşir.

Magma'nın yönetim işlemleri yönetici yetkisi talep eder; tüm Magma süreçleri sürekli root olarak çalışmaz. Bir ortamın sistem seviyesinde kurulması, içindeki her programın yönetici olarak çalışması anlamına gelmez.

**Magma Core:** Sınırlı ayrıcalıklı, göreve özel sistem hizmetleri. Sistem güncelleme, çekirdek yönetimi, sistem kayıtları, sistem kütüphaneleri, yetki talepleri, güvenlik politikaları ve ilgili yönetim işlevleri burada yönetilir. Linux capabilities ve hizmet izolasyonu kullanılabilir; systemd gibi hizmet yöneticileri uygun adaylardır, nihai uygulama seçimi ayrıca doğrulanır. Hizmetlere yalnız gerekli haklar verilir.

**Magma Environments:** Nopen Runtime, Python, .NET, Wine/Proton gibi Windows uyumluluk seçenekleri, Native Linux ve diğer çalışma ortamları. Normal kullanıcı yetkisiyle, ayrı süreç ve uygun izolasyonla çalışırlar. Windows uyumluluğu tam Windows işletim sistemi veya bütün Windows yazılımlarıyla garantili uyumluluk iddiası değildir. Gerekirse farklı ortamlar için farklı izolasyon ve uyumluluk yöntemleri seçilir. Python/.NET/Windows programları zorla Nopen VM içerisinde yorumlanmaz; her ortam kendi yürütme mekanizmasını kullanır.

Sistem kayıtları ve Nopen ekosistemine ait kütüphaneler Runtime merkezli yönetim sözleşmesine bağlanır. Magma Core yönetim ve politika uygulamasından sorumludur. Kullanıcı alanı ve sistem alanı kayıtları ayrılmalı; ortak kayıtların yönetimi her sıcak yol işlemini merkezi bir veritabanı sorgusuna dönüştürmemelidir. Üçüncü taraf ortamların kendi doğal bağımlılıkları korunur. Sistemin gerçek boot/kernel/recovery altyapısı Runtime olmadan kurtarılabilir olmalıdır.

### 2.3. Kabuk (normal çalışma sistemi)

Nopen Apps, Nopen Desktop ve Nopen Security kullanıcı arayüzü, Nopen Runtime tarafından çalıştırılan Nopen programları ve diğer uyumlu kullanıcı uygulamaları burada sunulur. Kabuk normal çalışma alanıdır. Yönetici yetkisi yalnız gerekçeli ve denetimli işlemler için istenir.

Nopen Security arayüzü Kabuk'ta, güvenlik hizmeti ve politika yönetimi Magma Core'da, gerçek süreç/bellek/erişim izolasyonu Linux çekirdeğindedir. Arayüzün kapanması güvenliği durdurmamalıdır. Güvenlik hizmeti yalnız bir masaüstü uygulamasının varlığına bağlı olamaz. Ayrıcalıklı hizmet ve normal istemci arasında dar, doğrulanmış erişim yüzeyi bulunur.

## 3. Yetki sözleşmesi

| İşlem | Yetki |
| --- | --- |
| Nopen Apps ve masaüstü kullanmak | Normal kullanıcı |
| Python, .NET, Windows uyumlu veya yerel Linux uygulaması çalıştırmak | Normal kullanıcı |
| Nopen Runtime'da normal program başlatmak | Normal kullanıcı |
| Nopen Engine / izinli GPU kaynaklarını kullanmak | Normal kullanıcı |
| Kullanıcıya ait kütüphane kurmak | Normal kullanıcı |
| Sistem kütüphanesi / sistem kayıtları değiştirmek | Kontrollü yönetici yetkisi |
| Magma sistem hizmetlerini değiştirmek | Kontrollü yönetici yetkisi |
| Çekirdek kurmak/değiştirmek | Kontrollü yönetici işlemi; güvenilir kaynak ve geri dönüş |
| Çekirdek düzeyinde donanım/izolasyon yönetimi | Kernel ayrıcalığı |

En az ayrıcalık, süreç izolasyonu, gerektiğinde yükseltme ve yetkinin kapsamına göre doğrulama esastır. Nopen dilinin nesne/grant kuralları ile işletim sisteminin kullanıcı/kernel sınırları ayrı güvenlik katmanlarıdır. Birinin varlığı diğerini gereksiz kılmaz.

## 4. Nopen Runtime: zorunlu ama darboğaz değil

Nopen Script v6.0 modüler dil/Runtime hedefi korunur. Nopen paketleri için Runtime zorunlu çalışma ortamıdır. Bu zorunluluk Python, .NET veya Windows uyumluluk programlarının Nopen bytecode'una çevrilmesi anlamına gelmez.

- .app: taşınabilir bytecode; C Runtime VM üzerinden yürütme.
- .hardapp: gelecekteki yerel makine kodu paketi; yine Nopen Runtime tarafından açılır. Bağımsız doğrudan OS executable olmak zorunda değildir. Runtime uygun doğrulama, bağlama, yetkilendirme ve yaşam döngüsü kurulumundan sonra makine kodunu doğrudan CPU'da çalıştırır; her native komutu VM ile yorumlamaz.
- .nbl: mevcut Nopen kütüphane biçimi; sürüm/ABI uyumluluğu ve izinli bağımlılık çözümlemesi.
- Çift tıklama Runtime başlatıcısını çağırabilir. Kullanıcı ayrı Runtime penceresi açmaz.
- Tek bir merkezi Runtime yürütme süreci yerine uygulama/süreç başına izole yürütme ortamı, mümkünse ortak salt-okunur kod paylaşımı. Runtime çökmesi tüm işletim sistemini çökertmemelidir.
- Makine kodu, salt özel uzantı, loader veya imza ile sandbox olmaz. Kernel destekli süreç izolasyonu, uygulanabilir capability politikası ve güvenli yerel modül sınırları gerekir. Dil içi yetkilerin native kod tarafından atlanmamasının somut tasarımı ayrıca normatif olarak kararlaştırılacaktır.
- .hardapp biçimi/loader, native backend ve NopenOS entegrasyonu ayrı sonraki aşamalardır; mevcut .app kilometre taşını geciktirmemelidir.

## 5. Modülerlik ve Engine

Runtime çekirdeği olabildiğince küçük tutulur: yürütme, bellek/nesne yaşam döngüsü, doğrulama, yetki ve modül yönetimi. VM ve gelecekteki native yürütme yolları aynı tanımlı semantik/ABI sınırlarına uyar. Dosya, ağ, matematik, arayüz, ses, AI, veritabanı ve kriptografi gibi ek kütüphaneler ihtiyaca göre yüklenir; ayrı sürümlenir ve test edilir. Konsol programı grafik veya ses motorunu yüklememelidir.

Vulkan, Nopen Script dil çekirdeğine gömülmez. Nopen Engine'in grafik backend'idir. Nopen Engine, Runtime'ı barındırabilir ve Nopen Script'e güvenli, sürümlü, tipli yerel köprü aracılığıyla API sunar. Normal geliştirici Engine API'sini kullanır. İleri seviye grafik programlama için isteğe bağlı Vulkan Binding, özel eklentiler için kontrollü yerel C API öngörülür; bunlar dilin zorunlu bileşeni değildir.

Grafik/fizik/animasyon/ses/AI/varlık yönetimi gibi ağır işler motorun yerel katmanında toplu yürütülür. GPU komutları için her nesne başına ayrı Runtime geçişi veya merkezi Magma Core'a senkron IPC zorunluluğu konmaz. Sürücü erişimi izinli yerel arayüzler üzerinden yapılır. Kaynak ömrü, handle'lar, GPU senkronizasyonu, toplu veri aktarımı ve bellek sınırları yerel köprü sözleşmesiyle tanımlanır.

## 6. Performans ve optimizasyon

Öncelik Runtime yürütme performansı ve motor kare süreleridir. Derleme zamanı statik çözümleme, sabit katlama, ölü kod eleme, inlining, tür uzmanlaştırma, güvenli kontrol eleme ve gelecekte AOT, gerçek semantik eşdeğerliği kanıtlandığında kullanılır. Çalışma sırasında tekrar tekrar isim/operatör aramak yerine doğrulanmış sayısal kimlikler tercih edilir.

| Risk | Kabul edilen tasarım yönü |
| --- | --- |
| Merkezi Runtime/IPC darboğazı | Dağıtılmış yürütme; merkezi politika, yerel sıcak yol |
| Sürekli isim/operatör çözümleme | Derleme zamanında bağlama ve sayısal kimlikler |
| Liste/nesne kopyalama | Sahiplik/ispat temelli yerinde güncelleme, gerektiğinde kopyalama |
| Her grafik işlemi için dil sınırı | Toplu, tipli yerel çağrılar |
| GC ve tahsis gecikmesi | Ölçülebilir tahsis ve GC kuyruk gecikmeleri; kare bütçesi |
| Kullanılmayan kütüphane RAM maliyeti | İhtiyaç temelli modül yükleme |
| Ortak kayıtların darboğazı | Kontrollü, sürümlü ve gerektiğinde önbelleklenebilir yönetim arayüzleri |
| Native kodun yetki atlaması | Kernel izolasyonu ve uygulanabilir güvenlik politikası |
| Runtime/Magma arızası | İzole süreçler, güvenli yeniden başlatma, bağımsız recovery |

Ölçüm: açılış/yükleme/doğrulama ayrı; VM/native throughput ayrı; CPU/GPU kare zamanı, p50/p95/p99, bellek, kopyalama/tahsis, GC, yerel köprü ve eşzamanlı uygulamalar ayrı. NS-PERF-001 esas alınır. Henüz sayısal hedef veya performans üstünlüğü kanıtı yoktur. Güvenlik/doğruluk kontrolleri sırf hız için kaldırılmaz.

## 7. Yapay zekâ destekliliği

Nopen Script v6.0 ve Engine API için sürümlü makine-okunabilir gramer, operatör kataloğu, kanonik biçimlendirme, yapılandırılmış tanılar, nesne/imza/grant manifestleri ve doğrulanabilir örnekler. CLI ile deterministik derleme/validasyon ve Golden testleri. Yapay zekâ kodlama karşılaştırmaları aynı görev/model/ayarlarla yapılır; ilk derleme, semantik başarı, onarım, token, zaman ve maliyet ayrı ölçülür. Runtime'ın çalışması bir yapay zekâ modeline veya ağ hizmetine zorunlu bağımlı yapılmaz.

## 8. Açık teknik kararlar ve kabul kapıları

Mimari yön kabul edilmiştir; aşağıdaki ayrıntıların belirli bir teknoloji seçimi olarak kabul edildiği varsayılmaz:
- Dağıtım tabanı, init/hizmet yöneticisi, libc ve GNU bağımlılık sınırı, paket yöneticisi ve güncelleme/geri dönüş mekanizması.
- Linux-Zen/alternatif çekirdek ve sürücü uyumluluk matrisi, desteklenen donanım, kurtarma/boot tasarımı.
- Magma Core IPC/API, kayıt depolaması, kullanıcı/sistem modül çözümlemesi, sürümleme, yetki politikası ve tehdit modeli.
- Runtime embedding, native ABI, .hardapp güvenlik/izolasyon sözleşmesi, Engine bridge ve GPU kaynak yönetimi.
- Kabuk/Masaüstü uygulama teknolojileri, Windows uyumluluk kapsamı ve gerçek uygulama testleri.

Kabulde normal uygulamaların root olmadan yürütülmesi, ayrıcalık yükseltme sınırları, güvenlik arayüzü kapansa bile denetimin sürmesi, alternatif çekirdek/geri dönüş ve bağımsız kurtarma, Runtime/uygulama arızasının diğer süreçlerden izolasyonu, modüler yükleme, gerçek performans ve uyumluluk testleri kanıtlanmalıdır.

## 9. Yönetişim

Bu kayıt kod geliştirmesi, yeni aktif Worker, OS/Engine uygulaması, sürüm yayınlama veya ödeme/altyapı değişikliği yetkisi vermez. Nopen Script'in mevcut normatif revizyonu ve uygulama sırası ayrı kalır. v0.5.1 tarihsel kaynak/kanıtları korunur; yeni dil sürümü v6.0 olarak adlandırılır. ABI v1.1 R2 etkisi ayrıca analiz edilmelidir. Yeni OS işleri yönetim tarafından ayrı görevlerle ve bağımsız kabul kapılarıyla açılacaktır.

## 10. Bağlantılı kararlar

- [Nopen Script v6.0 mimari kararı](https://github.com/nopenstudio/NopenScript/issues/31#issuecomment-7443285980)
- [NS-PERF-001](https://github.com/nopenstudio/NopenScript/issues/28)
- [NopenOS köprü/uyumluluk planı](https://github.com/nopenstudio/NopenScript/issues/19)
- [Nopen Script CONTROL-001](https://github.com/nopenstudio/NopenScript/issues/20#issuecomment-7443288311)
- [NOS-ARCH-002 · Nopenium ve ortak cihaz mimarisi](NOS-ARCH-002.md) — Yerel görüntü protokolü ve cihaz/görüntü yapılandırması konusunda bağlayıcı ek yön; açık teknik ayrıntılar korunur.
