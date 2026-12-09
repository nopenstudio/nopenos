# NA-004 · Nopdroid BOOT TRACE · 8 Aralık 2026

Eski proje adı: Nopen Android. Durum: **R4B fiziksel teşhis PASS / Android boot FAIL / kök neden UNCONFIRMED**. Önceki NA-004 tarihsel checkpoint'leri silinmez. Aşağıdaki kanıtlar kullanıcının Fedora/ADB terminali ve yüklediği loglardan derlenmiştir; imajlar burada bağımsız doğrulanmadı.

## Nopen Shell ve kontrollü başlangıç

- Önceki minimal PID1 ve R5A–R5C deneyleri Android'in kendisinin açıldığını kanıtlamadı. Bozuk ramoops işaretleri ve cache kalıcı işaretleri ayrı kanıtlardır.
- Nopen Shell standalone R1–R9 serisiyle erken kullanıcı alanı, ekran/input ve root USB ADB teşhisi geliştirildi. R9 fiziksel `NOPEN SHELL R9 ONLINE` ve ADB device kanıtı mevcut; otomatik recovery timeout'un kaldırılması doğrulanmadı. R9 üretim değil, teşhis/kurtarma ortamıdır.
- Kontrollü deneyde çalışan R9 boot imajı cihazdan alındı; 100663296 B. Yerel `nopen-shell/evidence/CONTROLLED-BOOT.Aejggf/active-boot.img` SHA256 `acdd24da2247f5c68a7894b0835e0a9563fcbce48dc5453e874c49ef31482e19`; standalone-r9-adb.OAKWKF packaged boot ile aynı.
- Orijinal hibrit aday `candidate/packaged/boot.img` SHA256 `aa8b51fabe1ede428d07599b8f612ed4bdc70637107235febbf9c4187f70a3f1`. R9 yerine aday test edildi: Samsung logo/uyarı, reboot, Android animasyonu yok; normal boot ADB görülmedi, pstore boş. Recovery boot reason kullanıcının fiziksel müdahalesinden etkilenebilir. Samsung debug/logfs başlıkları tek başına hata kaydı değildir.
- Storage audit: cache p76 ext4 209715200 B, userdata p80 F2FS, metadata p45 ext4; kalıcı kayıt için yalnız cache kullanıldı. Ham depolama ve kullanıcı bilgileri GitHub'a eklenmez.
- R9 ile aday kernel/DTB SHA256 birebir aynı; ramdisk farklı. Aday Android10 init 2132496 B, ELF AArch64 statik, entry 0x26c000. Orijinal fstab korunur.

## BOOT TRACE üretim yöntemi

Yerel kök `~/NopenAndroid/NA-004-R2`, kanıt kökü `nopen-shell/evidence/BOOT-TRACE.PX0FNl`. Freestanding ARM64 C/PID1 wrapper (libc yok), orijinal /init → /init.nopen-original; orijinal argv/env ile execve, PID1 korunur. Cache bölümünün adı, major/minor, ext4 magic ve UUID doğrulanır; ENTER işareti kalıcı yazılır. R2+ ayrı mount namespace kayıtçısı, /dev/kmsg ve /proc gözlemi; R3 hex dump bastırma ve daha yoğun okuma; R4+ ftrace ve heartbeat. Paketleme orijinal boot header v2/page4096, kernel/DTB/adresler ve cmdline korunarak yapılır. AVB NONE hash footer yalnız bütünlüğü doğrular; OEM imzası değildir. Betikler host-only ve sabit giriş hash'lerine bağlıdır, flash yapmaz.

| Sürüm | Fiziksel sonuç / yerel üretim | Boot SHA256 |
|---|---|---|
| R1 | ENTER 59 B, EXEC_FAIL yok; trace-r1.4WXYvm | 3cabfe683af584101336ed11625e64b3bc766e31e834c8da4ef75c2d0105bd4e |
| R2 | ilk GCC memset link hatası, fix1 ile PASS; 39383 B/407 satır; trace-r2.TN9sV4 | fc3d867bc95f37eb65c6d18c66d3e6d0abe1706441e8ac6cb1f56a6f652c9692 |
| R3 | 11250 B/137 satır; SELinux son mesajı 3.066 s; trace-r3.Mrct1e | 7ef8b7de89a996ba92c94412263aba96bd2ed6e045cade1b35b3787e6c32a317 |
| R4 | flash/readback PASS, ENTER/KMSG yok; trace-r4.P715Vj | 29686a95f998740b46e9dfc4a87f216bc62aecfb63f9584bb2b46c6a5466ccb3 |
| R4B | GCC ELF guard PASS, flash/readback PASS, ENTER 60 B ve KMSG 11753 B/154 satır; trace-r4b.mXdwps | 0ef72db3d52f71d4c7ba572048e95bbbd123a9c7464edd58e8e7243d3ceec423 |

R4 ELF: ikinci PT_LOAD offset 0xffe8, vaddr 0x41ffe8, filesz0 memsz8 RW; şüpheli eski ELF loader durumu. R4B global tracebase kaldırılarak tek RX PT_LOAD, entry 0x400120, 4 program header, writable/empty LOAD yok. R4B'nin çalışması düzeltmeyi destekler; R4'ün kesin kernel hata kodu elde edilmedi.

## R4B kanıtları

Son yerel sonuç: `trace-r4b.mXdwps/result.Ojm3mx`. Pstore 0 dosya. Dosya listesinde R4B ENTER ve KMSG var; EXEC_FAIL yok. Ana kayıt noktaları (kernel uptime saniye):
- 1.194414 sched_process_exec /init.nopen-original pid=1.
- 1.197605 init first stage started.
- 1.260482…1.261447 system/vendor/product/odm logical device creation; metadata journal recovery ve mount başarılı.
- 1.270375 system mount; 1.270535 switch root; vendor ve odm mount başarılı. /product ve /product_services skip config. PRISM/OPTICS mount eksikleri no_fail olarak atlandı; doğrudan fatal değiller.
- 1.296102 sched_process_exec /system/bin/init pid=1. Bu SELinux setup geçişini kanıtlar, second_stage değil.
- 1.417086 Loading SELinux policy; precompiled policy yok; 1.421339 Compiling SELinux policy.
- heartbeat uptime_s=2 ve 3.
- 3.015494 Loading compiled SELinux policy.
- 3.049520…3.049747 tanımsız nlmsg_readpriv/nlmsg_getneigh, perfmon/bpf, perf_event, anon_inode; unknown denied; son satır policy capability nnp_nosuid_transition=1. Bu satır hata değil.
- R3 aynı capability satırında 3.066 s civarında kesildi. R4B kapanış/4s heartbeat/reboot syscall yok. Android normal boot R4B öncesinde Nopen Shell yokken de başarısızdı, gerçek çökme zamanı bilinmiyor.

Aday gömülü kernel config: TRACEPOINTS/TRACING/FTRACE/PSTORE/PSTORE_RAM/SECURITY_SELINUX/SECURITY_SELINUX_DEVELOP açık; FTRACE_SYSCALLS, FUNCTION_TRACER, KPROBES, DEBUG_FS, SECURITY_SELINUX_BOOTPARAM kapalı. R4B özel sys_enter_reboot -ENOENT, raw_syscalls/sys_enter filter id142 rc0, sched_process_exec rc0; TRACE PIPE READY. Raw syscall kayıtçısı etkinleşti, reboot gözlenmedi. Recovery config de 4K sayfa gösteriyor; aday kernel config ile recovery config aynı kabul edilmez.

## Teşhis ayrımı

1. Politika yüklemesi ve mevcut superblock güvenlik başlatması sırasında gerçek kernel sorunu mümkün.
2. Kayıtçı policy yüklemesi sonrası /dev/kmsg, trace_pipe veya cache dosyasında EACCES alabilir; önceden açılan fd yeniden denetlenebilir. R4B record() başarısız write sonrası finish yolunda aynı dosyaya son mesaj yazmayı dener, bu da sessiz kayıt kaybı yaratabilir. AVC/errno henüz yakalanmadı; kernel domain varsayımı doğrulanmadı.
3. Orijinal Android bağımsız hataya sahip olabilir: init restorecon, SELinux enforcing/checkreqprot, exec second_stage, vendor ABI veya FBE dahil.
4. USB PHY voltaj uyumsuzluğu da kaydedildi, ancak bootloop nedeni kanıtı değil.

Android 10 AOSP ve Samsung 4.x kaynaklarında politika capability yükleme sonrası SELinux initialized, superblock tamamlama, AVC ve bildirimler; kullanıcı alanında enforcing/checkreqprot/restorecon/second_stage exec yolları incelendi. Gerçek LOS kernel revizyonuyla birebir kaynak eşleşmesi henüz yapılmadı. R5 amaç, politika yükleme dönüşü ile kayıtçının erişim kaybını bağımsız olarak ayırmak, özel SELinux domain/etiketleri en az ayrıcalıkla entegre etmek.

**Gün sonu:** tablet kapatıldı (kullanıcının beyanı). Aktif son doğrulanmış boot R4B, çalışan geri dönüş R9; hiçbir yeni flash yapılmayacak. Yerel imajlar ve özel loglar paylaşılmadı. Android'in başarıyla açıldığı veya SELinux'un kök neden olduğu iddia edilmez.
