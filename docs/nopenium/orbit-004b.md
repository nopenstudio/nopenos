# NE-UI-004b · Yerel sunum ve Üs

NopenOS `feat/nopenium-orbit-004b` dalını [NopenEngine'deki eşlenik dalla](https://github.com/nopenstudio/NopenEngine/tree/feat/nopenium-orbit-004b) kullanın. İmaj hazırlama için [Yörünge imajı](orbit.md) geçerlidir.

```sh
make all nopenium test test-nopenium
python3 tests/nopenium_qemu.py --orbit --kernel /path/to/vmlinuz \
  --image build/nopenium.cpio.gz --out build/orbit-004b-qemu
```

NPI v1'de Orbit kabuğunun `CONFIGURE` paketindeki `damage-v1` değeri `NPI_FRAME_DAMAGE` desteğini bildirir. Paket mühürlü tam kareyi taşır. Broker sınırları doğrular ve düzeltilecek arka tampona geçerli hasarla önceki sayfa değişiminin hasarını kopyalar. Atomik primary plane `FB_DAMAGE_CLIPS` varsa kullanılır. Özellik yoksa veya atomik gönderim reddedilirse normal DRM page flip sürer. ACK tamamlanmış sayfa değişiminden sonra gönderilir.

Üs yönetici aracı yalnızca NopenOS PID 1 tarafından başlatılan gerçek Orbit oturumunda çalışır. Aracın soketi ve not dizini `/run/nopenium` altında oluşturulur. Soket çekirdekten gelen `SO_PEERCRED` UID ve PID değerleriyle root ve oturumun kesin kabuk PID'sini doğrular. Grafik kabuğu yalnızca sabit bir katalogdan süreli işlem isteği oluşturmaya yetkilidir.

Kapatma, yeniden başlatma ve grafik hizmetini durdurma için Üs'te işlem komutunu girip `onayla` yazın. İşlemi uygulamak için yönetici oturumunda en geç 45 saniye içinde `nopenctl us onay ID` çalıştırılır. `nopenctl us durum` bekleyen isteği gösterir. `iptal` isteği siler. Kurtarma yoluna ve PID 1'e doğrudan grafik süreç yönetimi erişimi verilmez. QEMU doğrulaması bir kritik istek oluşturur ve onu uygulamadan iptal eder.
