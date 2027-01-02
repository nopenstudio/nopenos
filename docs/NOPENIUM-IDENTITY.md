# NOPENIUM-ID-001: Nopenium İşletim Sistemi Kimliği ve Tarayıcı Platform Sözleşmesi

## 1. Kilitli Adlandırma Mimarisi

- **Nopenium**: İşletim sisteminin resmî adıdır (Android modeli; sonuna "OS" eklenmez).
- **NopenOS**: Nopenium'un mühürlü çekirdek sistem API / ABI / SDK katmanının adıdır (`20` sağlayıcı / `273` fiil, `manifest_bytes=identical`).

## 2. Sistem Kimlik Dosyaları ve C11 Tek Kaynak API

Kök dosya sisteminde `/etc/os-release` ve `/usr/lib/os-release` aşağıdaki salt-okunur sözleşmeyi taşır:

```ini
NAME="Nopenium"
ID=nopenium
VERSION_ID="0.1.0"
PRETTY_NAME="Nopenium 0.1.0"
HOME_URL="https://nopenstudio.net"
NOPEN_API_NAME="NopenOS"
NOPEN_API_VERSION="4.0"
NOPEN_API_ABI=1
NOPEN_API_PROVIDERS=20
NOPEN_API_VERBS=273
```

Uygulamalar, `NopenEngine` ve gelecek tarayıcı katmanları bu kimliği yalnızca `include/nopenos/identity.h` üzerinden okur:

- `nopenium_os_name()` → `"Nopenium"`
- `nopenium_os_version()` → `"0.1.0"`
- `nopenos_api_name()` → `"NopenOS"`
- `nopenos_api_version()` (`include/nopenos/system.h`) → `1` (mühürlü çekirdek ABI, değişmez)
- `nopenos_api_level()` → `"4.0"`
- `nopenium_architecture()` / `nopenium_identity_load()` → canlı mimari (`x86_64`, `aarch64`) ve `/etc/os-release` ayrıştırması

Açılışta `nopenruntime` seri konsolda mevcut `nopenruntime: pid=1 api=1` satırını korurken işletim sistemi ve çekirdek API katmanını tutarlı biçimde bildirir:

```text
nopenruntime: os=Nopenium version=0.1.0 core_api=NopenOS API 4.0 (providers=20 verbs=273) arch=x86_64
```

## 3. Tarayıcı & WebView Platform Kimliği (Android Taktiği)

Kök yapılandırma `/etc/nopenium/browser-identity.conf` (salt-okunur `0444`) ve `magma/browser_identity.c` üzerinden yönetilir:

### Varsayılan Mod (`compat_linux = false`)
- **Modern Client Hints (UA-CH):**
  - `Sec-CH-UA-Platform: "Nopenium"`
  - `Sec-CH-UA-Platform-Version: "<sürüm>"`
  - `navigator.userAgentData.platform` → `"Nopenium"`
- **Klasik `User-Agent` Uyumluluk Şablonu:**
  - `Mozilla/5.0 (Linux; Nopenium <sürüm>; <mimari>) <ürün>` (eski siteleri kırmamak için `Linux;` çekirdek kökünü korur; `<mimari>` dinamik olarak `x86_64` / `aarch64` doldurulur).

### Standart Linux Uyumluluk Modu (`compat_linux = true`)
Banka, ödeme geçidi veya katı anti-bot/Cloudflare doğrulamalarında sorun çıkmaması için oturum bazlı (`session_compat_linux = true`) veya alan adı bazlı (`compat_domain=...`) açılabilir:
- `Sec-CH-UA-Platform: "Linux"`
- `Sec-CH-UA-Platform-Version: ""`
- `navigator.userAgentData.platform` → `"Linux"`
- `Mozilla/5.0 (X11; Linux <mimari>) <ürün>`

### Güvenlik Kısıtları
- `\r`, `\n`, kontrol karakterleri (`< 0x20`, `0x7f`), tırnak (`"`) ve ters eğik çizgi (`\`) içeren her türlü girdi/alan adı/başlık bileşeni `-EINVAL` ile kesin reddedilir.

## 4. Tarayıcı Şablonları

- `assets/browser-identity/browser-identity.conf`: `/etc/nopenium/browser-identity.conf` kök profili.
- `assets/browser-identity/chromium-nopenium.json`: Chromium/WebView derleme yaması ve başlangıç politikası şablonu.
- `assets/browser-identity/firefox-policies.json`: Firefox kurumsal `policies.json` şablonu.
