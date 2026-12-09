# Nopen Operating System
NopenOS - Operating system development project by Nopen Studio.

## Mimari kararlar

- [NOS-ARCH-001 · Üç katmanlı NopenOS mimari sözleşmesi](docs/architecture/NOS-ARCH-001.md) — 5 Aralık 2026, OWNER APPROVED. Linux-Zen → Magma → Kabuk; Runtime merkezli ve modüler sistem.

- [NOS-ARCH-002 · Nopenium ve ortak cihaz mimarisi](docs/architecture/NOS-ARCH-002.md) — Yerel Nopen görüntü protokolü, donanım sabitleme, arıza izolasyonu, ortak API, görüntü tipi/DPI ve x86-64/ARM64 hedefleri.

Durum: mimari planlama; üretim geliştirmesi başlamadı.

## Nopdroid (eski adı: Nopen Android)

- [Nopdroid proje kaydı ve yol haritası](docs/nopdroid/README.md) — SM-T507 bring-up, 9 Aralık 2026.
- [BOOT TRACE R1–R4B deney geçmişi](docs/nopdroid/NA-004-BOOT-TRACE.md) — R4B teşhis PASS; Android boot FAIL; kök neden açık.
- [Hibrit mimari yönü](docs/nopdroid/HYBRID-DIRECTION.md) — ortak sistem hizmetleri, bağımsız ortamlar, Hosted/Native Runtime; tasarım aşaması, NOS-ARCH-001/002 korunur.
- [Arşivlenen altı üretim betiği](docs/nopdroid/scripts/README.md) — tarihsel, host-only, ROM yayınlama veya flash onayı değildir.

## Cihaz deneyleri (tarihsel Nopen Android kayıtları)

- [Nopen Android · NA-004-R2 R3–R5-A güncel checkpoint](docs/android/NA-004-R2/R3-R5A-CHECKPOINT.md) — SM-T507, Android 10; R4-B minimal ARM64 PID 1 fiziksel deney PASS, R5-A imajı statik PASS, fiziksel sonucu bekleniyor. **DIAGNOSTIC / NOT RELEASE-READY**. NopenOS masaüstü üretiminden ayrı deney.
- [NA-004-R2 tarihsel checkpoint](docs/android/NA-004-R2/CHECKPOINT.md) — R2.3 statik üretim ve önceki durdurma kaydı (7 Aralık 2026).
