# NPSR-001 | Nopdroid Patch & Security Registry

Snapshot: 2026-12-09. Status: SOURCE INDEX / INTAKE POLICY / NOT A COMPLETE CVE INVENTORY.
Scope: Android 10 through Android 18; September 2019 through December 2026 (88 calendar months). Android 18 Beta 1 was released 2026-12-03; preview records are not stable-release security guarantees.

## Objective
Keep user-controlled app distribution while preserving genuine security protections. Backport verified security corrections without automatically importing unrelated commercial policies. This does not authorize disabling verified boot, SELinux, app sandboxing, signing checks, encryption or rollback protection. No device-specific vulnerability gap list or exploit recipes are published.

## Decision classes
- SECURITY_FIX: verified correction for a vulnerability affecting confidentiality, integrity, availability or isolation.
- HARDENING: demonstrably reduces attack surface; assess security benefit, compatibility and equivalent protections.
- PRODUCT_POLICY: commercial distribution, account or store requirements without demonstrated security necessity; separate decision.
- MIXED_REVIEW: changes with both security and product-policy effects, including target SDK and installation requirements. Retain actual protections; do not discard based on feature name.
- NOT_APPLICABLE: evidence that the affected component or code is absent; do not infer from Android version alone.
- UNKNOWN: insufficient information; not a rejection.

## Security coverage
Include memory safety, remote code execution prevention, privilege separation, disclosure prevention, denial-of-service protection, IPC authorization, networking, media parsers, browser/WebView, ART, Framework, native libraries, encryption/keystore, boot trust, kernel, firmware, drivers, and update integrity. Store/account mandates are assessed separately. APK signing and identity checks, malicious input validation and meaningful consent remain security controls.

## Primary source index
- [AOSP monthly security bulletins](https://source.android.com/docs/security/bulletin/asb-overview)
- [December 2026 bulletin, published December 7](https://source.android.com/docs/security/bulletin/2026/2026-12-01)
- [Android security and update bulletins](https://source.android.com/docs/security/bulletin)
- [Pixel supplement](https://source.android.com/docs/security/bulletin/pixel) (not automatically applicable to other devices)
- [Samsung security updates](https://security.samsungmobile.com/securityUpdate.smsb)
- [Qualcomm product security](https://www.qualcomm.com/company/product-security)
- [Android 18 preview notes](https://developer.android.com/about/versions/18/release-notes)

AOSP public bulletins combine Android platform, upstream kernel and SoC vendor fixes. Some vendor details and patches are not publicly available. A published fix is not evidence that a particular Nopdroid build contains it. Release-level notes overlap monthly bulletins; deduplicate when reviewing. The monthly intake calendar is a checklist, not a claim of 88 individually verified publications.

## Registry files
- [Release references](release-sources.csv): eight stable major-version security-note entry points, two verified QPR note entry points and one preview source.
- [Monthly intake calendar](monthly-intake.csv): planned historical coverage; only the December 2026 individual bulletin was directly verified in this snapshot.
- [Review schema](review-schema.csv): header-only template; no individual patch has yet been reviewed or accepted in this registry.

## Acceptance gates
For each public advisory, confirm source authenticity, security rationale, scope and affected component. Record fix provenance and applicability internally, review dependencies and licensing, verify regression and compatibility tests in an isolated environment, review independently, then record the accepted build. Do not claim an Android security patch level without satisfying its cumulative requirements. A kernel maintenance release alone does not establish userspace or firmware security. Keep security-specific product decisions documented and separate from the device bring-up gates.

This is a partial delivery. Individual CVE enumeration, per-patch review, deduplication, backporting and validation are not completed. Android 18 stable notes are not available in this snapshot. No patch, device, or repository visibility setting was changed.
