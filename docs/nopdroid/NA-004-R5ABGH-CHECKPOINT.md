# NA-004 — R5-ABGH checkpoint / 2026-12-09
Status: OFFLINE CANDIDATE / PHYSICAL DEPLOYMENT NOT APPROVED.
This supersedes the next-step section of the 8 December BOOT TRACE record, not the NopenOS architecture. Nopdroid was formerly Nopen Android.

## Evidence and scope
Hardware: Samsung Galaxy Tab A7 LTE SM-T507 (shared gta4l recovery identity); hybrid Android 10 userspace, Lineage-derived 4.19.325 kernel, revision 3d7a3051bc3c. The experiment is not a released ROM. No personal serial, user paths, raw logs, firmware or signing keys are archived here.

### 42–43: actual boot observation
- On 9 December the R5-AB normal boot returned to recovery. Normal Android ADB was not observed. The recovery pstore console-ramoops-0 (235857 bytes; SHA256 24f2209b9ba65ea9fa5f6590142eab3aa86ca3679eb7004bb5cd66667c2df4a7) contained corrupted text but identifiable init markers and panic evidence.
- Recovered cache trace independently establishes first-stage init, logical partitions, System mount, switch-root, vendor/odm mount, second-stage init exec and SELinux load near 3 seconds. Loss of this trace is not proof of a crash at that point.
- Last identifiable init action: InitBinder at approximately 5.638 s. Kernel panic near 5.671 s: Attempted to kill init, exitcode 0x00007f00 (exit status 127). Service launch messages do not establish service health. Exact abort cause unproven.
- AOSP10 android-10.0.0_r47 init source (system/core 1dea9a052b7f214c10a77d5ed6ffd3602722a817) invokes ProcessState::self in InitBinder. Binder open/version/mmap failures are plausible fatal paths. Bionic abort fallback can exit 127, not unique proof of this path.
- Recovery kernel config has Binder IPC and BinderFS enabled. Recovery shows a mounted BinderFS and binder symlink. Normal boot state remains unknown. Kernel source registration logic differs from legacy static nodes when BinderFS is enabled. Android 10 init.rc lacked matching preparation. This is a strong hypothesis, not a confirmed runtime diagnosis.
- R5-G added stat and stage markers around InitBinder without changing IPC behavior. Source build passed (437/437). Candidate not physically tested.
- R6 late diagnostic service built as a dedicated domain, but runtime/persistence unverified; do not treat it as installed. Recovery/pstore capture not guaranteed on every crash.

### 44: offline candidate
44D init draft, 44E AOSP12 policy reference, 44F strict merged label-only test, 44G missing directory traversal, 44H directory access experiment, 44J merged platform CIL, 44K integration.
The initial 44K image failed e2fsck because file mode values accidentally described FIFOs instead of regular files. 44K-R2 corrected file types, preserved expected permissions and SELinux labels; all five e2fsck passes succeeded. 44L extracted three files and cmp matched all three sources. No physical deployment of R5-ABGH.
The exact experimental policy is not approved for use. 45C source diff shows eight appended lines (new filesystem type, fs_type membership, object role, four genfscon labels and directory access). Strict compilation passed; no permissive domains found. The policy has inherited permissions and needs effective access review.

### 45: verified boot and policy audit
45B-R2 candidate footer/vbmeta verifies using embedded key, but hashtree does not match descriptor. Baseline local hashtree verifies. Embedded-key verification is not an independent device trust assertion. Top-level metadata describes Android 16 and a different System size; current trust chain is not established. No security settings changed by 45C.
45C report: 37/38 sediff categories executed; allowxperm exit 1, output empty apart from newline. Completion is not approval. Archive allow.txt: 949 additions targeting BinderFS; 0 removed, 0 modified. Of these, 470 directory getattr/search and 471 filesystem getattr rules (941 combined), plus 8 other inherited/expanded rules. One new type; fs_type adds that type; four genfscon additions. No permissive domains. Neverallow is a source compile gate; a binary diff alone is not proof of neverallow compliance.
Full unrestricted sediff exhausted WSL RAM (~11 GiB, 7.7 GiB swap after interruption). Sequential per-category audit with 5 GiB virtual memory cap, 45 s/category, 420 s loop budget finished 37 categories; end RAM 627 MiB. Do not repeat unrestricted diff on this host.

## Local artifact manifest (relative to build root)
| File | SHA256 |
|---|---|
| r5abgh-44k-r2.vQGYVC/system.r5abgh.UNVERIFIED.img | 8523c2a47888bfa589151a9c1450455ffeaaf18933fe59570f05927d12647270 |
| r5ab-43g.Ueisxh/init.r5g | 8d295212665ae6d61c46e7b50efd1acc256b6d4cdb79e15b2dd8bf00257aaa3f |
| r5abh-44d.Ya6TFt/init.rc.candidate | 710e2d6e0d2707394f57e80a908b85860d1304c53d2761eb8450230138d41e49 |
| r5abh-44j.Tx3dK7/plat_sepolicy.cil | 1046fceb48ce8ccb25a70beb90c676ca1d4c5ed785a51ce80a73c6befc812ef4 |
| r5abh-44j.Tx3dK7/merged.bin | d203555d8645cc6e88455092ff53875520e0bae6f5aa8e8eead71ea1fb5b073d |
| r5abh-44f.IOPQYv/baseline.bin | bf5fe65f565231535995af155c128073cacdab49c26a6b4638cd5b5e5684e264 |

Local candidate size: 1407168512 bytes. Preserve 44K failed image as historical evidence; do not use it. Reports: NOPEN-R5AB-CRASH.txt, NOPEN-R5AB-TRACE2.txt, NOPEN-R5ABGH-44K-R2.txt, 44L, 45A, 45B-R2, 45C-20261209-233455-Ue4Ycr.txt and its details archive. Raw reports remain local. This manifest records supplied terminal results; repo agent did not read actual image bytes.

## Resume: 45D / 45G before 46A
1. Establish documented, device-supported verified boot and signing model; do not alter bootloader, EFS, TEE, CP, PIT, rollback or disable security. Use a matching supported source build/test environment if independent device trust cannot be established.
2. Produce a consistent verified image set via supported build/signing workflow, validate trust independently and preserve rollback plan. Do not claim embedded-key success equals device acceptance.
3. Complete allowxperm audit under resource limits and review effective policy, neverallow, enforcing, partition policy compatibility. Avoid broad permissions or security exceptions.
4. Only after deployment gates pass, obtain controlled physical boot evidence. Primary hypothesis test: R5G node checks, BEFORE_PROCESSSTATE and AFTER_CALL_RESTRICTION markers; then service health, boot animation, launcher, boot_completed and stable 10 minutes with authorized ADB and reboot.
5. If a gate is unresolved, keep candidate offline. No need to rebuild the existing candidate merely to repeat identical audits.

## Reusable tools
[Offline audit tools](scripts/na004-audit/README.md) are generalized diagnostic adaptations, not the original private-path integration scripts. They neither modify images nor operate a connected device. Historical scripts in the parent directory are unchanged.
