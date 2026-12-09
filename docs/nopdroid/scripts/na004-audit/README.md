# NA-004 reusable offline audit tools
English technical reference; see [checkpoint](../../NA-004-R5ABGH-CHECKPOINT.md).
These are newly generalized diagnostic scripts derived from the 44K/45C workflow, not verbatim copies of historical production scripts. They accept explicit file arguments, do not access a connected device, do not change images or policies, and do not create signatures. No physical deployment authorization.

| Tool | Purpose |
|---|---|
| verify-avb-local.sh | Local System footer and hash tree check; temporary correctly named symlink |
| policy-diff-bounded.sh | Sequential category diff, 5 GiB per process and bounded elapsed budget |
| inspect-system-readonly.sh | Read-only ext4 metadata and filesystem check |

Run with Bash on Linux/WSL. Dependencies: GNU coreutils, compatible AOSP avbtool, SETools sediff, e2fsprogs debugfs/e2fsck. The policy tool writes results in a new directory; inspect every status and difference. SETools versions may support different categories. The 5 GiB cap may still be too high on a smaller host; use a suitable environment. A budget skip or nonzero exit means incomplete, not unchanged. The local AVB tool is intended for a standalone System image, not a full chained partition set. Embedded keys do not establish device trust. The ext4 inspector is for raw ext4 images, not sparse archives. Avoid whitespace in paths if your debugfs version cannot handle it.

Historical evidence: 45C ran 37/38 categories under the stated limits on the original host; allowxperm remained incomplete. These generalized wrappers have not been tested with the actual device images. Review outputs for sensitive information before sharing. Original integration and device-specific scripts are not reproduced here.
