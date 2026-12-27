#!/usr/bin/env python3
"""Exercise the real mount graph guard with an isolated kernel-layout fixture."""

import errno
from pathlib import Path
import subprocess
import sys
import tempfile


def main(binary):
    with tempfile.TemporaryDirectory(prefix="nopen-disk-test-") as work:
        root = Path(work)
        sys_block = root / "dev-block"
        sys_block.mkdir()
        mounts = root / "mountinfo"
        swaps = root / "swaps"
        swaps.write_text("Filename Type Size Used Priority\n")
        for disk, base in (("sda", 0), ("sdb", 16)):
            directory = root / "block" / disk
            (directory / "holders").mkdir(parents=True)
            for offset, unit in enumerate((directory, directory / f"{disk}1")):
                if offset:
                    (unit / "holders").mkdir(parents=True)
                    (unit / "partition").write_text("1\n")
                (sys_block / f"8:{base + offset}").symlink_to(unit, target_is_directory=True)

        def run(name, table, expected):
            mounts.write_text(table)
            print(name, flush=True)
            subprocess.run([binary, sys_block, mounts, swaps, str(expected)], check=True)

        root_a = "20 19 8:1 / / rw - ext4 /dev/sda1 rw\n"
        run("active root disk denied", root_a.replace("8:1", "8:17"), errno.EBUSY)
        run("active Fedora ESP disk denied",
            root_a + "22 20 8:17 / /boot/efi rw - vfat /dev/sdb1 rw\n", errno.EBUSY)
        run("mounted partition denied",
            root_a + "22 20 8:17 / /mnt/ikinci rw - ext4 /dev/sdb1 rw\n", errno.EBUSY)
        run("unresolvable root denied", root_a.replace("8:1", "0:9").replace("/dev/sda1", "overlay"), errno.ENODEV)
        holder = root / "block/sdb/sdb1/holders/dm-0"
        holder.touch()
        run("partition with device-mapper or RAID holder denied", root_a, errno.EBUSY)
        holder.unlink()
        run("unused second disk allowed in fixture", root_a, 0)


if __name__ == "__main__":
    main(sys.argv[1])
