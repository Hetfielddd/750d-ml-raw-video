# Canon 750D system emulation: actual input boundary

Reviewed December 4, 2026. PC-only; no camera or physical SD access.

## What the existing emulator provides

The pinned [QEMU EOS revision](https://github.com/reticulatedpines/qemu-eos/tree/4b667a1d3c08ab7a55835d15ddbd884fa754946d)
contains a 750D machine definition. Its DIGIC 6 defaults map a 32 MiB ROM
window at `FC000000..FDFFFFFF`, mirrored into `FE000000..FFFFFFFF`.
The main application's file location `FC0A0000` therefore corresponds to
the `FE0A0000` address used by the bounded native probes.

This model can support a broader experiment than isolated Unicorn calls,
but its presence does not establish that our 1.1.0 data boots to the GUI.
It also does not establish accurate RAW hardware behavior. For example,
`hw/eos/engine.c:load_fullres_14bit_raw` loads photo image data from an existing
DNG; that is not proof of sensor acquisition. ML's
[contribution guidance](https://github.com/reticulatedpines/magiclantern_simplified/blob/dev/CONTRIBUTING.md)
requires physical testing for hardware interactions even when QEMU succeeds.

## Why the update is insufficient for a normal boot

`hw/eos/eos.c` loads `750D/ROM1.BIN`, then initializes the required serial flash
from `750D/SFDATA.BIN`. The model specifies 32 MiB and 8 MiB respectively.
For DIGIC 6 it sets the initial PC from the word at `FC000000`.
The serial-flash loader exits if its file is missing. ROM0 is unused here.

The identity-checked decrypted update has four directly addressed records
inside the ROM window. They cover 19,618,048 bytes, leaving 13,936,384 bytes
unrepresented in five gaps. In particular, the entire initial
`FC000000..FC09FFFF` interval, including the initial PC word, is absent.
Some uncovered bytes might be unused on real hardware; this audit does not
claim that all gaps contain required code. The absent initial PC word is a
specific startup blocker independent of that uncertainty.

Other update records are not assigned to ROM or serial-flash addresses by
this audit. There is no established reconstruction of `SFDATA.BIN` from them.
The record container and application record must not be renamed `ROM1.BIN`:
neither is a complete correctly positioned image.

The read-only [audit script](../scripts/audit_750d_qemu_inputs.py) checks the
identified container's size, SHA256 and internal record structure before
calculating these intervals. Its [derived report](evidence/750d-qemu-inputs.json)
contains no firmware bytes. Wrong-length and one-bit-mutated containers are
rejected. The script emits no flash images or installable files.

```powershell
python scripts/audit_750d_qemu_inputs.py ../private-eos/verified-750d-run/firmware-records.bin
```

Optional `--rom-dir PATH` inventories `PATH/750D/ROM1.BIN` and `SFDATA.BIN`.
Matching filenames or sizes do not authenticate externally supplied content.

## PC environment

The existing Ubuntu WSL distribution is used for a separate Linux build under
`/home/eduard/750d-qemu-lab`. The Windows upstream checkout is not patched.
Linux build dependencies were installed inside that distribution:

```sh
sudo apt-get install --no-install-recommends build-essential pkg-config \
  libglib2.0-dev libpixman-1-dev zlib1g-dev python3 git flex bison
```

The private Linux source copy is checked out with LF line endings; copying
the Windows working tree alone leaves shell script shebangs unusable.
From the Linux source copy, restore tracked files using
`git -c core.autocrlf=false checkout-index -a -f`. In that disposable copy,
set `git config core.autocrlf false` and refresh its imported index with
`git add --renormalize .`; confirm `git write-tree` equals `git rev-parse HEAD^{tree}`
and `git status --porcelain` is empty. Then from its sibling build dir:

```sh
bash ../source/configure --target-list=arm-softmmu --disable-docs \
  --disable-werror --disable-gtk --disable-sdl --disable-vnc
make -j4 SHELL=/bin/bash
```

This is a headless baseline, without the optional ML debug plugins or a GUI.
It is intended to qualify the binary and available machine first. Build success
and `-machine help` are not firmware boot tests. No guessed boot vector,
blank serial flash, donor memory, or synthesized sensor is accepted as a
substitute for the missing original data.

Use Bash for Make recipes: the upstream version recipe uses `&>/dev/null`,
which Ubuntu's default `/bin/sh` (Dash) misinterprets and labels even an
unchanged source tree `-dirty`. The final build reports QEMU 4.2.1 without
that suffix, with identical index/HEAD trees and no tracked source changes.

The [binary qualification report](evidence/750d-qemu-build.json) records the
executable hash, source identity and available 750D/760D/7D2 machines. A bounded
negative startup control uses a new empty asset directory and `-S`, with no
disk images or Canon bytes supplied. The model creates its RAM, ROM mirror and
MMIO regions, then aborts at the expected missing `750D/ROM1.BIN`. This is an
observed input failure, not a boot, serial-flash test, or firmware crash.

## Next meaningful acceptance

An explicit [application-entry experiment](750d-qemu-entry.md) now reaches the
native initial-task handoff with supplied MPU/device-data fixtures. It validates the
actual three startup copies and BSS clear, while retaining every normal-boot
and physical-camera limitation below.

First establish a correctly sourced startup path and the required memory
contents; then observe a complete native startup in QEMU. Any deliberately
shortened application-entry experiment must separately document omitted boot
initialization and supplied state. It must not be called a normal camera boot.
Only after that can system-level integration add evidence beyond the bounded
probes. Milestones 4 and 5 remain partial; no real RAW frame has been acquired.
