# QEMU startup continuation: complete synthetic map, native property failure

December 4, 2026. PC-only; no camera/SD access, physical deployment or RAW backend
changes. This extends the [application-entry experiment](750d-qemu-entry.md)
without changing the previously accepted reset/MPU scenarios or original Canon code.

## What changed

The prior four-region MPU fixture was sufficient for early startup, but not
for the next native memory-classification initialization at `FE1756A8`.
Its output-ordering loop expects a continuous address-space traversal. With
the gapped fixture the experiment does not reach the return at `FE0CDDDE`;
the bounded debugger interruption catches the ordering loop at `FE175762`,
with the running endpoint `80800000` and a later range starting at `E0000000`.
The [negative control](evidence/750d-qemu-startup-gap.json) records this expected
timeout. This is a limitation of our supplied startup state, not a camera fault.

The new [five-region fixture](../experimental/750d_qemu_startup_map_fixture.S)
adds full-space execute-never background coverage and a higher-priority RAM
override. It remains an artificial test input, not a recovered bootloader map:

| Region | Base | DRSR | DRACR | Test purpose |
| --- | --- | --- | --- | --- |
| 0 | `00000000` | `3F` | `1100` | Full 4 GiB background, privileged RW, XN |
| 1 | `FC000000` | `33` | `121` | ROM/mirror permission window |
| 2 | `C0000000` | `39` | `1100` | MMIO permission window |
| 3 | `80000000` | `2D` | `303` | BTCM permission window |
| 4 | `00000000` | `39` | `303` | Main RAM override |

The prelude binary SHA256 is
`b3ce5d984b6a548e8d6ba53327c838931c474a2c595319e3148cbc8f200e211f`.
The previous four-region fixture and its SHA remain separately supported.
Neither fixture establishes real cache policy, memory backing outside the
model's mapped regions, or safety of accessing these addresses on a camera.

## What actually executes

The new `startup` mode repeats the entire verified entry/copy/BSS/kernel/task
path, then observes original `FE1756A8` entry and its actual return at
`FE0CDDDE`. No return value, list node or classification output is supplied.
The runner reads the native linked list through the original literal addresses,
checks node bounds/cycles and verifies eight ordered, adjacent intervals from
`00000000` through `FFFFFFFF`. These are classifications under the fixture,
not measurements of camera memory attributes.

The [positive report](evidence/750d-qemu-startup-map.json) also records subsequent
original UART output indicating board readiness, firmware 1.1.0 and serial-flash
driver installation. Native startup then reports that valid ComboPackages
(property-data packages) are missing. The process is explicitly halted when
that error marker appears, with a two-second observation bound.

`passed=true` means this **expected boundary was observed**, not that camera
startup succeeded. The firmware has missing data: ROM holes are still `FF`,
serial flash is still synthetic zeros, and the CF image is still blank.
The observed error alone does not distinguish which missing ROM/SF records or
directory metadata are required. No property is injected and no success is
fabricated to suppress the error. GUI, Live View, ML and RAW recording remain
unvalidated.

## Existing ML workarounds reviewed

The pinned upstream [750D GDB script](https://github.com/reticulatedpines/qemu-eos/blob/4b667a1d3c08ab7a55835d15ddbd884fa754946d/magiclantern/cam_config/750D/patches.gdb)
has two explicitly experimental workarounds: bypassing the function at
`FE0CF88E` associated with waiting for capture preparation, and forcing
`EstimatedSize` at `FE1D708A`. The original first address is a Thumb function
entry in the identified 1.1.0 record. Upstream writes a full integer although
the intended return instruction is one halfword; it must not be transplanted
without reviewing the full modified span and its consumers.

Neither workaround was applied here. The exploratory continuation did not reach
that capture-preparation entry before the property errors. These workarounds do
not provide the missing property packages, nor do they emulate Omar completion
or physical sensor transfer. The native failure is retained as the next target.

## Reproduction

Build the new prelude using the same ARM assembler/objcopy procedure as the
earlier experiment, but from `experimental/750d_qemu_startup_map_fixture.S`.
Then use the Linux runner with new short private output directories:

```sh
python3 /path/to/repo/scripts/probe_750d_qemu_entry.py \
  --records /path/to/private/firmware-records.bin \
  --qemu /home/eduard/750d-qemu-lab/build/arm-softmmu/qemu-system-arm \
  --output /home/eduard/750d-qemu-lab/new-startup-run \
  --mode startup --mpu-fixture /path/to/private/startup-map-fixture.bin
```

For the paired negative control choose `--mode startup-gap` and the **old**
four-region prelude. Its mapper timeout is expected and checked, with no further
continuation. Inputs/outputs retain the existing identity/path gates and child
limits. The runner uses only its private virtual disk and local debugger socket.

Next: locate the actual property-package source/directory read during this
native startup and compare it with the known update records. Do not label a
zero-filled serial flash a genuine dump or hide failed property registration.
