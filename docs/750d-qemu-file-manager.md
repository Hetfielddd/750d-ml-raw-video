# Native FileMgr callback replacement and a virtual SD filesystem

December 5, 2026. PC-only. This follows the remaining `10` hex dependency from
the [runtime-consumer experiment](750d-qemu-runtime-consumer.md) into the original
FileMgr registration. It also adds a reproducible virtual SD input. No physical
camera, card, disk partition or existing image is formatted or accessed.

Follow-up: an [opt-in owned numbering property](750d-qemu-file-numbering.md)
now qualifies the original initial `0x10` notification. The absent-field controls
below retain their original meaning; the full Startup gate remains unresolved.

An optional [storage/resource observation](750d-qemu-resource-readiness.md)
now follows native SD metadata to its consumer and stops before the next
unsupported estimated-size input assertion. It uses separate instruction
boundaries rather than claiming the UART-marker endpoint below.

## Registration and the actual writer

Startup calls `FE541428` from `FE0CEB90`. The observer checks the same task and
stack, its four register arguments and five stack arguments. The function
returns `0` at `FE0CEB94`, creates its real object, and stores callback
`FE0CE2D9` with argument `10` hex at object offsets `60` and `64`.

A debugger **write watchpoint** on offset `64` identifies the original writer,
not a guessed caller: the FileMgr task stops at `FE47FAA0`, before its original
double-word store. The old argument is still `10`; the original registers hold
the same callback and new argument `400000` hex. Startup's `10` dependency is
still pending at this instant. After removing the watchpoint, the observer
single-steps that actual store and checks the new fields in memory.

The containing function's native diagnostic name is `fmPrepare`. The saved
caller return is read from its original stack frame; its live LR has already
been changed by a logging call and is not treated as the original caller.
Task identity and stack bounds are checked. No callback, notification, argument
or scheduling yield is written by the host in these accepted scenarios.

This establishes the observed replacement under the virtual inputs. It does
**not** establish a Canon firmware bug or a hardware timing fix. The earlier
initialization/notification path and why the initial dependency is still pending
remain to be traced. A separate private scheduling-yield diagnostic did not
release that dependency; it is not included in these accepted runs.

## Three media controls

Previously the runner supplied only a blank CF image, which the QEMU model
requires, and no SD backend. The new fixed SD fixture creates a **new regular
file** of 64 MiB. One variant is zero-filled; the other contains an owned MBR,
a FAT16 partition beginning at sector 2048, two FATs and an empty root with a
test volume label. It contains no Canon firmware or camera data.

QEMU receives this file through its separate `if=sd` interface, with
`snapshot=on`. Guest writes go to a temporary overlay; the backing file's hash
is checked again after QEMU stops. Existing files/devices are rejected by
exclusive file creation. Host tests independently check partition/volume bounds,
FAT16 cluster classification, FAT capacity, matching FAT copies and root layout.

| Input | Native observation | Evidence |
| --- | --- | --- |
| No SD backend | Original SD device-creation error | [Absent](evidence/750d-qemu-file-manager-absent.json) |
| Blank 64 MiB SD file | QEMU card identified, no mapping of the test FAT partition | [Blank](evidence/750d-qemu-file-manager-blank.json) |
| Owned FAT16 SD file | QEMU card identified, partition mapped at sector 2048, original filesystem attachment marker | [FAT16](evidence/750d-qemu-file-manager-fat16.json) |

These are original firmware UART observations, not host messages. Identification,
partition mapping and an attachment marker do not prove completed catalog
initialization, FIO writes/readback, recording throughput or safe frame buffers.
The same FileMgr callback replacement is independently observed in all three
cases. A formatted SD input alone does not release the remaining Startup gate.

Each report also snapshots three native drive records using the reviewed local
predicate at `FE47D660`: offsets `200`, `204`, `208` and `232`, with record stride
104. `local_predicate_would_block` is a **host calculation from those words**,
not a claim that the native predicate was called at that sampled instant. In
the FAT16 snapshot none of those local terms blocks, while Startup still has
pending dependencies. Those local words do not establish global FileMgr
readiness or delivery of the earlier callback argument.

## Reproduction and boundary

Use the same private records, baseline QEMU, startup-map and owned initial-line
preludes as in the [handshake instructions](750d-qemu-mpu-handshake.md):

```sh
python3 /path/to/repo/scripts/probe_750d_qemu_entry.py \
  --records /path/to/private/firmware-records.bin \
  --qemu /home/eduard/750d-qemu-lab/build/arm-softmmu/qemu-system-arm \
  --output /home/eduard/750d-qemu-lab/new-file-manager \
  --mode file-manager --property-fixture runtime-neutral \
  --mpu-line-fixture high --mpu-line-prelude /private/line.bin \
  --mpu-fixture /path/to/private/startup-map-fixture.bin \
  --sd-fixture fat16
```

Repeat with `--sd-fixture absent` and `blank`, using new output directories.
There is no media-device path argument. SD options are rejected in other modes.
The previous `picture-runtime` mode retains its original expected wait.

`passed=true` qualifies the declared registration, write-watchpoint, original
store and media observations. The native Startup gate remains unresolved.
No complete boot, GUI, ML execution, capture preparation, sensor frame or RAW
recording is established. The existing child file-size/CPU limits also remain;
this is not a sustained storage-performance test.
