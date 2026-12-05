# Native storage metadata and resource readiness

December 5, 2026. PC-only. This follows the remaining `0x20000` dependency
after the [initial FileMgr notification](750d-qemu-file-numbering.md).
**In this unchanged-peer control, the resource callback remains pending.** A
subsequent [owned-peer movie update](750d-qemu-movie-ingress.md) clears it and
reaches the next Startup SD-input check. Full Startup remains incomplete. No FIO file
write/readback, capture preparation or RAW recording is established.

## Publication and propagation

Startup registers RscMgr callback `FE0CE2D9` with argument `0x20000`. Its object
is published through global `0x4BE0`; offsets 184 and 188 retain the callback
and argument. The original filesystem/resource code publishes these four-byte
values for our owned FAT16 SD image:

| Property | Native producer | Value |
| --- | --- | --- |
| `0x02010007` | FileMgr | `2048` |
| `0x02010001` | FileMgr | `100` |
| `0x02010011` | FileMgr | `101` |
| `0x02010016` | FileMgr | `0xFFFFFFFF` |
| `0x0201000A` | RscMgr | `0x7DB5` |
| `0x02010004` | RscMgr | `0` |

The observer qualifies all six calls by task, stack, caller return, payload size
and value, then follows the original returns. The raw return word `0x80000000`
is recorded without success/error semantics: it is identical in both controls
and cannot establish propagation by itself.

The earlier synthetic package omitted these fields. Opt-in
`--storage-fixture zero` adds six owned four-byte zero initial values. They are
not recovered camera defaults. Native producers subsequently supply the values
above; the host does not write runtime storage objects or send a notification.

| Input | Native SD SHOOTSTORAGE flags | SD word at offset 16 | Native aggregate predicate |
| --- | --- | --- | --- |
| [Absent](evidence/750d-qemu-resource-absent.json) | `0x0D` | `0` | `1`, not ready |
| [Owned zero](evidence/750d-qemu-resource-zero.json) | `0x3F` | `2048` | `0`, ready for this local check |

Firmware records, QEMU, MPU preludes, SD backing image, remapped factory fields,
four runtime fields and the numbering scalar match between runs. The actual
`2048` value replaces an owned zero, demonstrating native software propagation.
The predicate return at `FE105042` is checked in RscMgr's original task/frame.
It does not prove global readiness or safe RAW buffers.

## Exact boundaries

The absent-field path reaches `FE1053EC`, finds the initial callback still
registered, and returns through `FE105982` without sending that notification.

The populated path reaches the estimated-size converter at `FE1D7122`, then
`FE1D71B4`: the rejection branch that would prepare an assertion in
`Resource/./EstimatedSize.c`, source line 1454. The observer stops **before
assertion setup and before calling the assert handler**. An independent
breakpoint at `FE52FA48` rejects an unexpected earlier assertion.

The rejected rate-like scalar is `0x51`. A [follow-up source observation](750d-qemu-movie-source.md)
now traces it to the original default-value copy spanning adjacent descriptor
words in this incomplete environment. It must not be interpreted as 81 fps on
the camera. The converter accepts values such as 2000, 2400, 2500, 2997, 5000, 5994
and 11988 rather than this input. No patched branch or supplied return bypasses
its rejection. Both runs retain Startup phase index 2 and dependency `0x20000`;
other dependencies can still be pending at this earlier observation boundary.

## Reproduction and limits

Use the [FileMgr command](750d-qemu-file-manager.md) with a fresh output path,
`--sd-fixture fat16 --file-number-fixture zero`, and append either
`--storage-fixture absent` or `--storage-fixture zero`. Other media, missing
numbering, unrelated modes and unknown choices are rejected before asset
creation. Omitting the storage option preserves the earlier numbering experiment.

Resource runs stop at instruction boundaries. Their
`uart_marker_observation_complete` is false: buffered UART markers may not yet
have reached the host file. A false marker flag here does not establish failed
card detection/attachment. The unchanged numbering regression still verifies
those UART markers separately.

`passed=true` qualifies the declared positive/negative boundary, including the
populated case's stop before a failure branch. It is not a successful-boot flag.
Both accepted cases remain alive with no native assert executed, no observed
CPU abort, and unchanged snapshot backing images.
