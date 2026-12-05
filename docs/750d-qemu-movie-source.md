# Source of the unsupported movie-size input

December 5, 2026. PC-only. This identifies the origin of the `0x51` scalar in
the [resource-manager rejection](750d-qemu-resource-readiness.md) in the unchanged
generic-peer control. A subsequent [owned-peer update](750d-qemu-movie-ingress.md)
now clears resource readiness in its declared synthetic environment. Full boot,
FIO write/readback and RAW remain unverified.

## Original initialization and copy

The pinned firmware's MPU/property descriptor at `FEA2850C` identifies class 1,
command `0x4E`, property `0x80000039` and an inline zero word at `FEA28518`.
The next descriptor starts at `FEA2851C`: its command word at `FEA28520` is
`0x51`, followed by property ID `0x8000003B`.

In this incomplete application-entry environment, the original registry
constructor copies **32 bytes starting at `FEA28518`**. That range includes the
adjacent descriptor words. The observer follows the actual memcpy call at
`FE395D1C` and its return at `FE395D20`, checks the source/destination bytes for
equality, then verifies native publication at `FE395D7A` of property
`0x80000039`, that payload pointer and size 32. Task and stack are matched to
Startup. The public report stores a source hash and selected descriptor metadata,
not a firmware-data block or disassembly.

This qualifies why `0x51` appears as payload word 2. It does not establish a
Canon firmware bug: the real peripheral and normal boot environment are absent,
and the virtual peer does not provide a complete 750D initialization exchange.

## Native path to the rejection

The same registry payload subsequently reaches the RscMgr event handler at
`FE106E62`, with property ID `0x80000039` and size 32. The observer checks the
exact original pointer, then follows its memcpy at `FE106E74` through return
`FE106E78`. The destination is resource-object offset 424. Its hash matches the
earlier default copy, and resource offset 432 contains `0x51`.

Later original code loads the first four movie-input words from offset 424 at
`FE10536C`. It calls `FE107EAC` at `FE105372`, passes the same words into
`FE1D735A`, and then `FE1D728E`. Every call is checked for task, original stack
offset, argument registers and caller return. Register `r2` remains `0x51`.
The last wrapper places those input words in its own stack frame and calls
converter `FE1D7122`. Word 2 therefore reaches the converter as the same scalar,
not as a host-supplied setting or a measurement of sensor frame rate.

The run stops at `FE1D71B4`, before assertion setup. The independent assert
breakpoint remains active during the resource observation. Startup dependency
`0x20000` is still pending. No CPU abort, native assertion execution, full boot,
successful file write or real RAW frame is claimed.

## Reproduction and comparison

Use the [storage experiment](750d-qemu-resource-readiness.md), selecting
`--storage-fixture zero`, and append `--movie-source`. This option requires the
existing FAT16, zero-numbering and populated-storage choices; incomplete choices
are rejected before asset creation. Observations are bounded and do not alter
firmware defaults, callbacks, queues, getter returns or runtime movie inputs.

The [source report](evidence/750d-qemu-movie-source.json) uses the original QEMU
binary (`750ad77d...`), identical firmware/ROM, virtual SD, property packages,
MPU prelude and initial request-line input as the previous populated-storage
control. The difference is additional debugger observation. A separate run with
the option omitted retains the previous resource rejection boundary.

The upstream generic MPU script explicitly describes itself as 60D-based and
warns about EstimatedSize assertions on newer models; see the pinned
[generic script](https://github.com/reticulatedpines/qemu-eos/blob/4b667a1d3c08ab7a55835d15ddbd884fa754946d/hw/eos/mpu_spells/generic.h).
It does not claim a complete 750D peer model.

A private experiment added an owned movie-mode peripheral reply. The packet
reached the original ingress, including a variant declaring exactly 32 payload
bytes, but did not replace the default registry value or resolve the blocker.
Those early runs did not qualify the update prerequisite and were not accepted
as a fix. The subsequent paired experiment below qualifies the prerequisite
using the declared owned peer; this source-only control remains unchanged.

The subsequent [movie-ingress comparison](750d-qemu-movie-ingress.md) identifies
the special receive path and its missing system-property prerequisite. It
supersedes the open update-path question above and publishes the owned peer
patch with explicit isolation and binary identity checks.
