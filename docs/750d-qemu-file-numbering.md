# Native initial FileMgr readiness from an owned numbering property

December 5, 2026. PC-only. This resolves the specific pending `0x10`
dependency identified in the [FileMgr experiment](750d-qemu-file-manager.md)
under explicitly artificial inputs. It does not complete Startup or establish
file writes, capture preparation or RAW video.

Follow-up: the remaining [resource-manager dependency](750d-qemu-resource-readiness.md)
now has a native storage-publication and local-readiness experiment, with an
explicit stop before the next unsupported estimated-size input assertion.

## Cause and controlled input

The native FileMgr property-event handler has a branch identified by its own
diagnostic string `PROP_NUMBER_OF_CONTINUOUS_MODE`. It accepts a scalar at
property ID `0x02040008`, compares it unsigned against 9999, and stores an
accepted value at FileMgr object offset 108. When its original state query
returns zero, it invokes the registered callback and clears its callback fields.

Our previous synthetic runtime package omitted this field. A new opt-in
`--file-number-fixture zero` adds a four-byte owned zero to that package before
QEMU starts. This is **not a recovered camera default**, calibration or a value
read from a camera. The field is separate from the existing four runtime fields;
their contents remain unchanged. No guest callback, notification, task state,
getter result or pending mask is written by the host to release this dependency.

The earlier callback replacement is therefore not evidence of a Canon firmware
bug. In this incomplete application-entry environment, an omitted property was
enough to prevent an earlier notification from occurring before that replacement.

## Observed original execution

The observer checks the original registration first, then follows at most 32
FileMgr property events. Eleven other events precede the target in the accepted
run. It verifies task identity, stack bounds and the supplied scalar in the
native event payload. It then follows these actual instructions and calls:

1. `FE47DC8C`: native property-event handler receives `0x02040008`.
2. `FE47E2A8`: original scalar store; the state getter subsequently returns zero.
3. `FE0CE2D8`: initial readiness callback is invoked with `r0=0x10`, `r1=0`,
   `r2=0x24` and original return address `FE47E2C3`.
4. At return `FE47E2C2`, Startup's pending mask changes from `0x420010` to
   `0x420000`. Exactly the initial FileMgr dependency has cleared.
5. At `FE47E2CA`, the original handler has cleared both callback fields.
6. The later write watchpoint still identifies `FE47FAA0` replacing those
   now-zero fields with callback `FE0CE2D9` and argument `0x400000`.

Debugger breakpoints and single steps are observational instrumentation; their
timing does not establish physical-camera event timing.

## Paired FAT16 controls

| Property input | Initial callback argument at later replacement | Pending mask at filesystem attachment |
| --- | --- | --- |
| [Absent](evidence/750d-qemu-file-number-absent.json) | `0x10`, initial dependency still pending | `0x20010` |
| [Owned zero](evidence/750d-qemu-file-number-zero.json) | `0`, initial notification completed and fields cleared | `0x20000` |

Both accepted runs use the same firmware records, baseline QEMU binary, MPU
preludes, other property values and identical owned FAT16 SD backing image.
Both reach original card identification, partition mapping and filesystem
attachment markers, with the backing image unchanged through snapshot mode.
Only the selected numbering property input differs. No complete Startup gate
release is claimed: dependency `0x20000` remains at this observation boundary.

## Reproduction

Use the command in the [FileMgr instructions](750d-qemu-file-manager.md) with
`--sd-fixture fat16`, a fresh output directory, and append either:

```sh
--file-number-fixture absent
```

or:

```sh
--file-number-fixture zero
```

Omitting this option preserves the earlier absent-field behavior. Other modes
reject it before creating assets. Unknown values are rejected as well.

This removes one specific virtual startup blocker. Catalog completion, native
FIO write/readback, GUI, ML execution, real sensor pixels, completed-frame
ownership and RAW recording still need independent evidence.
