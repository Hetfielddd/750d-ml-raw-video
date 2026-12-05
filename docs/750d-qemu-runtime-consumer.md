# Owned runtime settings let the next Startup callback complete

December 5, 2026. PC-only. The [previous handshake experiment](750d-qemu-mpu-handshake.md)
stopped at a failed `02000002` lookup. This experiment supplies four explicitly
owned runtime values, follows their original consumer, and observes the next
Startup callback enter and return through its original dispatcher.

## Reviewed local data contract

The consumer at `FE15B252` selects image-processing behavior using an incoming
selector and stored runtime settings. Its logging refers to adjective/situation
selection; this does not establish a complete public meaning for every field.
The current virtual-peer-driven invocation supplies selector `3`.

| Property | Reviewed reads | Owned virtual payload |
| --- | --- | --- |
| `02000002` | First 32-bit word, saved in consumer state | `3` as a four-byte word |
| `02050019` | First two 32-bit words | Eight zero bytes |
| `0205001A` | First 32-bit word | Four zero bytes |
| `02050036` | First 32-bit word, saved in consumer state | Four zero bytes |

These sizes are the requirements of the reviewed local consumer, not proof of
the complete schema on a physical camera. The helper for `02050019` has optional
update paths based on its two words and the selector; the helper for `0205001A`
uses selected numeric cases. The tested selector and zeros traverse those
original branches without entering their additional update calls.

All four payloads are owned examples. In particular, `02000002` is **not**
populated by reinterpreting factory `00000002`. Numeric suffix matching would
not establish a compatible value. No camera default, restored setting or
calibration equivalence is claimed.

## Native execution evidence

The `runtime-neutral` package choice extends the earlier declared factory-remap
fixture by these four fields. The same input identities, baseline QEMU binary,
line prelude, startup-map prelude and generic virtual peer remain in use.
Generated packages stay in checked gaps outside the known update records. Their
metadata now lists the owned bytes separately from factory-derived payloads.

The original getter returns zero for all four properties. The observer checks
the same PropMgr task and caller stack, returned lengths, pointers in the RAM
alias and exact payloads. Native consumer stores are then checked in state
`0002A3AC`: selector at offset `4` becomes `3`, and control at offset `40` becomes
zero. Neither getter outputs nor those consumer-state fields are written by the
host.

The original Startup dispatcher invokes callback index `1`, `FE0CEB15`, arriving
at `FE0CEB14` with its real dispatcher return address and stack. The observer
then follows its **actual return** at `FE0D9F2A`, qualified to that task/frame.
This callback completes under the declared virtual inputs.

Startup next waits on its actual queue. During the bounded continuation, the
remaining dependency mask settles at `10` hex, wait index `2`; callback
`FE0CEF87` does not enter within the two-second observation bound. The saved
Startup context is checked against its task pointer, wait object and stack.
This identifies the next boundary without mistaking a sampled PowerMgr loop for
the Startup task's wait.

[Accepted execution report](evidence/750d-qemu-picture-runtime.json).
`passed=true` qualifies the stated reads, stores, callback return and expected
later wait. It does not mean complete boot, GUI, Magic Lantern, capture
preparation, a sensor frame or RAW recording.

## Controls and remaining work

The unchanged `mpu-handshake` mode still stops at the failed `02000002` getter
when those four owned fields are absent. A regression run confirms that boundary
is preserved. The new `runtime-neutral` choice is restricted to `picture-runtime`
mode, which requires the explicit high-line fixture; it cannot silently change
other experiments.

The next task is to identify the original producer of dependency bit `10` at
wait index `2`. A longer private continuation did not reach capture preparation
`FE0CF88E`. The peripheral initial state, generic 60D-derived replies, previous
factory namespace remapping and missing real persistent data remain limitations.
No physical camera or SD was accessed; the RAW backend remains disabled.

The subsequent [FileMgr/SD experiment](750d-qemu-file-manager.md) qualifies the
actual registration and replacement of that callback argument, plus native
virtual-card and filesystem startup observations. It does not yet release the gate.

## Reproduction

Use the owned line prelude assembled as described in the [handshake instructions](750d-qemu-mpu-handshake.md).

```sh
python3 /path/to/repo/scripts/probe_750d_qemu_entry.py \
  --records /path/to/private/firmware-records.bin \
  --qemu /home/eduard/750d-qemu-lab/build/arm-softmmu/qemu-system-arm \
  --output /home/eduard/750d-qemu-lab/new-runtime-consumer \
  --mode picture-runtime --property-fixture runtime-neutral \
  --mpu-line-fixture high --mpu-line-prelude /private/line.bin \
  --mpu-fixture /path/to/private/startup-map-fixture.bin
```

All private firmware-derived assets remain outside the repository. The report
publishes only their metadata and hashes, plus the four owned example payloads.
