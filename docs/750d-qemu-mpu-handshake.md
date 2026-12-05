# Native peripheral handshake releases the property-ready gate

December 5, 2026. PC-only. This follows the [previous Startup wait](750d-qemu-startup-wait.md)
through an actual request/reply exchange in the unmodified QEMU peripheral model.
It qualifies one startup dependency, not completed camera boot or RAW capture.

## Controlled difference: initial request-line state

The original firmware queues its first application packet `04 02 00 00`, marks
the native buffer pending, and writes `000C0003` to request register `D20B0884`.
The observer checks the actual CPU store, calling task and stack.

The upstream MPU model recognizes a request when bit `00010000` changes from
high to low. In the baseline application-entry run, the first request does not
start the exchange: the queued buffer remains pending and Startup still waits
for property readiness. This experiment supplies a controlled initial high bit
before application execution. It does **not** establish the real camera's reset
state or prove that complete boot from genuine ROM would need this intervention.

The owned 24-byte ARM [prelude](../experimental/750d_qemu_mpu_line_fixture.S)
executes at `00100200`, writes `00010000` once to `D20B0884`, and jumps to the
separate startup-map fixture at `00100000`. Its identity is checked before
creating output assets. A native CPU store is used; debugger memory writes do
not reproduce this MMIO transaction in the tested setup.

No Canon instruction, property getter return, ready flag, startup dependency,
message queue, or firmware callback is directly supplied or patched by the host.
The initial line level remains an explicitly artificial peripheral input.

## Original exchange and notification

The later original request store now starts the model's interrupt-driven
exchange. The original receive parser calls the actually registered property
ingress `FE445262`, with class `2`, ID `0`, and a 39-byte payload. Its return
address identifies the native parser call at `FE54802E`.

The observer follows the original ready branch and its registered callback
`FE0CE2D9`, with argument `2`, through the actual startup signal function. That
function returns zero and clears Startup's pending mask from `2` to `0`. The
original ingress then publishes its own ready flag, changing it from zero to
one. Stack and current-task bookkeeping are matched throughout this callback
chain. The task pointer during an interrupt is recorded as bookkeeping, not
misrepresented as ordinary task-owned execution.

The peer response comes from QEMU's existing **generic MPU spell set derived
from 60D**, not a captured or validated 750D exchange. Upstream uses this fallback
for 750D; its own comments describe only partial progress on this model. This
experiment proves the native software interaction with that virtual peer, not
physical microcontroller protocol/timing or sensor operation.

## Paired evidence

- [No initial line fixture](evidence/750d-qemu-mpu-handshake-absent.json): native
  request queued successfully; buffer stays pending, ready flag `0`, dependency
  mask `2`, no property ingress within the bounded observation window.
- [Explicit initial high bit](evidence/750d-qemu-mpu-handshake-high.json): the
  original receive path delivers the event, native callback returns `0`, pending
  mask becomes `0`, and the original ready flag becomes `1`.

The binary, original update records, artificial property packages, serial flash,
and startup-map prelude are identical. Only the declared initial line prelude
and initial PC differ. `passed=true` means these exact boundaries were observed.
The runner also checks that QEMU is still running at the observation endpoint;
an emulator process crash cannot be accepted as a completed observation.

## Next concrete blocker

The successful-handshake case continues until the original PropMgr caller
requests property `02000002`. Its getter returns `1` at `FE15B276`, matched to
the same task and stack. The following original code loads the output pointer
and dereferences it without checking that status. Failed outputs are undefined:
the observer stops at the failed return and never reads or dereferences them.

A longer private diagnostic run hit a QEMU invalid-memory assertion at the
following native load. That crashed run is **not** accepted evidence of startup
success. Nor does the similar factory ID `00000002` justify copying its payload
into this runtime namespace; the consumer's expected meaning/type must be
established first. This is the next data-contract target.

A subsequent [owned-runtime experiment](750d-qemu-runtime-consumer.md) qualifies
four local consumer inputs and the actual return of the next Startup callback.
It uses declared test values, not a claimed recovery of the missing camera data.

No execution of the next Startup phase, GUI, Magic Lantern, sensor frame or RAW
recording is claimed. The preceding missing-package and optional-property
findings remain valid for their own controls. The RAW backend stays disabled;
no camera or SD was accessed.

## Reproduction

Assemble the owned line prelude with the pinned ARM toolchain, keeping its
binary outside the repository:

```sh
arm-none-eabi-as -mcpu=cortex-r4 -o /private/line.o experimental/750d_qemu_mpu_line_fixture.S
arm-none-eabi-objcopy -O binary -j .text /private/line.o /private/line.bin
```

Expected binary SHA-256:
`5eaa1b67e622f85a2e765cd3f2f2bceeb5fe6e99f26b19d6a7dc7121cd7e4856`.

```sh
python3 /path/to/repo/scripts/probe_750d_qemu_entry.py \
  --records /path/to/private/firmware-records.bin \
  --qemu /home/eduard/750d-qemu-lab/build/arm-softmmu/qemu-system-arm \
  --output /home/eduard/750d-qemu-lab/new-mpu-handshake \
  --mode mpu-handshake --property-fixture factory-remap \
  --mpu-line-fixture high --mpu-line-prelude /private/line.bin \
  --mpu-fixture /path/to/private/startup-map-fixture.bin
```

Repeat with `--mpu-line-fixture absent`, omit `--mpu-line-prelude`, and use a new
output directory. The baseline QEMU binary is used for both; inherited SIO
alignment settings are cleared. No QEMU source patch is required.
