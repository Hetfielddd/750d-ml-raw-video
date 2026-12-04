# QEMU 750D application entry reaches the native initial-task handoff

December 4, 2026. PC-only. This is an explicit application-entry experiment with
synthetic startup state, **not a normal reset boot, complete camera emulation,
or RAW acquisition**. No Canon firmware instruction is changed.

## Observed result

The [runner](../scripts/probe_750d_qemu_entry.py) now executes the original 750D
1.1.0 application entry in the actual QEMU 750D/Cortex-R4 model. With the
explicit MPU fixture described below, the original code:

1. Enters ARM code at `FE0A0000`, switches to Thumb, sets the early stack and
   executes the original MMIO preparation helper at `FE0CCFCC` through return.
2. Copies all three initialized-data/vector/kernel regions into their native
   destinations. Their entire contents match the identified application data.
3. Clears the entire BSS region, whose initial contents were poisoned `A5`.
4. Runs `cstart`, clears its parameter structure through the actual relocated
   helper, and reaches `create_init_task` at `80000F78`.
5. Executes low-level kernel initialization and dispatches the native initial
   task at `FE0CD214`, with its new stack `002E9108`.
6. Runs that task through its memory-size check, early service setup and native
   final handoff at `FE0CDD36`. Execution stops **before that continuation**.
   Nine additional observed destinations qualify the setup path without
   replacing returns. One native IRQ is observed in the saved run; its count
   is model/timing dependent and is not a sensor event.

The runner does not replace helper returns, manually populate the kernel
parameter structure, write a task control block, or set PC to the initial task.
The last debugger PC override is the synthetic prelude before application entry.
QEMU breakpoints observe subsequent destinations without patching ROM bytes.

| Original source | Native destination | Verified bytes |
| --- | --- | ---: |
| `FED58B7C` | `00000000` | 15,692 |
| `FED5C8C8` | `80000800` | 35,360 |
| `FED652E8` | `00004000` | 222,112 |

The first copy rounds its original unaligned end `3D4A` up to `3D4C`, following
the actual four-byte loop. These source/destination/end values are read from
the identified application's entry literals. The BSS clear spans
`0003A3A0..0008F993`, 349,684 bytes. All destinations are poisoned before native
execution, so zero-initialized emulator RAM cannot satisfy these checks by itself.
The copied bytes and BSS are checked before entering `cstart`; kernel startup
is expected to modify this memory later.

The native kernel parameter structure reports `user_mem_start=001CC400`,
`user_mem_len=001149F4`, `sys_objs_start=002E0DF4`,
`sys_mem_start=002E8000`, and `sys_mem_len=000E4000`. The application itself
constructs these values. `001CC400` agrees with the previously checked core
link address. No ML reservation or ML loader runs in this experiment.

The [positive report](evidence/750d-qemu-entry-mpu.json) records the binary,
firmware and fixture identities, fifteen actual stop points, relocation hashes and
parameter values. It contains no firmware bytes or disassembly.

## Negative control: a direct jump is insufficient

With QEMU reset CPU state and only PC changed to `FE0A0000`, single stepping
reaches the original startup, then observes an instruction permission fault:
`IFSR=0xD`, `IFAR=FE0A00A0`. The CPU enters abort mode and the low vector area.
The [negative report](evidence/750d-qemu-entry-reset.json) records 113 steps,
including the final abort-mode CPSR. This is an expected failed startup control.

The initial code preserves SCTLR.M while clearing the high-vectors setting.
QEMU's PMSAv7 default address-map implementation allows high ROM execution
under that setting and removes that permission after it is cleared. Its MPU
region table is empty at reset. The positive experiment supplies an enabled
MPU and explicit regions before entry. This demonstrates dependency on startup
memory state **in this model**; it does not recover the real bootloader's MPU
table or independently establish the real processor's behavior.

## Supplied state and remaining gaps

The [MPU prelude](../experimental/750d_qemu_mpu_fixture.S) runs from `00100000`.
It defines four explicit test regions and enables SCTLR.M:

| Region | Base | DRSR | DRACR | Test coverage |
| --- | --- | --- | --- | --- |
| 0 | `00000000` | `39` | `303` | 512 MiB main RAM |
| 1 | `FC000000` | `33` | `121` | 64 MiB ROM including its mirror |
| 2 | `C0000000` | `39` | `1100` | 512 MiB MMIO, execute-never |
| 3 | `80000000` | `2D` | `303` | 8 MiB BTCM window |

These are MPU permission extents, not backing-memory sizes. The machine's
static BTCM backing is 64 KiB; the tested stack and copied BTCM region fit
inside it. No larger BTCM allocation or actual hardware size is established.

This table is deliberately a **test fixture**, not recovered camera MPU or
cache configuration. In particular, its RAM permissions and attributes cannot
qualify RAW visibility, cache maintenance, or an installable diagnostic build.
The native application's later region-1 update still executes unchanged.

As documented in the [input audit](750d-qemu-system.md), required original
startup assets remain missing. This runner creates a private 32 MiB emulator
ROM with known records at their file addresses and `FF` for absent bytes,
an explicitly synthetic zero-filled 8 MiB serial flash, and a zero-filled
1 MiB CF backing file. The initial PC word remains `FFFFFFFF`; the debugger
explicitly selects the test entry. These files must not be distributed as
camera dumps or used on a camera. They are not reconstructed original images.

The fixture allows **controlled partial execution despite those missing data**;
it does not remove the normal-startup blocker. The initial task's early service
setup uses QEMU's modeled devices. The run stops before later startup, menus,
Live View, ML, sensor activity or recording.
No completion/ownership/cache finding for RAW is established. Roadmap milestones
4 and 5 remain partial.

## Reproduce on the PC

Build QEMU using the [system-emulation instructions](750d-qemu-system.md).
Assemble the project's own prelude (no Canon bytes are in this source):

```powershell
arm-none-eabi-as -o ../private-eos/qemu-startup-fixture.o experimental/750d_qemu_mpu_fixture.S
arm-none-eabi-objcopy -O binary ../private-eos/qemu-startup-fixture.o ../private-eos/qemu-startup-fixture.bin
```

Then run in Linux/WSL, using your actual absolute paths. Output must be a new,
short Linux directory outside the repository, never a physical card or device.

```sh
python3 /path/to/repo/scripts/probe_750d_qemu_entry.py \
  --records /path/to/private/firmware-records.bin \
  --qemu /home/eduard/750d-qemu-lab/build/arm-softmmu/qemu-system-arm \
  --output /home/eduard/750d-qemu-lab/new-mpu-run \
  --mode mpu --mpu-fixture /path/to/private/qemu-startup-fixture.bin
```

For the negative control use `--mode reset` without `--mpu-fixture`, and another
new output directory. Input records and the fixture are identity-gated before
creating the private images. QEMU runs halted initially, uses a local Unix GDB
socket, has no network debugger listener, and is terminated after observation.
Socket operations have two-second limits; the child has CPU and log-size limits.
Failures retain a private report/log for review and exit nonzero.
Eight [input/output rejection controls](evidence/750d-qemu-entry-guards.json)
also pass before emulator start or asset creation: corrupted/short records,
corrupted fixture, a fixture in reset mode, an existing output directory, and
an output path inside the repository, and both mismatched startup/gap fixtures.

Next useful step: review and run the native `FE0CDD36` continuation toward
device/menu initialization, identifying every unavailable peripheral/flash assumption.
Do not enable RAW or interpret an artificial image as a sensor frame.

The separate [startup-map extension](750d-qemu-startup-map.md) now executes that
continuation with a separately identified five-region fixture, retaining the
old four-region fixture as a failing control. It stops at a native missing-property
error and does not alter the acceptance limits of the earlier reports.
