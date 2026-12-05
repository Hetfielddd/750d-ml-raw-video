# Startup waits for the property-ready notification

December 5, 2026. PC-only. The next startup boundary is now identified by
original task execution and its saved queue-wait context, rather than the CPU
address sampled when a debugger timeout happens.

## Observed chain

Three original tasks clear the first startup dependency mask through the native
signal function `FE0DA032`. Their actual returns match each task and stack:

| Source task | Signal mask | Remaining dependencies |
| --- | --- | --- |
| init | `00010000` | `02008000` |
| SFRead | `00008000` | `02000000` |
| RomRead | `02000000` | `00000000` |

These signals report completion of their startup work; they do not prove that
the artificial serial-flash contents are valid camera settings.

The Startup task then dispatches the original phase-0 callback `FE0CE2FB`.
Within it, the native property-init registration at `FE445524` receives
`(1, 20, FE0CE2D9, 2)` and returns `0`. The observer verifies the actual registered
callback and argument in the property state at `500C`, plus the installed
property event ingress `FE445263` in slot `4FA8`.

After phase 0 returns, the original six-entry startup table has index `1`,
pending mask `2`, and next callback `FE0CEB15`. Startup enters its actual queue
receive at `FE0D9ED0`, with its real queue ID and timeout argument zero. The next
callback does not execute within the two-second socket observation bound.

The observer then checks the **suspended Startup task**, not whichever other
task currently runs: its wait object matches the saved context's register, the
context points back to the same task, its stack address is in bounds, and its
saved PC/LR are the original queue-switch path `FE172B3C` / `80003D1D`.
The property-ready flag remains zero and the startup dependency remains `2`.
At the sampled endpoint, the running task is PowerMgr. Its loop at `FE1F8428`
therefore did not identify the Startup task's blocked location.

## Paired virtual-input control

- [Empty packages](evidence/750d-qemu-startup-wait-empty.json)
- [Declared factory remapping](evidence/750d-qemu-startup-wait-remap.json)

Both cases retain the same baseline QEMU binary, original update records,
five-region prelude, zero-filled serial flash and blank CF fixture. They differ
in the explicit property packets described in the [preceding experiment](750d-qemu-factory-fixture.md).
Both reach the same dependency wait. Filling those seven fields is therefore
insufficient to release this specific startup gate under the tested inputs.
This does not establish that the missing fields or serial data are irrelevant
to later operation.

No ready flag, callback return, queue message, timer deadline, or Canon
instruction is supplied by the host. `passed=true` means the expected wait was
observed. It does not mean the camera finished booting or a permanent deadlock
was established.

## Next target and limits

A private instruction review identifies the registered ingress at `FE445262`.
Its local ready branch requires its first argument to equal `2`, second argument
to equal `0` or `14`, and the ready flag to remain zero. That branch loads the
registered callback/argument and invokes them. **This predicate is a code-reading
finding, not evidence that such an event was delivered.** The source, protocol,
and reason for the event's absence are the next target; no particular physical
processor or hardware fault is inferred yet.

A subsequent [controlled initial-line experiment](750d-qemu-mpu-handshake.md)
now follows a native virtual-peer reply through that ready branch and clears
the dependency. It retains explicit artificial initial-state and peer-reply
provenance, and stops at the next failed property consumer.

The earlier optional `01000010` lookup remains optional at its reviewed caller.
The [missing-package delayed abort](750d-qemu-startup-error.md) is a different
qualified path under different artificial inputs. This readiness wait does not
erase or replace that evidence.

There is still no completed camera boot, GUI, ML execution, sensor frame,
completed-frame ownership proof or RAW recording. The supplied startup map and
namespace-remapped packages remain virtual fixtures, not recovered hardware
configuration or calibration. No physical camera or SD was accessed.

## Reproduction

```sh
python3 /path/to/repo/scripts/probe_750d_qemu_entry.py \
  --records /path/to/private/firmware-records.bin \
  --qemu /home/eduard/750d-qemu-lab/build/arm-softmmu/qemu-system-arm \
  --output /home/eduard/750d-qemu-lab/new-startup-wait \
  --mode startup-wait --property-fixture factory-remap \
  --mpu-fixture /path/to/private/startup-map-fixture.bin
```

Repeat with `--property-fixture empty` and a new output directory. Mode-specific
fixture/flag restrictions and the existing input, socket, CPU and log bounds
apply. IRQ counts and the currently running task are emulator observations,
not physical timing guarantees.
