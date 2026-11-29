# Vtimer IRQ source of the driver's full event mask

The [start-gate investigation](750d-start-gate.md) already showed that driver callback `0xFE750D04` can set all bits of `0x8000007F`. A new bounded experiment traces its registration slot and the actual Vtimer handler that invokes it, then applies the native ALL-bit decision to the resulting event object. This qualifies an alternative software source of the gate flags; it does not qualify a completed sensor frame.

## Registration preparation

The original driver initialization literal at `0xFE7510E8` contains callback `0x80009925`, corresponding to source `0xFE750D04` under the reviewed driver alias. A separately entered native registration tail at `0xFE839FF8` stores that callback in slot `0x01AC22CC`. The experiment stops before helper `0xFE920CC2`. The earlier initialization, logging and interrupt-mask operations are not executed or assigned successful returns.

Two further registration-preparation slices execute the original argument setup, stopping before registration veneer `0xFE86F908`:

| Native name | IRQ number | Handler pointer | Handler argument |
| --- | --- | --- | --- |
| `VTMRHead` | 278 | `0x01BB7C55` | 0 |
| `VTMR2` | 326 | `0x01BB7C59` | 0 |

The second pointer corresponds to source `0xFE839FC0`, labeled `_VtimerInterruptCBR` in the firmware. This is a different registration from the separately checked [RAW channel IRQ 0x41 / 65](750d-irq-registration.md). The controller registration and enable operations do not execute in this experiment, and the preparation alone does not establish physical delivery or timer frequency.

## Native handler-to-event path

Four cases combine a stored null/real callback with driver timer-enable field +40 equal to zero/one. Each directly invokes `0xFE839FC0`. Its diagnostic call at `0xFE8A48CC` is an explicit cut. The continuation at `0xFE839FD0` retains its original frame and executes the actual helper `0xFE920D76`: write one to `0xD206D180`, read the same word, then return. That location is passive RAM in the test; hardware acknowledgement semantics are not modeled.

The handler then loads the callback from the slot populated by the native registration tail. A nonnull callback executes the actual driver timer function and event-set wrappers, including the original kernel lookup and no-waiter update. No host event flags are inserted between the timer handler and the decision check.

| Callback installed | Driver timer enabled | Event flags after handler | Native ALL-bit decision for `0x8000007F` |
| --- | --- | --- | --- |
| No | No | `0x200` | Reaches blocking boundary |
| No | Yes | `0x200` | Reaches blocking boundary |
| Yes | No | `0x200` | Reaches blocking boundary |
| Yes | Yes | `0x8000027F` | Returns zero immediately |

The initially supplied component mask at driver+4 remains `0x22` in all four cases. With a callback and timer enable, the timer path adds the full gate mask without changing that component mask. The native ALL-bit decision consumes the same resulting event object; missing-bit cases stop before the blocking code, without inventing a scheduler wakeup. Successful handler and decision calls restore their stacks.

The only physical-location read is `0xD206D180`. Guards reject RAW-state access at `0x01AC2220` and every other physical-register read; channel status, destination and image memory are not consulted. The source performs no frame-address or transferred-byte-count qualification along this checked path.

## Consequence for completed-frame ownership

This extends the earlier directly invoked driver-timer test to its real registration slot and Vtimer callback. It explains how a distinct interrupt path can satisfy the software gate. The event mask therefore cannot independently identify which RAW destination completed or establish a safe copy interval.

The test does not determine whether the real timer fires before or after RAW completion, whether Canon relies on other timing guarantees, or whether the mask is a recovery mechanism. Those require further evidence. The missing recorder contract remains a qualified whole-frame boundary tied to the destination selected at start and its reuse/cache constraints.

## Reproduction

```sh
python scripts/probe_750d_timer_irq_source.py /private/750d-analysis/record-06.bin
python scripts/verify_750d_native_evidence.py /private/750d-analysis/record-06.bin
```

Requires Unicorn 2.1.4 and the hash-identified 750D 1.1.0 main-code record. It uses the Cortex-A9 scalar model with the scoped peer low-kernel and driver aliases, not a complete camera emulator. Firmware is read/execute; state and the timer-location RAM are non-executable. Code and read/write guards restrict each stage, with a 512-instruction/0.5-second bound. Callback registration preparation, handler invocation and ALL-bit decision are separate stages with declared cuts. No physical interrupt delivery, timer progression, sensor DMA, pixel copying or camera bindings are enabled. Camera and SD card remain untouched. [Machine-readable evidence](evidence/750d-timer-irq-source.json).
