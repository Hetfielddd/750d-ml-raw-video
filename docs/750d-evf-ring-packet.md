# EVF ring rotation and secondary-pointer publication

Reviewed December 3, 2026. Bounded PC execution of original 750D 1.1.0 instructions. No camera, SD card or pixels are used.

The [secondary-ring experiment](750d-secondary-ring.md) established four-slot initialization and software rotation. The optional `--evf-packet` mode now executes the actual EVF callers around those helpers and carries their pointer output through the complete native publisher.

## Two different caller orders

The routine containing the tested slices logs the label `evfSetParamInterrupt` (string at `0xFE2B9484`). It is distinct from `evfReadOutDoneInterrupt` at `0xFE2B9536`. The label and the executed pointer operations do not establish any physical completion event. Static inspection of original EVF table `0xFEA0B174` places this routine at event 4 in states 3 through 6, preserving each state. Event 5 in those same states instead points to `0xFE2B9536`. These are decoded original table entries; the new caller controls do not execute state dispatch or establish the physical producer of event 4.

| Caller slice (end exclusive) | Actual call order | Packet result |
| --- | --- | --- |
| `0xFE2B9278..0xFE2B927E` | Ring getter | Address at the current index |
| `0xFE2B91C8..0xFE2B91D2` | Ring advance, then ring getter | Address at the next index |

Both original caller slices store the returned address at SP +224, which is offset 32 in the packet starting at SP +192. No host copy supplies that packet pointer. Original publisher `0xFE309F14` then propagates it to configuration +112 (`0x6B400`). Exact call-order tracing checks both sequences.

In the advancing caller, ring +28 retains the old slot's address while the packet and published configuration contain the **next** slot's address. Index 3 wraps to zero. Therefore the saved previous pointer and the pointer submitted by this caller refer to different slots under these fixtures. Neither is automatically a completed-frame pointer.

## Controls and retained limits

Four original ring initializations use supplied resource storage and admission flags, as before. The original six getter/advance pairs per case are retained unchanged. A further six paired caller controls per case give 48 actual EVF caller/publication executions, covering ordinary rotation and wraparound with both zero and nonzero slot bookkeeping words.

The test poisons the packet pointer and final configuration pointer before execution. It verifies that native stores replace both with the expected slot address, preserve all ring addresses and bookkeeping words, and restore the bounded caller stack depth. The getter's logger body is explicitly omitted at checked continuation `0xFE26DAEE`; no logger return value is used. The full publisher executes and returns normally.

Earlier EVF packet fields are explicit zero fixtures in this optional experiment; this is not the original-property geometry replay. The initial ring index, resource table and pointer markers remain supplied. Admission into the two caller branches, the full `evfSetParamInterrupt` routine, its event registration, interleaving with capture, slot-bit lifetime and physical timing are not executed or inferred. In particular, these slices do not prove that the advancing branch runs on every frame, or that a returned previous pointer is safe for recording.

## Reproduction

```sh
python scripts/probe_750d_secondary_ring.py /private/750d-analysis/record-06.bin --evf-packet
python scripts/verify_750d_native_evidence.py /private/750d-analysis/record-06.bin \
  --property-record /private/750d-analysis/record-03.bin
```

[Derived EVF ring/packet evidence](evidence/750d-evf-ring-packet.json) is checked separately by the aggregate verifier, including unidentified-input rejection. The original default secondary-ring report and other saved reports remain unchanged. Instruction/read/write guards, bounded execution and disabled camera bindings remain in effect.

Next: establish actual branch admission and event ownership for this parameter-setting routine, then connect that ordering to real capture completion and reuse. Milestones 4 and 5 remain partial; no sensor frame or completed-frame lease has been obtained.

The subsequent [primary-pool experiment](750d-primary-pool.md) executes the native owner-flag branch deciding these two call orders and adds primary selection/retirement failures. It shows independent primary-pool and secondary-ring outcomes under supplied state. Earlier flag initialization, full-handler admission and physical completion remain open; the original isolated caller evidence above is unchanged.
