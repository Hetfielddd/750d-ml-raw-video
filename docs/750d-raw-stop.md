# RAW-component stop, pending address and restart

Five PC scenarios execute the native non-alternate RAW-component stop function and compare its behavior with actual RAW start and pending-address publication. The stop returns zero while leaving the complete tested 48-byte module state unchanged, including its pending address. It does not consult channel or packing registers. A subsequent start can consume that same pending address without any new configuration submission.

This is a software lifecycle result, not proof that hardware has stopped, a buffer is complete or pixels can be copied safely. The full driver stop is outside this experiment.

## Actual StopDriver component route

Static review of driver `StopDriver` at source `0xFE750E8A` finds the non-alternate RAW-component call at `0xFE750EE2` through ARM import `0xFE74F128`. The import's actual target is `0x01BB7329`, corresponding to RAW source body `0xFE839690` under the existing scoped application mapping. This experiment independently invokes that original source body; it does not execute the enclosing driver or assert a live boot mapping.

The native component reads initialized state at `0x01AC2220` and branch selector at state+24. With initialized state zero, it returns zero without touching the trigger. With initialized state one and selector zero, it calls the actual register writer through `0xFE86F890`, writes `0x80000000` to trigger location `0xD0008090` and its native shadow, then returns zero. The alternative branch calls another helper and is not executed here. The physical meaning and timing of the trigger write remain unverified.

The enclosing driver includes an event wait **before** this component call. Consequently these findings must not be generalized to say that the entire StopDriver never waits. They show that this particular component's return is not an independent channel-status or buffer-drain acknowledgment. Earlier [event-gate work](750d-start-gate.md) also leaves hardware frame completion unqualified.

## Five native scenarios

| Scenario | Pending before / after component stop | Checked subsequent behavior |
| --- | --- | --- |
| Uninitialized module | A / A | Stop returns zero without trigger access. The initial stale pending word is a fixture. |
| Initialized, empty pending | zero / zero | Stop writes the trigger and returns zero despite having no pending address. |
| Stop before start | A / A | Actual start then programs physical A, clears pending and returns, without another setter call. |
| Stop after start | zero / zero | Prior start consumed A. Stop leaves channel/packing state unchanged; a later empty start returns without register stores when the callback is null. |
| Repeated stop | A / A on both calls | Both stops write the same trigger value and return; neither consumes pending. |

A is the unmapped marker `0x5C62C000`, programmed by the native address setter as physical marker `0x1C62C000`. For initialized cases the actual pending setter first consumes an eight-byte address/control packet. That packet's page becomes inaccessible after publication, and no host writes reset pending between stop and start. Marker A is never mapped as image memory.

During every stop call, both the channel-register page at `0xD0004000` and the packing-register page at `0xD0037000`, together with their shadow pages, are inaccessible to the emulated CPU. The uninitialized case additionally makes the trigger page inaccessible. Successful native returns therefore do not depend on reading those registers. Their permissions are restored only for the separately entered later start. The exact stop stores, unchanged module state, preserved channel/packing values, native stack restoration and incoming CPU IRQ mask are checked. Repeated stop and subsequent start retain the same native-written state.

Controller locations are passive RAM. In the after-start case the channel command location retains its written value through stop; this is not a statement that the real peripheral would remain active. Command acceptance, write semantics, transfer progress and drain timing are not modeled.

## Comparison with the working donor

At pinned ML revision `142472e95054d73640f50789ac0fd66325499d82`, 7D2's ordinary abort/completion callback overrides are empty. Its usable recorder path instead redirects the upcoming buffer, processes the opposite buffer at the EVF/VSYNC hook, and uses synchronous full-width copying. The relevant local source was rechecked in `platform/7D2.112/function_overrides.c`, `src/state-object.c`, `src/raw.c` and `modules/raw_video/mlv_lite/mlv_lite.c`. This is a review of the pinned source, not a fresh upstream-head audit.

The separate 750D channel-2 CCD completion route remains associated with [ShootCapture/SCSState](750d-scs-event.md#shootcapture-ownership); it does not supply continuous EVF buffer identity merely because its register bank resembles the 7D2 bank. Likewise neither a zero stop return nor a surviving destination register substitutes for the donor's buffer-ownership ordering.

For a first-frame adapter, pending configuration, executed start, complete sensor data and safe read ownership remain distinct facts. The tested RAW-component stop is not sufficient by itself to qualify the latter two. The next work remains a completed-frame/address/cache contract, including the enclosing driver's actual stop/wait path if stopping is used as part of that protocol. Camera bindings stay disabled.

## Reproduction and limits

```sh
python scripts/probe_750d_raw_command_order.py /private/750d-analysis/record-06.bin --check-raw-stop
python scripts/verify_750d_native_evidence.py /private/750d-analysis/record-06.bin
```

[Derived evidence](evidence/750d-raw-stop.json) is separate from the unchanged original command-order report. The verifier replays it and checks rejection of wrong-size and wrong-hash main records. Unicorn 2.1.4 Cortex-A9 executes compatible scalar instructions, not a camera system. Scoped firmware/table/kernel mappings are experimental copies; globals, initialized non-alternate channel-1 state, shadow pointer and register RAM are supplied. Every native stage has a 256-instruction/0.5-second bound, with code/write guards. No native call is replaced by a successful stub. Full StopDriver, alternate RAW stop, transport, sensor DMA, pixels, peripheral semantics, cache coherence and frame leases are not validated. No camera or SD access occurs; firmware bytes remain private.
