# Research event journal for a future single-frame diagnostic

Reviewed December 3, 2026. This is original diagnostic source and a compile-checked integration patch. No camera image or installable module has been produced. Nothing has been copied to the owner's camera or SD card.

## Purpose and current boundary

The recorder still lacks a qualified completed-frame source. More repetitions of an unqualified RAW callback cannot supply that fact. This journal prepares a way to observe primary-side event order and visible address changes if a separately authorized hardware diagnostic is later undertaken. It is not a RAW recorder or a completed-frame detector.

The collector records bounded before/after pairs around Canon's original state transition for EVF inputs 3/4/5 in old states 3..6. Original transition arguments and its result are retained. The integration patch selects the actual platform EVF object with `self == EVF_STATE`; it does not confuse the pointer-storage address with the state object itself. No RAW configuration, DMA redirection, camera-source gate or ordinary VSYNC feature is enabled by this work.

Files:

- `experimental/750d_event_trace.c` and `.h`: fixed-size pair collector.
- `experimental/750d_event_trace_adapter.c`: explicitly guarded 750D 1.1.0 primary-RAM sampler.
- `experimental/750d_event_trace_hook.patch`: optional source integration around the original `StateTransition` call.
- `scripts/inspect_750d_trace.py`: offline decoder for a complete stopped journal object.
- `scripts/test_750d_trace_arm.py`: ARM execution, source-patch and on/off compile checks.

## Observations, not frame ownership

Each snapshot samples the VD counter before and after the remaining fields, the RAW preparation candidate, three configuration pointer words, format flag, width and height. Pointer values are recorded, never dereferenced as pixels. The adapter reads only the reviewed primary-RAM locations; it has no MMIO or peer-memory read, file operation or allocation. The address bindings still lack validation on the owner's running camera.

The counter bracketing can expose a counter change during sampling. Matching counters do not prove an atomic/coherent snapshot. Counter values and trace tokens are not sensor-frame identifiers. There is no timestamp source, so this journal cannot measure the available copying interval or latency. It also does not observe peer RAW DMA status or prove cache visibility. Those remain separate requirements.

## Bounded collection and explicit control

A new zero-initialized collector is off. An explicit arm request accepts 1..64 complete transition pairs. At most 5,916 bytes are reserved, with no heap or circular overwrite. Collection stops at its configured limit. Only completed pairs contribute to the exported count. Reentry, mismatched pairing and token exhaustion stop collection; outstanding pairs prevent rearming or reading until their actual outer return is accounted for. Tokens remain monotonic across arms. Manual stop discards any unfinished pair rather than publishing it as complete.

The API requires serialized primary-task access, including arm/cancel/read. It has no locks, atomics or IRQ-safe control interface. A future integration must arrange arming/reading while the EVF writer is quiescent or provide reviewed synchronization. No menu, task command, memory exporter or camera-side file writer is supplied. There is no automatic arming or saving on boot.

The patch is guarded by `CONFIG_750D_CAPTURE_TRACE`, absent from the default build. The sampler additionally refuses compilation without explicit 750D and 1.1.0 research defines. These are compile guards, not runtime firmware detection or a safety guarantee. Enabling the patch alters timing and requires review and hardware validation before any reliance on observations.

## PC validation

```sh
python scripts/test_750d_trace_arm.py \
  --toolchain /path/to/arm-toolchain/bin \
  --build-dir /private/750d-analysis/event-trace-build \
  --upstream-source /path/to/pinned/magiclantern
python scripts/inspect_750d_trace.py /private/750d-analysis/event-trace-build/synthetic-primary-trace.bin
```

The tool builds the original C for Cortex-R4/Thumb and executes it under Unicorn's Cortex-R5 scalar ARMv7-R model. Tests cover a full 64-pair journal, no overwrite, guard preservation, filtering, reentry, unfinished/manual stops, mismatched tokens and token exhaustion. Adapter execution uses artificial primary RAM and checks the exact two sample-read sequences, including disabled/filter controls. An independent Python decoder reads the actual ARM-written object and rejects truncated, active and inconsistent journals.

Against pinned ML `142472e95054d73640f50789ac0fd66325499d82`, the patch passes `git apply --check --unidiff-zero`. The tool stages only a private copy of `state-object.c`, compiles it with the trace flag on and off, and checks that the off object has no trace references. The real upstream checkout is not modified. This is compilation of individual objects, not a linked camera firmware build, boot, installed module or physical test.

[Saved PC validation](evidence/750d-event-trace-arm.json) records these checks. The existing native firmware evidence is unchanged; no new native-frame claim is made.

## Remaining work before camera use

Runtime identity/address validation, serialized control/export, complete camera-build integration and an explicitly authorized test procedure remain outstanding. Most importantly, primary event/address observations must be correlated with actual RAW transfer completion and a stable source interval. The current diagnostic cannot close that gap by itself. The [first-frame readiness conditions](first-frame-readiness.md) and disabled Canon capture source remain unchanged.
