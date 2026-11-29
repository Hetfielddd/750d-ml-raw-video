# Processing commit after RAW start

The native call at driver instruction `0xFE750E62` selects source `0xFE8B678E` through import `0xFE74F40C`. Its entire reviewed sequence now executes on the PC through all 20 direct helper entries, including its final tail call and return. Two connected scenarios run it immediately after the previously checked RAW and post-RAW calls, retaining the original driver frame until `0xFE750E66`.

## Software state selects command writes

The standalone probe covers 16 combinations of two supplied software gates and four register-shadow values. The first gate, at `0x01AC41E8`, is supplied as 0/1. The second, at `0x01AC4518`, is supplied as 0/3. Nine conditional helpers receive shadows of 0, 1, 2 or `0xFFFFFFFF`. Every physical register location starts at a conflicting marker `0xDEADBEEF`, and the read guard rejects every physical register read.

The first native helper conditionally writes zero to three configuration locations and then 1 to each, in order. Another gate tests bit 0 and writes zero followed by the full supplied gate word, so input 3 produces a later value of 3. Nine further helpers obtain values through the actual register-shadow reader and produce zero/one command pulses only when that shadow equals exactly 1. Values 0, 2 and all bits set skip these pulses. Unconditional helpers emit the remaining reviewed command writes.

This distinguishes software-shadow decisions from a physical channel-status test. With both gates disabled and conditional shadows equal to 2, the complete function emits 14 stores. With first gate 1, second gate 3 and all nine conditional shadows equal to 1, it emits 40. Exact ordering, all 20 helper entries, shadow/physical-location agreement for written registers, and stack restoration are checked. The native calls and register reader/writers execute normally, without supplied success returns.

## Connected driver execution

Cases 19 and 20 of the timer-to-start probe continue through enabled descriptor preparation, event wait/clear, both supplied SAF channels, RAW start, the next three helpers and this complete processing-commit function. The post-RAW two-channel component also has both supplied address fields present in these cases. The processing function runs through the application runtime aliases used by the real import, while the standalone experiment runs its source-address copy.

The connected cases cover the 40-store enabled combination and the 14-store disabled combination described above. They verify exact stores, native call order, unchanged driver/event flags, interrupt-mask preservation and the unchanged driver stack at return. Execution stops at `0xFE750E66`, before processing-start import `0xFE74F3FC` and its target source `0xFE8B6514`. Cases 21/22 now execute the later processing start and driver tail through native return for supplied disabled-extra-processing states. [Complete driver return](750d-processing-start.md).

The observations establish command ordering and the reviewed software decisions. They leave device command acceptance, real DMA, frame completion and identity, cache visibility and safe source reuse unverified. Registers behave as passive RAM, and the compatible scalar code runs in Unicorn's Cortex-A9 model rather than a complete DIGIC6/Cortex-R4 camera. Supplied gates and shadows are fixtures, not observed live camera state. Camera bindings remain disabled and no camera or SD access occurs.

## Reproduction

```sh
python scripts/probe_750d_processing_commit.py /private/750d-analysis/record-06.bin
python scripts/probe_750d_start_after_timer.py /private/750d-analysis/record-06.bin
python scripts/verify_750d_native_evidence.py /private/750d-analysis/record-06.bin
```

Requires Unicorn 2.1.4 and the hash-identified private 750D 1.1.0 main-code record. The standalone call is limited to 2,048 instructions and 0.5 seconds. Identity gates precede execution. [Standalone evidence](evidence/750d-processing-commit.json) · [Connected evidence](evidence/750d-start-after-timer.json).
