# Processing start and complete driver return

Five PC scenarios now execute the reviewed non-alternate `StartDriver` function from source `0xFE750E1C` through its actual return instruction `0xFE750E88`. Every intervening native call executes for these supplied states. The original driver stack is restored and the caller receives return value zero. This verifies a bounded software path; the camera has not booted or transferred pixels in the experiment.

## Processing-start helper

Import `0xFE74F3FC`, called at `0xFE750E66`, selects source `0xFE8B6514`. A standalone probe executes this helper for four combinations of three supplied software guard words (all 0/all 1) and an optional final channel (disabled/enabled). The second processing-path selector at state offset 40 and extra-processing selector at offset 44 are both zero. Their other branches remain outside this check.

The supplied state is based at `0x01AD7BA8`. Offset 124 supplies channel 6. Offset 116 controls a later optional channel start, and offset 132 supplies channel 7. The final import `0xFE86F08A` selects the same native channel-start routine at runtime `0x8000C57F`; it is not an indirect user callback. Both channel numbers are fixture inputs.

Channel register bases are obtained from the original table referenced by the native helper at source `0xFE75395E`. Its row has a 12-byte stride and the base is in the second word. The reviewed table maps channel 6 to `0xD0004600` and channel 7 to `0xD0026000`. A linear-address assumption would therefore select the wrong register bank for channel 7. The probe uses the original table and the actual helper.

The processing helper starts channel 6, sends the reviewed configuration and command writes, then optionally starts channel 7. Three software words beginning at `0x01AD92C4` determine a subset of commands through the native helper at `0xFE843380`. With all three zero, its mask command is 7; with all three one, that command is zero and five preceding stores are skipped. The separate routing values and hardware-table selections are taken from the identified record. A scoped application table at runtime `0x01D71844` supplies the three indexed register addresses used by another native helper.

Exact command ordering and shadow writes pass in all four cases. Processing-start store counts are 49/44 with the final channel disabled and 51/46 with it enabled. Channel request words begin with nonzero markers. Native start clears the request for channel 6, and clears channel 7's request only when that channel is enabled. The disabled channel's marker remains unchanged. Every physical register read is rejected.

These starts assume prior configuration. Channel ownership, destination geometry, pixel memory and live mode selection are not established by supplying a channel number. Registers are passive RAM, and no device observes or acts on the commands.

## Connected complete driver path

Cases 21 through 25 of the timer-to-start probe use the disabled extra-processing descriptor branch and preserve CPU, stack and memory state across observation boundaries. They execute descriptor preparation, the actual event wait/clear, intermediate component and SAF calls, RAW start, the three subsequent helpers, processing commit, processing start and the final driver helper. No native call is omitted or replaced by a success return in these two sequences.

The final helper at `0xFE751B8C` receives supplied inactive state at `0x01AC1FE0`. Its real inactive branch writes 1 to `0xD0037450` through the native writer and returns. The driver then sets return value zero and restores its saved frame at `0xFE750E88`. Cases 21/22 cover all-zero processing guards with final channel disabled and all-one guards with final channel enabled. The last three add RAW address-publication controls with the final channel disabled. The disabled/enabled final-channel variants contain 50 and 47 processing-start-plus-tail stores. Event flags, driver component flags and the incoming IRQ mask are preserved across these final stages.

Every physical register read is rejected throughout these complete supplied-state driver paths. Returning zero therefore does not qualify a physical completion or identify a recorded frame. Sensor DMA, command acceptance, interrupts, cross-core/cache visibility, image contents and a safe copy interval remain unverified. Other driver modes, enabled extra processing and the alternate processing selector are not covered by this complete-return result.

## Reproduction

```sh
python scripts/probe_750d_processing_start.py /private/750d-analysis/record-06.bin
python scripts/probe_750d_start_after_timer.py /private/750d-analysis/record-06.bin
python scripts/verify_750d_native_evidence.py /private/750d-analysis/record-06.bin
```

Requires the private hash-identified 750D 1.1.0 main-code record and Unicorn 2.1.4. Compatible scalar ARM/Thumb code runs in the Cortex-A9 model with read/execute code and read/write non-executable state. This is not full DIGIC6/Cortex-R4 emulation. The standalone helper has a 4,096-instruction/0.5-second limit; connected post-RAW stages have a 2,048-instruction/0.5-second limit. Camera bindings remain disabled and the camera/SD card are untouched. [Processing-start evidence](evidence/750d-processing-start.json) · [Connected evidence](evidence/750d-start-after-timer.json).
