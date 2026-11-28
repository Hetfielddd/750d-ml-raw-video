# Initialized SAF start and no-work completion

The native `LV_SAF_PATH_Start` at source `0xFE83A61A` now executes on the PC for initialized supplied state, using the original logger filter, geometry writer, address setter, channel start and command writers. The standalone probe covers 64 states. Six further timer-to-RAW scenarios execute initialized SAF inside the unchanged driver frame. No camera or SD card is accessed.

## Supplied state and execution

The SAF object is at `0x01AC22D0`. Its reviewed fields are initialization at offset 0, component mask at 4, aggregate callback/context at 12/16, path selector at 24, two pending addresses at 28/32 and channel selectors at 36/40. The fixture supplies initialization 1, first pending address zero or `0x5C000000`, second pending address zero or `0x5E000000`, first channel 2, second channel 3, and a descriptor at `0x01AD7470`. These are controlled inputs, not a measurement of the active camera mode or its channel allocation.

With second pending work, the native code configures the supplied channel, normalizes the address to `0x1E000000`, writes control `0x20000000` and command 1, then sends the reviewed SAF path commands and clears the pending field. Descriptor inputs of 112 line bytes and 31 for height minus one pack as `0x001F0070`. The test checks every physical-location store in order and its corresponding software shadow.

The ordinary supplied path writes 1 to `0xD0011030`. The alternate path instead writes 1 to `0xD001102C` and executes the helper that writes zero/one to `0xD0011400`/`0xD0011404`. Both then write the zero/one pulse at `0xD0008C00`, 1 at `0xD0008000`, the zero/one pulse at `0xD00452A0` and 1 at `0xD004528C`.

All code and literal bytes come from the hash-identified private update record. The logger at `0xFE8A48CC` takes its real fast-return branch because the supplied context pointer at `0x01AC01A8` is zero. No logging or register helper is replaced by a success stub. Code, read and write guards bound execution. Every physical register read is rejected. The compatible scalar instructions execute in Unicorn's Cortex-A9 model, which does not model the complete DIGIC6/Cortex-R4 system.

## Empty work can emit the aggregate callback

A zero first pending address calls native callback `0xFE83A0FC`, which ORs component bit 1. A zero second pending address calls `0xFE83A0C4`, which ORs bit 2. Each compares the result with exactly 3. On equality it restores the incoming interrupt mask, invokes an optional aggregate callback and clears the SAF component word.

The standalone matrix covers masks 0, 1, 2 and 3, both incoming IRQ-mask states, both path selections and all four combinations of the two pending addresses. It verifies normal return and stack restoration. In particular, empty work with starting mask 0 runs both native callbacks and clears the completed mask without programming any physical-location register. Preseeded masks 2/3 can cause the first callback to clear the mask before the second callback leaves bit 2. These are software aggregation rules, with no transfer identifier or byte count in the checked callback path.

The connected probe also executes the actual callback-registration tail at `0xFE7512A2`, including its literal load, import `0xFE74F270` and native setter at source `0xFE83AC54`. It registers runtime `0x80009CBD`, corresponding to source `0xFE75109C`, with context zero. Earlier registrations in that setup function are outside this tail check.

With both SAF pending fields empty, the real aggregate callback ORs driver bit `0x40` and updates the actual no-waiter kernel event from `0x200` to `0x240`. With only the second field pending and an initially zero SAF mask, the native start sends commands, leaves SAF mask 1 and does not publish driver bit `0x40`. Both states then reach the RAW command call and its normal return using the original driver stack. [Connected start evidence](evidence/750d-start-after-timer.json).

This establishes a concrete no-work source of the SAF notification. A notification by itself does not qualify a completed image buffer. The experiment has no hardware completion, sensor pixels, cache coherence, asynchronous interrupt delivery or proven safe copy interval.

## Reproduction and remaining boundary

```sh
python scripts/probe_750d_saf_start.py /private/750d-analysis/record-06.bin
python scripts/probe_750d_start_after_timer.py /private/750d-analysis/record-06.bin
python scripts/verify_750d_native_evidence.py /private/750d-analysis/record-06.bin
```

Requires Unicorn 2.1.4 and the identified 750D 1.1.0 main-code record. Length/SHA-256 gates run before probe execution. The verifier compares every discovered bounded probe's current output with its committed JSON and checks rejection of wrong-length and same-length/wrong-hash inputs. It never rewrites evidence. [Standalone evidence](evidence/750d-saf-start.json).

An additional PC run repeated all 64 SAF states with descriptor pairs `(0, 0)`, `(1, 0)`, `(65535, 65535)`, `(65536, 65536)` and `(4294967295, 4294967295)`. Exact native geometry packing and command ordering passed for all 320 boundary scenarios. These deliberately include invalid image dimensions to check arithmetic behavior; they do not define usable sensor modes.

Both SAF data-bearing branches now execute, independently and together. Channel numbers, geometry and pending addresses remain fixtures. The rest of the driver after RAW return, live mode selection, physical DMA completion, buffer identity and copying lifetime remain open. Camera bindings stay disabled.

## Native loader descriptor establishes the command-table source

The first SAF branch uses RAM lookup table `0x01AC7F20`. A separate probe now executes image-descriptor preparation at `0xFE0D8388`, including the actual ARM template copy through `0xFE3CE0CC` to primary-kernel `0x800071DC`. It stops at `0xFE0D83D4`, before image transport. The resulting four native triples identify image source, destination and size. The initialized-data triple is source `0xFE757300`, destination `0x01AC0000`, size `0xB060`. The table is contained in that segment and corresponds to source `0xFE75F220`.

The SAF probe imports only the required six original table words from that identified source. The first branch supplies index 2 to the native helpers, selecting pulse register `0xD0037244` and command register `0xD0037240`. It then pulses `0xD0008D00`, writes 1 to `0xD0008510` and clears its pending address. Exact channel setup, command ordering, shadows, pending consumption and IRQ-mask restoration pass for both branches. The loader experiment verifies descriptor preparation; transport, peer boot and live RAM contents remain unexecuted.

Two additional connected driver scenarios exercise first-only and both-pending SAF states before the RAW command. Thus the connected test can program supplied SAF channels 2/3 and supplied RAW channel 1 in the same native sequence, with separate address markers. These fixture channel choices do not establish a camera mode's actual allocation.

```sh
python scripts/probe_750d_peer_data.py /private/750d-analysis/record-06.bin
```

[Native descriptor evidence](evidence/750d-peer-data.json).
