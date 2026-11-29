# Canon RAW dump request as a source and size reference

The firmware's named `lv_raw_dump` entry at source `0xFE308FE4` contains an existing path that prepares a RAW-buffer file-write request. A new bounded PC probe follows its real context getters, format selection, mode dispatch and byte-count arithmetic. It stops before the file-writing helper. No file is created and no pixel memory is mapped.

This supplies another Canon-code reference for the source pointer and size calculation. It does not establish that a complete image exists or that invoking this debug command on a camera is ready for use.

## Original firmware property lookup

A separate dual-record experiment now executes Canon's complete package getter at `0xFE445F4C` and its real aligned-record advance helper at `0xFE44A03A`. The inputs are the identified main-code record and property record 03 from the same 750D 1.1.0 update. The latter is 1,423,024 bytes, SHA-256 `5b10b12e4830d567d3df5c771aab60e92f0d79df119661baaba937d9732e8575`. Both identities are checked before execution. Firmware bytes remain private.

The property record is mapped at its update destination `0xFDCC0000`, and the parser receives its package at record offset 8. Native traversal finds property `0x30039`, returns payload offset `0x98C68` and length `0xEE4` (3,812 bytes), and restores the original stack. Thus the payload starts eight bytes after its entry header, whose length includes those eight bytes. Neighbor-property controls also return their expected locations. Missing property `0x3003A` and missing group `0x7F0000` return native errors `0x80000005` and `0x80000001` without changing either output canary.

The resulting original payload is supplied at the existing dump experiment's explicit property-service cut, retaining that 55-case regression. An additional 55-case connected replay now executes the property service itself, as described below. The original synthetic replay is also retained unchanged as a branch-selection regression.

| Supplied internal mode | Firmware default width × height | Native count at 14 bits | Native count at 16 bits |
| --- | --- | --- | --- |
| 1 | 2096 × 882 | 3,235,176 | 3,697,344 |
| 3 | 2096 × 524 | 1,922,032 | 2,196,608 |
| 5 | 2096 × 1208 | 4,430,944 | 5,063,936 |
| 6 | 2096 × 760 | 2,787,680 | 3,185,920 |
| 12, 13 | 2320 × 1558 | 6,325,480 | 7,229,120 |
| 0, 2, 4, 7, 10, 14 | 0 × 0 | 0 | 0 |

These are original firmware defaults indexed by supplied internal mode numbers. They are **not verified recording resolutions**, sensor active areas, packing measurements or a mapping to menu modes. Zero dimensions still reach a zero-byte file-helper request in this path. Actual runtime selection or modification of the property remains unobserved. No pixels are read and no frame ownership is established.

The standalone parser runs with read/execute firmware and property pages, non-executable output/stack pages, restricted code/read/write guards, and a 20,000-instruction/0.5-second bound per lookup. Only the native stack and two output words may be written during lookup. Its five cases, the mode-registration slice, and both original-property dump variants are saved in [dual-record evidence](evidence/750d-raw-property.json).

## Connected dump-to-property service

The connected replay starts at `0xFE308FE4` and runs continuously through the initialized context getters, property request, original property lookup and source/depth selection, stopping at the filename formatter `0xFE465476`. There is no property-service execution cut or supplied output pointer in this variant. Each case must visit the actual chain `0xFE446D6A` → `0xFE445EDC` → `0xFE445F14` → `0xFE445F4C`, with the original record-advance and list-count helpers executing as needed. Native output must be pointer `0xFDD58C68` and length `0xEE4` in the caller's stack slots.

The registry state is explicitly supplied: the real list head at `0x505C` links one scratch descriptor, its supported-type list contains type zero, and descriptor offset 24 points to the identified read-only property record at `0xFDCC0000`. SearchFromProperty traverses that list; SearchPropertyPackage then selects package type zero from the original record. Registry initialization, its live ordering and registration lifetime are not executed or observed. This tests the full getter against an admitted registry state, not camera startup.

After the formatting cut, the original mode/count decisions execute to the same file-helper/return boundaries as before. All 55 decisions match the payload-only replay exactly. Firmware is read/execute, original property data are read-only, supplied state is non-executable, and native writes remain restricted to the stack. The connected prefix has a 20,000-instruction/0.5-second bound. No original property bytes are copied into the synthetic geometry block for this replay.

## Native registration of mode descriptors

A separate original initialization slice `0xFE0D42D0` through `0xFE0D433E` consumes the pointer just written by the native package getter and calls the real setter `0xFE355146` ten times. Exact pointer stores and stack restoration are checked. The earlier initialization calls and the following context constructor at `0xFE4185A2` are outside this execution.

| Internal mode | Descriptor offset in property payload | Native pointer slot |
| --- | --- | --- |
| 0–7 | 88 + mode × 32 | `0x4525C` + mode × 4 |
| 13 | 344 | `0x27200` |
| 12 | 440 | `0x4528C` |

Mode 13 uses a separate slot, as selected by the original setter's branch table. Assuming one linear pointer array would produce the wrong location. These are descriptor starting offsets; they must not all be treated as width-field offsets. For modes 0–7 the dump reads width four bytes into the descriptor, whereas its tested mode-12/13 branches read at the listed descriptor start. No uniform descriptor layout is inferred.

This connects original property data to another native initialization consumer. It does not determine which menu selection produces each internal mode, or establish a valid RAW buffer, completed frame or recorder binding.

## Source and mode-specific dimensions

The native prefix calls the real primary context getters `0xFE418752` and `0xFE4187E6`. The supplied manager is initialized and its current index selects a supplied context through the original seven-entry table. The current context's offset 12 selects the dump-mode branch. These are fixture states, not observed camera modes.

The function requests property `0x00030039` through `0xFE446D6A`. In the original synthetic and payload-only regressions that service is an explicit unexecuted boundary: only the output pointer is supplied before continuing native code. The connected replay above executes it. Filename formatting at `0xFE465476` remains an explicit cut in every variant. No caller-consumed return value is fabricated and no filename is manufactured.

The actual source getter `0xFE2B804A` reads EVF word `0x26B94 + 88`, or **`0x26BEC`**. This is the same word already traced into RAW address preparation and ADST reservation slot 2. The dump code forwards it unchanged as its source argument. Thus supplied markers `0x5C62C000` and `0x1C62C000` remain distinct pointer values at this boundary. The earlier RAW channel writer normalizes address bits separately; the dump path's pointer must not be confused with the normalized physical destination or a validated cache alias.

For the tested ordinary modes, dimensions come from two adjacent unsigned 16-bit fields in the property block:

| Supplied mode | Width-field offset |
| --- | --- |
| 0, 1, 2, 3, 4, 5, 6, 7 | 92, 124, 156, 188, 220, 252, 284, 316 |
| 10, 12, 13, 14 | 408, 440, 344, 472 |

Height is at the following two-byte offset. An argument exactly equal to 16 selects 16 and filename format `%08x.raw`. Tested arguments 14 and 17 both select 14 and `%08x.mm1`. The native count calculation is `width * height * selected_depth >> 3`, using 32-bit arithmetic. Synthetic dimensions in the probe are deliberately distinct for each branch. They are not claims about usable 750D recording resolutions or actual image packing.

Modes 8, 9, 11 and 15, and out-of-range mode 17, reach the actual zero-return epilogue without a file-writing request in the tested slices. Mode 16 has a separate two-cached-buffer path and remains outside this probe. The supplied RAW-state offset 16 is zero, which skips another optional cached-buffer dump before the property request.

## What the request does and does not qualify

At the final boundary `0xFE308F9C`, the ordinary path passes a filename-buffer address, the source from `0x26BEC` and the computed byte count. Static review of that helper identifies source `0xFE443E86` as its file-write call, matching the checked 750D ML stub `_FIO_WriteFile`; the helper also contains file creation, close and error handling. None of these filesystem operations executes in the new probe.

Each 55-case replay covers the mode/depth decisions and additional source/enable controls. Forty reach the file helper and fifteen return zero. The checked decision slices read RAW-state offset 16 but do not read the `lv_save_raw` enable word at offset 4. With that enable word supplied as either zero or one, mode 0 prepares the same request. In the synthetic regression a zero source reaches the helper boundary with a nonzero count; with original defaults the same mode-0 control has a zero count. Downstream validation of that source is not executed or inferred.

The remaining formatting cut and unexecuted file helper are material limits: even the connected property-service experiment does not demonstrate continuous execution of the entire dump command, a synchronization wait, a safe freeze interval or a successful file write. It identifies the native source and byte-count decisions under stable supplied inputs. Debug-command existence and its willingness to prepare a request do not qualify a finished video frame.

This strengthens `0x26BEC` as Canon's intended RAW-dump source in the reviewed path and gives a mode-dependent size reference to investigate. Live property values, actual pixels, completed-transfer qualification, cache behavior, buffer reuse and camera filesystem behavior remain open. Camera bindings stay disabled.

## Reproduction

```sh
python scripts/probe_750d_raw_dump.py /private/750d-analysis/record-06.bin
python scripts/verify_750d_native_evidence.py /private/750d-analysis/record-06.bin
python scripts/inspect_750d_raw_property.py /private/750d-analysis/record-06.bin /private/750d-analysis/record-03.bin
python scripts/verify_750d_native_evidence.py /private/750d-analysis/record-06.bin --property-record /private/750d-analysis/record-03.bin
```

Requires Unicorn 2.1.4 and the private hash-identified 750D 1.1.0 main-code record; the dual-record command also requires the identified property record. The compatible code runs in the Cortex-A9 model, not a complete camera emulator. The original synthetic slices retain a 256-instruction/0.5-second limit; connected/property limits are listed above and the mode-registration slice has a 512-instruction/0.5-second bound. The registration slice permits only its ten exact native pointer slots in addition to the stack/output area. Every physical register read is rejected. The camera and SD card are untouched. [Original synthetic evidence](evidence/750d-raw-dump.json).
