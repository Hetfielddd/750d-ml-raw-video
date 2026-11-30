# RAW geometry traced through the target configuration and DMA packer

The [candidate RAW destination](750d-raw-destination.md) investigation identified a reviewed channel-1 preparation branch. This step follows its geometry fields through actual 750D code and executes six synthetic-input cases on the PC. It establishes how values are propagated and encoded, not the dimensions of an active camera mode.

Input is the exact 750D 1.1.0 main-code record, SHA-256 `3e9839972e28d659275ce27f8013629fbea5a34ff47a00d4f0df0715118f53a2`, at the `0xFE0A0000` source alias. No firmware bytes or disassembly are published.

## Field route

The [native field-producer experiment](750d-raw-geometry-source.md) now traces these owner fields through `HIST_GetHistogram2Parm` and its actual signed-profile extractor. A dual-record replay also loads that profile through the original property `0x30038` request. History/branch conditions and a logger cut remain explicit; live mode selection is open.

The handler labeled `evfSetParamInterrupt` receives a dynamic caller structure in R0 and holds it in R4. Its slice `0xFE2B9280..0xFE2B92AE` copies caller offsets 108..136 into its stack block. The surrounding handler chooses this branch conditionally; the experiment enters it directly with supplied state.

For the reviewed RAW geometry fields:

- Caller +108 goes to stack +`0xEC`, then publisher-input +44, global configuration +124, driver parameters +148, and RAW-initializer parameter +4. This is a separate packing/control selector, not a bits-per-pixel count.
- Caller +112 goes through input +48, configuration +128, driver +152, and RAW-initializer parameter +8. Zero selects 14 for the native row-size calculation; the tested nonzero value 1 selects 16.
- Caller +116 goes through input +52, configuration +132, driver +156, and RAW-initializer parameter +12. It is the width multiplier for that row-size calculation.
- Caller +120 goes through input +56, configuration +136, driver +160, and RAW-initializer parameter +16. The native code subtracts one to prepare the DMA row-repeat count.
- Caller +124 goes through input +60 to configuration +140. In the reviewed mode-3 method, a nonzero value selects the auxiliary structure whose first word is channel index 1.

Publisher `0xFE309F14` receives the stack block at `SP+0xC0` and writes the configuration beginning at `0x6B31C+0x74`. Configuration slice `0xFE28D9F6..0xFE28DA36` then creates the driver block beginning at offset 144. This is the same structure that the previously traced driver initialization passes to the RAW initializer; that complete driver/initialization call chain is not executed in this experiment.

The native arithmetic at `0xFE83952C..0xFE839536` and `0xFE83954E..0xFE839560` produces:

```text
row_bit_multiplier = format_flag == 0 ? 14 : 16
line_bytes = (width * row_bit_multiplier) >> 3
yb = height - 1
```

The surrounding code also writes format/control registers, but those writes are not executed. A 16-bit arithmetic case is not proof of an enabled, usable 16-bit sensor-recording mode. Sensor bit depth, row packing, black borders and Bayer layout must still be checked against real image data when hardware work is separately authorized.

## Native DMA packing

The calculation writes `xb` at byte offset 24 and `yb` at offset 32 of a zeroed descriptor. Driver routine `0x8000C67E`, corresponding to source `0xFE753A5E` under the scoped alias reconstruction, reads that descriptor and prepares eight words for the channel registers. Its actual shadow-reader dependency executes as well.

For the simple supplied descriptor, the word intended for the channel's `yb_xb` register is:

```text
packed_yb_xb = (line_bytes | (yb << 16)) & 0x7FFFFFFE
```

The experiment stops at `0x8000C700`, before the packer invokes any physical-write helper. It neither writes geometry registers nor transfers pixels. The descriptor scratch is explicitly zeroed by the experiment to represent the surrounding initializer's cleared scratch; the initializer and its clearing call are not run.

## PC results

```sh
python scripts/probe_750d_raw_geometry.py /private/750d-analysis/record-06.bin
```

Requires Unicorn 2.1.4 and the exact record. All six cases pass their expected results:

- Supplied 2048 x 1080 with flag 0 produces 3584 bytes per row and `yb=1079`.
- The same supplied dimensions with flag 1 produce 4096 bytes per row.
- Supplied 1984 x 1080 and 2056 x 720 exercise different valid row sizes and heights.
- An intentionally invalid width of 9 at multiplier 14 first truncates to 15 bytes, then the packer's mask reduces the encoded row size to 14 bytes.
- An intentionally invalid height of zero underflows to `0xFFFFFFFF`; its encoded height-minus-one becomes 32767. These native slices do not reject it.

These dimensions are fixtures. In particular, the 1984-pixel case is not a measurement or resolution promise for 750D. The invalid cases characterize why native arithmetic alone cannot validate geometry; they are not supported modes or successful frame captures. [Machine-readable evidence](evidence/750d-raw-geometry.json).

The experiment executes separate native slices with explicit registers and synthetic RAM, without native-call stubs. Read/execute mappings contain the record and narrowly reconstructed driver/table aliases; only explicit state/scratch/shadow regions are writable and non-executable. Instruction-range and write-range guards plus 512-instruction / 0.5-second stage limits bound execution. No MMIO or pixel memory is mapped. Unicorn's Cortex-A9 model runs the compatible instruction subset, not a Cortex-R4 camera system.

## Consequence for the port

The target-specific route now explains where width, height and the row-size selector enter this branch, and how its DMA geometry word is formed. The original-property replay below supplies a software source for these values. Active camera conditions, packing on pixels and completion tied to safe buffer ownership remain open. The platform and camera-source gate remain disabled.

## Original-property output connected to the writer geometry

The optional `--writer-geometry` replay extends the [native movie row selection](750d-raw-geometry-source.md#native-selection-and-deselection-of-the-movie-row) experiment. In the same scalar address space, original property lookup, movie property dispatch, view selection, history commit, parameter extraction and EVF publication now feed the mode-3 configuration slice, RAW arithmetic and descriptor packer. The host never rewrites width, height, packing selector or format flag after publication. Native configuration selects channel 1 from the nonzero published route word.

| Supplied movie-property scenario | Native width x height | Format flag | Arithmetic multiplier | Bytes per row | Packed `yb_xb` |
| --- | --- | --- | --- | --- | --- |
| Resolution 0, rate key 2500 | 1600 x 1062 | 29 | 16 | 3200 | `0x04250C80` |
| Resolution 1, rate key 5000 | 1600 x 638 | 80 | 16 | 3200 | `0x027D0C80` |
| Resolution 2, rate key 2500 | 1600 x 638 | 80 | 16 | 3200 | `0x027D0C80` |
| Selector 14, direct profile | 1028 x 636 | 18 | 16 | 2056 | `0x027B0808` |

All four preserve the row size and height-minus-one through the native packer without truncation. The nonzero format values select the native multiplier 16; **29, 80 and 18 are flags, not sensor bit depths**. These software dimensions do not establish usable RAW recording resolutions or the actual sensor payload format.

```sh
python scripts/probe_750d_raw_geometry_source.py /private/750d-analysis/record-06.bin \
  --property-record /private/750d-analysis/record-03.bin \
  --alternate-geometry --publish-history --movie-property --select-movie-row \
  --writer-geometry
```

[Saved evidence](evidence/750d-raw-writer-geometry.json) contains derived values only. The aggregate verifier replays it and rejects missing prerequisite stages and unidentified inputs. Existing probe modes and their saved evidence remain unchanged.

This is a connection of separately entered native slices, **conditional on choosing the mode-3 method body**. It does not execute the live method selector, full RAW initializer, register stores, DMA or sensor. Descriptor scratch, state, shadow storage and initial manager/owner state remain explicit fixtures. The packer stops before its first physical-write helper; no MMIO is mapped. The scoped RAW driver/table alias does not overwrite the primary ARM memcpy pages used earlier in this experiment. Cortex-A15 provides scalar integer division support and does not emulate the camera's processors or timing. No frame contents, completion or buffer lease are validated.

## Native selection, table dispatch and configuration prefix

Adding `--writer-dispatch` to the command above replaces the direct entry at `0xFE28D9F6` with the actual selector/publication caller and configuration dispatch. The original-property/movie/HIST/EVF stages remain connected in the same replay, and their geometry words are not replaced.

1. Native caller `0xFE1C6A40` invokes selector `0xFE2489E2`. Supplied selector-context words at offsets 0, 4 and 8 are respectively 1, 0 and 5. The native comparisons choose row 3; this result is not supplied in a register by the host.
2. The same caller reaches `0xFE2489C0`, which publishes original table `0xFEA55ACC` to the interface slot at `0x27258`. Its configuration entry at offset 48 is `0xFE28D8DD` (Thumb entry `0xFE28D8DC`). The native caller also stores selector 3 and context word +64 in its own state.
3. The actual object-checked wrapper `0xFE30A6CC` supplies the published configuration to `0xFE1C6C3E`. That dispatcher reads the registered table and branches through its configuration entry. No method address is injected into the call register.
4. The real method starts at `0xFE28D8DC`, checks initialization and the driver-active flag, loads its driver-block pointer from state +44, and executes its parameter preparation. Its resource getter and four consume-and-clear calls execute normally, as does the native packing-selector getter. Four supplied resource markers reach driver offsets 108..120 and their original slots are cleared by Canon code.
5. Execution reaches `0xFE28DA36` with the original configuration frame retained. After this boundary, separately entered RAW arithmetic and packing slices produce the same four geometry results shown above. The full configuration method and full RAW initializer do not run to completion.

Each scenario first runs an inactive-driver control through the same selected table and wrapper. The native method returns without changing any byte of the marked driver block or consuming resource markers. It stops at wrapper `0xFE30A6F4`, before the next downstream call. The active case then reaches geometry preparation and retains the expected stack frame. This qualifies the native software gate; it does not prove when the camera sets it.

Four diagnostic logger calls are explicitly cut before their bodies, resuming at reviewed continuations `0xFE248A12`, `0xFE248B1E`, `0xFE2489D2` and `0xFE28D908`. Native frames are retained across those cuts. No successful logger result, allocation, transport or hardware effect is fabricated. Instruction/write guards and stage limits still apply; MMIO remains unmapped. [Derived evidence](evidence/750d-raw-writer-dispatch.json) records actual native call order and inactive-control results, and the aggregate verifier replays both this mode and the unchanged earlier modes.

**The selector context is still a fixture.** Its value 5 at offset 8 has not been derived from the movie-property value or HIST internal mode, even where those numbers happen to match. Initial driver/resource state, registry state, ancillary non-geometry configuration pointers and the wrapper object signature are also supplied. The driver-block pointer is supplied in state and subsequently loaded by the native method; its live allocation is not established. This removes direct entry into the middle of configuration and proves the conditional table route, but does not establish live method selection, a sensor image format, frame completion or a safe copy interval. Milestones 4 and 5 remain partial, and camera bindings remain disabled.

The [subsequent selector-source experiment](750d-selector-source.md) identifies a separate native publisher of those decision words. Synthetic controls show that a HIST-like prefix containing 5 can select row 5 instead of row 3. The pointer identity between a live input record and the movie/HIST chain has not been established; the row-3 replay above remains conditional.
