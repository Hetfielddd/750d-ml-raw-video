# Source-record contract before writer-table selection

The [writer-dispatch replay](750d-raw-geometry.md#native-selection-table-dispatch-and-configuration-prefix) selects table row 3 with supplied context words `1, 0, 5`. This experiment traces where that selector context is populated. It establishes a native field contract and rejects an unsupported shortcut between HIST mode numbers and writer method rows. All input records here remain synthetic; no live record identity or camera mode is established.

The later [mode-row initialization replay](#native-initialization-of-the-upstream-mode-rows) replaces 448 bytes of previously supplied row contents with original constructor instructions. It changes the connected selection results, while retaining explicit limits on uninitialized fields and live execution.

## Native caller and publication

Caller slice `0xFE30A7A2..0xFE30A7B4` loads two pointers from object offsets 32 and 36. It calls `0xFE309E80`, then supplies global context `0x6B31C` to the actual selector/publication caller `0xFE1C6A40`. The input object's offset 36 points to a parameter record. For the tested zero pointer at object +32, the publisher sets its final flag to zero through its original branch.

The publisher executes its actual ARM memcpy dependency. It copies 60 bytes starting at record +4 to the global context, then publishes additional words:

| Input record offset | Published context offset | Role in this experiment |
| --- | --- | --- |
| +0 | Not copied or read | Supplied record key; changing it preserves selection |
| +4 | +0 | First native selection discriminator |
| +8 | +4 | Secondary discriminator for the reviewed `1 / 5` branch |
| +12 | +8 | Mode-like discriminator; not a table-row number |
| +16 through +60 | +12 through +56 | Rest of the original 60-byte copy |
| +64, +68, +72 | +60, +64, +68 | Three additional native word publications |
| +1092, +1100 | +72, +76 | Two noncontiguous native word publications |
| No record word in the tested zero-pointer branch | +80 | Explicit native zero flag |

The probe checks the exact set of source bytes read, the complete 84-byte published context, actual selector branch reads, table publication and restored stack. Selector/publication calls execute through the original caller; no selector result or method-table pointer is injected by the host. A selected row also saves context +64 through the original interface state update.

This is distinct from EVF publisher `0xFE309F14`, which writes geometry into the configuration beginning at `0x6B31C+0x74`. A shared global region does not make their input records or field meanings interchangeable.

## Results and rejected shortcut

Seven bounded cases use the same original 750D 1.1.0 main-code record:

| Supplied record words at +4 / +8 / +12 | Native result |
| --- | --- |
| `1 / 0 / 5` | Table row 3 |
| `1 / 0 / 5`, different record key | Table row 3 |
| `1 / 1 / 5` | Table row 3 |
| `0 / 0 / 5` | Table row 5 |
| `2 / 0 / 5` | Table row 9 |
| `0 / 3 / 5` | Table row 5 |
| `0 / 1 / 6` | Stops before the invalid-context diagnostic; no table published |

The last two inputs reproduce prefixes present in the existing movie/HIST fixtures **as an input hypothesis only**. They do not establish that Canon passes those HIST records to this caller. The prefix containing mode-like value 5 does not by itself select row 3, and the other prefix reaches diagnostics before table publication. The probe stops before that diagnostic and the subsequent assertion; it does not fabricate an error return or continue through it.

The practical next question is now specific: what creates the record referenced by the real object's offset 36, and what sets its words at +4 and +8 alongside +12? Until that identity and initialization are traced, the prior row-3 geometry remains conditional. This experiment does not remove all source fixtures or close roadmap milestone 4.

## Current-history getter connected through native EVF binding

A subsequent `--selector-history` mode in the geometry-source probe connects the existing original-property/movie/view/history replay to the selector without supplying a history pointer in the EVF object's field +36. This validates a conditional software binding in the PC fixture; live initialization and camera activation remain open.

1. Original movie properties and view selection populate the selected parameter row, and the actual history commit saves its context in the ring, as in the earlier geometry experiment.
2. Caller slice `0xFE2B8B64..0xFE2B8B6A` calls the original current-history getter `0xFE4187E6`. The getter reads the current ring index and returns the record previously committed by Canon code. The caller retains this pointer in R4.
3. Separate caller slice `0xFE2B8BB2..0xFE2B8BC0` stores that retained R4 into its native stack parameter block and calls object-checked binder `0xFE30A00E`. The host does not copy the history pointer into that block or object.
4. The binder stores input +68/+72/+76 into object +32/+36/+40 and calls configuration initializer `0xFE309EBA`. The same pointer reaches configuration +180. Execution stops at `0xFE30A04C` before the binder's next downstream call, with its original 16-byte frame retained; the full binder is not claimed to return.
5. The separate consumer slice `0xFE30A7A2..0xFE30A7B4` then loads the same bound object. Its original context publisher reads the committed history record and invokes the actual selector/table publisher. No selector context or selected row is injected.

The probe checks the native call order, pointer retention in both object and configuration, exact source-byte coverage, unchanged earlier EVF geometry words and the selected table or diagnostic boundary:

| Supplied movie-property scenario | Native published selector words | Native outcome |
| --- | --- | --- |
| Resolution 0, rate key 2500 | `0 / 3 / 5` | Table row 5 |
| Resolution 1, rate key 5000 | `0 / 1 / 6` | Stops before invalid-context diagnostic; no table published |
| Resolution 2, rate key 2500 | `0 / 3 / 1` | Table row 0 |
| Selector 14, direct profile | `0 / 1 / 5` | Table row 5 |

These results now come through the native history getter and object binding rather than from copying the three-word prefixes into a new source fixture. **They still do not establish the real camera's table selection:** the initial parameter-row words not written by the tested property callbacks remain supplied zeros. In particular, the first selector discriminator is still derived from such an upstream zero. The experiment has not recovered its constructor or another original setter. Other initial objects, ancillary fields and the auxiliary pointer remain fixtures, and the original caller's earlier work is not executed.

The source record's software key is not read by the context publisher. Connecting that record does not make its key a sensor-frame identity or prove RAW completion. The selected mode methods are deliberately not executed. This mode cannot be combined with `--writer-geometry` or `--writer-dispatch`: forcing row-3 configuration after the native selector chooses another outcome would hide the very condition being investigated.

```sh
python scripts/probe_750d_raw_geometry_source.py /private/750d-analysis/record-06.bin \
  --property-record /private/750d-analysis/record-03.bin \
  --alternate-geometry --publish-history --movie-property --select-movie-row \
  --selector-history
```

[Derived binding evidence](evidence/750d-selector-history.json) is replayed by the aggregate verifier, including rejection of missing prerequisites, incompatible conditional-writer mode and unidentified records. Earlier geometry, writer-dispatch and standalone selector-source reports remain unchanged. The same three reviewed selector logger cuts apply; the invalid case stops before diagnostic execution. No physical registers, pixel DMA, cache operations or camera source bindings are enabled. Milestones 4 and 5 remain partial.

## Native initialization of the upstream mode rows

The missing first discriminator is assigned in the owner constructor beginning at `0xFE0D3D52`. Static review identifies its 4,900-byte allocation request, property-handle creation through `0xFE3C24A4`, and the call to the same source-row publication helper at `0xFE0FEAA4`. After that helper, the original code initializes eight consecutive 60-byte rows starting at owner +172.

The optional `--initialize-mode-rows` replay executes native slices `0xFE0D3DD8..0xFE0D3DE4` and `0xFE0D3DE8..0xFE0D3F60` before the existing movie-property sequence. The first slice creates the zero-valued R5 and clears two owner state words. The intervening helper `0xFE0FEAA4` is explicitly omitted; its result is not fabricated. The retained native R4/R5 feed the second slice, which fills the row fields and restores the owner base in R4. Allocation, earlier handle/task creation, the omitted helper and the rest of the constructor do not execute.

The initialized three-word prefixes, by row index 0 through 7, are:

```text
0: 0, 2, 1       1: 0, 2, 13
2: 1, 2, 5       3: 1, 2, 13
4: 2, 5, 5       5: 0, 2, 1
6: 0, 2, 2       7: 0, 2, 13
```

The existing native view callback selects row 2. Its first word is therefore now **1 from Canon's initializer**, rather than a supplied zero. The movie-property callback changes the rate/mode fields while retaining that first word. Native history publication, commit, current-history lookup, EVF binding and context publication then carry the result into the actual selector.

| Supplied movie-property scenario | Native selector words | Native table row | Native geometry width x height | Packing selector / format flag |
| --- | --- | --- | --- | --- |
| Resolution 0, rate key 2500 | `1 / 3 / 5` | 5 | 1600 x 1062 | 196 / 29 |
| Resolution 1, rate key 5000 | `1 / 1 / 6` | 6 | 1600 x 636 | 196 / 18 |
| Resolution 2, rate key 2500 | `1 / 3 / 1` | 7 | 1600 x 638 | 200 / 80 |
| Selector 14, direct profile | `1 / 1 / 5` | 3 | 1028 x 636 | 126 / 18 |

All four now publish a table; the previous zero-row resolution-1 fixture reached diagnostics. The original HIST table selector also receives type 1 instead of the supplied zero. The three alternative cases read lookup rows 3, 7 and 9 and profile entries 1, 2 and 0 respectively. In particular, the resolution-1 scenario's geometry changes from 1600 x 638 to 1600 x 636. These changed values are outputs of the initialized native path, not host-written replacements. The direct selector-14 case now reaches row 3 without supplying its three decision words directly.

The original configuration entries for selected rows 5, 6, 7 and 3 are respectively `0xFE28FF11`, `0xFE290D6D`, `0xFE291B0D` and `0xFE28D8DD` (Thumb pointers). **This replay stops before invoking those methods.** The subsequent optional [selected-writer replay](750d-selected-writer.md) executes their geometry prefixes while preserving the native selection. Earlier row-3 configuration/arithmetic tests remain useful, but are not substituted for execution of the other selected methods or for live RAW image validation. Packing selectors and format flags are not sensor bit-depth measurements, and these dimensions are not recording-resolution promises.

### Exact remaining initialization limit

Write tracing confirms that the native row slice initializes **448 of 480 array bytes**. It leaves the word at row offset 44 untouched in every row. Each row starts with an explicit `0xDB` byte marker; immediately after the initializer those eight words remain `0xDBDBDBDB`, and the probe checks their preservation. The subsequent native movie callback writes the selected row's remaining word: 3, 1, 3 and 1 in the four scenarios. These are native code values, not the supplied rate keys 2500/5000. Combined write coverage proves that all 60 bytes of selected row 2 were written by the original initializer or callbacks before history publication. Other rows' remaining words, the full owner object and the full constructor are not claimed initialized.

The other state outside the native-written fields remains an explicit fixture, including row selection's initial owner state, registry/history setup, object storage and the auxiliary pointer. Supplied property messages are not observations from the owner's camera. No boot ordering, live activation, sensor pixels, completed frame, cache visibility or safe buffer lifetime is established.

```sh
python scripts/probe_750d_raw_geometry_source.py /private/750d-analysis/record-06.bin \
  --property-record /private/750d-analysis/record-03.bin \
  --alternate-geometry --publish-history --movie-property --select-movie-row \
  --selector-history --initialize-mode-rows
```

[Derived initialization evidence](evidence/750d-mode-row-initialization.json) records row prefixes, write coverage, untouched markers, native lookup provenance and final selection. The aggregate verifier replays this mode and its prerequisite/input rejection checks. Earlier zero-row reports are preserved as distinct fixture experiments. Camera bindings remain disabled; milestones 4 and 5 remain partial.

## Reproduction and limits

```sh
python scripts/probe_750d_selector_source.py /private/750d-analysis/record-06.bin
python scripts/verify_750d_native_evidence.py /private/750d-analysis/record-06.bin \
  --property-record /private/750d-analysis/record-03.bin
```

[Saved derived evidence](evidence/750d-selector-source.json) contains no firmware bytes or disassembly. The aggregate verifier discovers this probe, compares its report exactly and checks wrong-length and same-length/wrong-hash input rejection. Earlier reports remain unchanged.

The input record, object pointers, cached selector and RAM are supplied fixtures. Caller execution begins after earlier OS/driver work and stops before the next method call at `0xFE30A7B4`. Valid cases explicitly omit three logger bodies at reviewed continuations `0xFE248A12`, `0xFE248B1E` and `0xFE2489D2`; no logger return value is consumed or fabricated. The invalid case stops before its diagnostic body with the interface slot still zero and cached selector unchanged.

Only original code/runtime alias pages are executable. Writable storage is non-executable; instruction, read and write guards and 2,048-instruction/0.5-second stage bounds constrain the replay. Cortex-A15 executes the scalar subset, not the DIGIC hardware. No MMIO, selected mode-method execution, RAW initialization, sensor pixels, frame completion, cache coherence or safe buffer ownership is demonstrated. Camera bindings remain disabled.
