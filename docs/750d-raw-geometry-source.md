# Native source of the EVF RAW geometry fields

The earlier [RAW geometry experiment](750d-raw-geometry.md) supplied the dynamic EVF object's format and dimensions at offsets 108–120. A new PC experiment identifies and executes the native producer that fills those fields, then follows its actual caller continuation and parameter publisher. The processing profile and history state remain fixtures. No original-property-to-profile binding, live camera mode or image is established.

## Producer and field provenance

In the reviewed EVF handler, source `0xFE2B914A` prepares a call to `0xFE2CE954` with destination `owner + 104`, requested route zero, and a frame/history key. The preceding handler code is outside this experiment. Firmware strings identify the producer as `HIST_GetHistogram2Parm`; that name describes Canon's function, not a new claim that its notification supplies a completed RAW image.

The actual producer first calls classifier `0xFE2CEB68`. Supplied manager field +28 equal to one takes its native zero-return branch. The producer's following diagnostic call is an explicit execution cut. Execution resumes at `0xFE2CE97C` with its original native stack frame and preserved registers; that continuation immediately assigns R0 itself, so no logger return value is supplied.

For requested route zero, native helper `0xFE2CE600` calls the actual history-context getter `0xFE418808`. A supplied manager frame key and ring index select a supplied context through the real table at `0x4353C`. In the checked branch, context mode 13 returns zero; mode 12 takes a distinct unexecuted branch. Other tested modes proceed, with context field +56 equal to one selecting native extractor `0xFE3161E0`.

That extractor reads four **signed** 16-bit values from the processing profile pointed to by the HIST manager's offset 112. Its output rearranges these fields; after both native helpers return, their exact route is:

| Processing-profile offset | EVF owner offset | Published configuration offset | Meaning established by earlier native arithmetic |
| --- | --- | --- | --- |
| 168 | 116 | 132 | Width multiplier |
| 170 | 120 | 136 | Height/row count |
| 172 | 108 | 124 | Packing/control selector |
| 174 | 112 | 128 | Zero/nonzero 14/16 row-bit selector |

The profile pointer and these values are supplied inputs, not recovered live data. The selected branch sign-extends the four values into 32-bit words. It does not simply treat them as four unsigned dimension fields in the order used by the downstream driver.

For an admitted request, four additional words come from an indexed bank in the HIST state. With manager base H and its signed bank byte at H+72, the checked cases select H+40+4×bank, H+48+4×bank, H+56+4×bank and H+64+4×bank. They reach owner offsets 124–136. These are unmapped test address markers; their pixel/statistics meaning, live allocation and lifetime are not qualified. Bank zero and bank one are checked.

## Native admission and publication

After producer return, the experiment executes the actual caller continuation at `0xFE2B9154`. A nonzero owner+104 branches into the original eight-word copy at `0xFE2B9280`, placing packing, format, dimensions and four bank words in the EVF stack block. The actual publisher `0xFE309F14` then copies them into the target configuration. No host writes populate the produced owner fields between these stages.

Five cases distinguish the branches:

- Supplied mode 1, route zero, bank zero and profile fields `[2096, 882, 34, 0]` produce enable one, packing 34, format zero, width 2096 and height 882. All eight words reach the publisher unchanged.
- Supplied mode 3, route zero and bank one preserve the independently supplied format one and 2096×524 dimensions, selecting the second bank's markers. This is not a verified sensor bit-depth mode.
- Supplied mode 13 returns enable zero without reading the profile extractor. The producer nevertheless copies four untouched scratch words into its format/dimension fields before checking the helper's return. Their test value is the deliberately prefilled `0xA5A5A5A5`; it is not a firmware default or camera measurement. The caller bypasses their copy and clears the downstream route word.
- Requested route one does not match the native classified route zero. The producer clears enable but leaves the other prefilled owner fields unchanged. The caller again clears the downstream route word.
- Supplied profile width −1 sign-extends to `0xFFFFFFFF`, while native enable still becomes one and the value reaches the publisher. This characterizes missing validation in the checked producer path; it is not a valid recording configuration.

The negative cases establish that dimensions or leftover scratch values must not be interpreted independently of admission. Conversely, enable one establishes admission to this software path, not valid dimensions, transfer completion, ready pixels or a safe copy interval. A future camera adapter must validate its own width, height, byte count and ownership contract.

## Execution limits and reproduction

```sh
python scripts/probe_750d_raw_geometry_source.py /private/750d-analysis/record-06.bin
python scripts/verify_750d_native_evidence.py /private/750d-analysis/record-06.bin
```

The experiment requires Unicorn 2.1.4 and the hash-identified 750D 1.1.0 main-code record. It uses Unicorn's Cortex-A15 scalar instruction model because the native history getter uses integer division; this is not an emulation of the camera's DIGIC processor or peripherals. Firmware is read/execute and explicit state pages are non-executable. Code guards restrict execution to the reviewed functions; writes are restricted to the native/supplied EVF stack, the 36-byte producer output and the publisher's configuration area. Physical register reads are rejected, and each stage has a 1,024-instruction/0.5-second bound.

The logger cut, supplied manager/history/profile/bank state, separately entered caller continuation, excluded mode-12 branch and excluded alternative geometry provider remain explicit limits. No complete EVF handler, asynchronous delivery, driver start, sensor DMA, pixel access or buffer lease is tested here. Camera bindings remain disabled and the camera/SD card are untouched. [Machine-readable evidence](evidence/750d-raw-geometry-source.json).

The next missing format link is how the HIST processing profile at manager+112 is selected and populated. The original `0x30039` property descriptors now have independently checked geometry consumers, but those results must not be equated with this signed-profile layout without tracing that link.
