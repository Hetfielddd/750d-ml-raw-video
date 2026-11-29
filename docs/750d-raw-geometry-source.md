# Native source of the EVF RAW geometry fields

The earlier [RAW geometry experiment](750d-raw-geometry.md) supplied the dynamic EVF object's format and dimensions at offsets 108–120. A PC experiment identifies and executes the native producer that fills those fields, then follows its actual caller continuation and parameter publisher. Its original five-case regression supplies a profile. An additional dual-record experiment now obtains the profile from the original update through Canon's native property service. History/registry state remain fixtures; no live camera mode or image is established.

## Original HIST profile property

The relevant HIST initialization slice is `0xFE2CE1C2`–`0xFE2CE1F6`. It requests four properties through the actual service `0xFE446D6A`, its registry search, package selector and entry getter. The requests and the resulting native pointer stores are checked exactly:

| HIST state field | Property ID | Original record-03 payload offset | Payload length |
| --- | --- | --- | --- |
| +112 | `0x30038` | `0x8CD50` | 48,912 bytes |
| +116 | `0x3002C` | `0x13C24` | 2,240 bytes |
| +120 | `0x30002` | `0xDBE4` | 24,632 bytes |
| +124 | `0x30039` | `0x98C68` | 3,812 bytes |

Both update records are identity-checked before native execution. The property record is mapped read-only at `0xFDCC0000`; the registry is the same explicitly supplied single-package state used by the [connected property lookup](750d-raw-dump.md#connected-dump-to-property-service). The HIST object exists in supplied RAM; its allocator and the complete initializer are outside the experiment. There is no property-service cut or host profile-pointer assignment in this replay.

The producer then reads signed fields 168, 170, 172 and 174 directly from the original `0x30038` payload. Their update-default values are **1028, 636, 126 and 18**, respectively. For supplied context modes 1 and 3 with direct profile extraction selected, the native producer emits enable one, packing/control selector 126, format flag 18, width 1028 and height 636. The actual EVF continuation and publisher preserve those values. Supplied mode 13 still disables the route without reading the four profile fields.

These are defaults forwarded under the tested context state, **not verified usable recording dimensions or sensor bit depth**. In particular, format flag 18 is a nonzero selector for the previously checked 16-bit row-size arithmetic; it is not a claim of an 18-bit pixel format. Packing selector 126 remains a control value, not a bit count. The original `0x30039` dump dimensions and this `0x30038` profile have different layouts and consumers. Neither table alone establishes the active camera mode.

The native post-allocation continuation starts at `0xFE2CE166`, publishes the HIST bank pointers from a supplied allocation-base marker, and runs continuously through all four property lookups to `0xFE2CE1F6`. The checked input banks contain pointers at base+[0,1024,2048,3072] and base+[8192,9216,10240,11264]. These pointer stores remain intact through producer execution; bank zero and bank one are checked. The nearby original allocation request is for 16,384 bytes, but allocation and buffer contents are not executed. These banks must not be treated as qualified RAW image buffers or confused with the separate RAW destination at EVF word `0x26BEC`.

The three-case dual-record replay is saved separately in [original-profile evidence](evidence/750d-raw-profile.json). It removes the supplied-profile-pointer and supplied-profile-field assumptions for this branch. Manager mode, history selection, direct-extraction condition and bank selection remain supplied, so live profile selection remains open. The alternative path is now covered separately below.

## Alternative geometry from three original properties

With supplied history-context +56 equal to zero, the producer uses `0xFE479D3C` instead of the direct four-field extractor. A four-case replay now connects three original properties through native code, without host geometry or selection-key writes:

1. The original initialization continuation publishes the four property pointers and sixteen HIST bank pointers, as above.
2. The complete parameter setter `0xFE2CE2C0` calls the actual history getter and reads two unsigned halfwords from original property `0x30039`. It writes the resulting selection keys at HIST+172/+174 and initializes the other tested selector fields.
3. Alternative provider `0xFE479D3C` reads the profile classification fields and calls native selector `0xFE49E0FC`. The selector matches a row in original property `0x3002C` and reads its unsigned-halfword lookup index.
4. The provider uses that index to select an eight-byte entry at original property `0x30038` offset 92+8×index. The actual ARM memcpy implementation, reached through its original import, copies the entry. Native sign extension and rearrangement produce the EVF fields.
5. The existing producer, caller continuation and publisher preserve those parameters and the native HIST bank pointers.

| Supplied internal context mode | Native 0x30039 keys | 0x3002C matched row / lookup index | Produced width × height | Packing/control | Format selector |
| --- | --- | --- | --- | --- | --- |
| 1 | 3, 5 | 1 / 0 | 1600 × 638 | 200 | 80 |
| 3 | 3, 9 | 11 / 3 | 1600 × 354 | 200 | 43 |
| 5 | 3, 3 | 0 / 1 | 1600 × 1062 | 196 | 29 |
| 6 | 3, 5 | 1 / 0 | 1600 × 638 | 200 | 80 |

These are processing parameters under supplied internal states, **not verified recording resolutions, pixel depths, or mappings to camera menu modes**. The bank words are still HIST allocation markers, not validated sensor buffers. The supplied context has frame key 7, mode as listed, selector +36 equal to 99, and other consumed state fields zero. Selector 99 takes the native default-class branch; it is not asserted to be an actual camera mode. The route classifier state, bank byte, registry and history-ring linkage remain fixtures. Mode 12, region overrides, alternate classifier states and runtime property changes are outside this replay.

Read provenance is checked exactly: the two `0x30039` accesses are at 88+32×mode and two bytes later; the `0x3002C` lookup access is at 1796+2×matched-row; the `0x30038` accesses are 176, 184, 92+8×index and 96+8×index. The chosen row and index differ in the supplied mode-3 and mode-5 cases. The native parameter setter returns with its stack restored. Its writes are limited to the reviewed HIST parameter words/halfwords. The ARM memcpy pages are mapped read/execute from the identified main record's copied runtime image; no replacement copy function is supplied.

[Four-case alternative-geometry evidence](evidence/750d-raw-alternate-geometry.json) contains derived metadata only. The dual-record verifier also checks this report and rejects missing, wrong-size or wrong-hash property input.

## Native history publication before geometry

A further four-case replay moves the supplied state upstream of the history context. It executes the original source-row publication slice `0xFE0FEAC8`–`0xFE0FEAE0`, the complete history commit `0xFE4180D0`, and then the original-property alternative-geometry chain above. The selected context starts filled with `0xCC`; the host does not populate its mode, selector or branch fields.

The source-row slice reads an upstream object's selection index at +652. Its native arithmetic selects the 60-byte row at object+172+60×index, then calls the actual temporary-state writer `0xFE417F6C`. This copies the row to temporary-context+4. Consequently row+8 becomes context+12 (internal mode), row+32 becomes context+36 (classification input), and row+52 becomes context+56 (direct/alternative selection). The rows are supplied inputs: their original producer and relationship to camera settings remain unverified. All seven unselected rows contain a distinct poison pattern so selecting a wrong row cannot silently reproduce the expected parameters.

The complete history commit increments the enabled software key from 7 to 8, clears its bookkeeping mask, copies the 4,144-byte temporary context into the history ring, advances the history and auxiliary rings, and publishes key 8 for the next temporary state. The saved context retains key 7. The exact 4,144-byte snapshot is compared with the pre-commit temporary input. The actual HIST getter then selects that saved context for request 7 using the native read index and key arithmetic; no host reset of the indices or selected context is performed. The geometry setter/producer reads context offsets 0, 4, 8, 12, 16, 20, 24, 36, 56 and 3956 in all four cases.

| Supplied internal mode | Supplied upstream row index | Initial history write index | Native next write / selected read index |
| --- | --- | --- | --- |
| 1 | 0 | 0 | 1 / 0 |
| 3 | 3 | 5 | 6 / 5 |
| 5 | 5 | 6 | 0 / 6 |
| 6 | 7 | 2 | 3 / 2 |

The 6-to-0 wrap and the native full-history flag transition at 5-to-6 are checked, together with the auxiliary indices, temporary frame keys, restored stack and balanced copy-in-progress counter. All four cases produce exactly the alternative geometry listed above, through the native parameter setter, property tables, caller and publisher. Both copy imports execute their original ARM runtime implementations. No copy-service result or history getter is substituted.

[Native history/geometry evidence](evidence/750d-raw-history-geometry.json) records derived metadata only. The optional verifier compares it and checks both records' identity gates. History/source publication stages have a 20,000-instruction/0.5-second bound. Extra permitted writes are limited to the selected 4,144-byte context, the temporary state's first 64 bytes, the reviewed auxiliary fields and bookkeeping words. Original firmware and property pages stay read-only; the upstream source rows are not modified.

The upstream row/index, temporary data outside the 60-byte publication, initial ring pointers/counters, registry, route classifier and bank selector remain supplied. The source slice starts inside a larger publisher: that entire publisher, source-object initialization, asynchronous scheduling and real mode changes are not executed. The complete commit takes its temporary-state copy path; its alternate previous-history merge path is not covered. **A software history key is not evidence of RAW DMA completion, sensor-frame identity or a safe buffer lease.** This work connects software parameter publication and consumption; sensor image content and live mode interpretation remain open.

## Movie property to branch selection

The `--movie-property` replay removes the direct assignment of the selected row's internal mode, classification input and geometry-branch flag. It enters the actual property callback at `0xFE3C6E2A` with a supplied `0x80000039` message, executes its native property-ID dispatch into `0xFE3C8532`, and follows the reviewed movie-parameter case through `0xFE3C88B0`. The resulting row feeds the source publication, complete history commit, native HIST setter and geometry producer/publisher from the previous experiments.

The pinned ML baseline independently identifies `0x80000039` as `PROP_VIDEO_MODE`. Its shared DIGIC6/7/8/X property handler reads word 0 as the crop selector, word 1 as resolution code and word 2 as rate×100. See the pinned [property definition](https://github.com/reticulatedpines/magiclantern_simplified/blob/142472e95054d73640f50789ac0fd66325499d82/src/property.h#L461) and [property consumer](https://github.com/reticulatedpines/magiclantern_simplified/blob/142472e95054d73640f50789ac0fd66325499d82/src/propvalues.c#L218). Resolution codes 0/1/2 are described by ML's consumer as 1080/720/480. Those labels identify the supplied property schema, not the dimensions of a RAW recording or evidence that every supplied combination is exposed by this 750D.

The Canon case copies all eight supplied words into its original 32-byte state at `0x44D10`. It derives a rate index at upstream owner+296, an internal geometry mode at +300, a resolution-dependent field at +304 and a classification input at +324. At `0xFE3C889E`, its original comparison against property word 0 equal to 14 writes one to owner+344; other tested values write zero. With source row 2 selected, owner+344 is row+52 and reaches history-context+56. Therefore the branch flag is now native output of the property case, rather than a fixture.

| Supplied property words 0, 1, 2 | Native rate index | Native context mode | Context classification input | Native HIST selector / profile class | Branch | Published width × height; packing, format |
| --- | --- | --- | --- | --- | --- | --- |
| 0, 0, 2500 | 3 | 5 | 6 | 7 / 3 | Alternative | 1600 × 1062; 196, 29 |
| 0, 1, 5000 | 1 | 6 | 6 | 7 / 3 | Alternative | 1600 × 638; 200, 80 |
| 0, 2, 2500 | 3 | 1 | 5 | 2 / 2 | Alternative | 1600 × 638; 200, 80 |
| 14, 0, 2500 | 1 | 5 | 6 | 7 / unused | Direct | 1028 × 636; 126, 18 |

Property selector 14 is a checked numeric branch input; its user-facing meaning and availability are not established. The alternative cases now use native classification inputs 6 and 5 instead of the earlier artificial default selector 99. The actual HIST setter maps those inputs to selectors 7 and 2, and native classifier `0xFE4249F2` maps those to profile classes 3 and 2. Exact profile read provenance is checked at 182/190 or 180/188, followed by the selected table entry. The direct case reads only the four direct-profile fields at 168/170/172/174 and does not read the alternative lookup index.

The callback is explicitly bounded. It stops before the diagnostic call at `0xFE3C8758` and resumes at `0xFE3C875C` with its actual 224-byte frame and preserved registers. The continuation sets every scalar call argument itself, so no diagnostic return value is manufactured. Execution stops again at `0xFE3C88B0` before the remaining notifications, diagnostics and cleanup. The separate source-publication stage uses its normal fixture stack; the property callback is not claimed to have returned. No notification or property-acknowledgment service is substituted.

Only the reviewed callback stack, copied property block, exact upstream parameter words, temporary-context word +2412 and copy-in-progress counter may be written during this stage. The native property gate at `0x26C54+24` is supplied zero; value one bypasses its body. Source selection is supplied as row 2, owner+656 is supplied zero, property word 4 is zero, and untouched row fields and other consumed temporary state are supplied zero. The native callback does not construct the entire source object. Asynchronous delivery, other property messages, live camera settings, branches that invoke additional mode-adjustment helpers and the complete callback return remain outside the experiment.

[Four-case movie-property evidence](evidence/750d-raw-movie-geometry.json) contains derived metadata only. The earlier synthetic, direct-profile, alternate-profile and history-publication reports remain unchanged. This verifies the tested software path from supplied video-mode property to geometry branch selection. It does not qualify the processing dimensions as sensor RAW dimensions, infer pixel packing from control values, prove frame completion or enable camera bindings.

## Native selection and deselection of the movie row

The `--select-movie-row` variant removes the previous row-2 selection fixture. The upstream object starts with selection index zero. After the checked movie-parameter property case has populated row 2, a separate supplied `0x80030037` property with value one enters the actual callback at `0xFE3C6E2A`. Its native ID dispatch reaches `0xFE3C8F2C`; firmware diagnostics label this case `PROP_FIXED_MOVIE`.

The case stores the new fixed-movie state at owner+3892 and sets owner+656 to two. It then calls the original view selector `0xFE3C67FE`, passing the prior view type. With the checked initial states, the selector writes **two to owner+652**, selects the movie parameter row and copies owner+664 into that row's +48 field. It also updates its view-selection bookkeeping. The source publication reads the selection index left by this native call; the host does not rewrite the index between selection, source publication, history commit and geometry consumption.

All four movie-property scenarios from the preceding section are replayed through this path. They keep their existing geometry results, including the direct-extraction case. After the actual publisher has returned, a second `0x80030037` message with value zero restores view type zero and row index zero through the same native selector. The test checks that:

- Enable value one produces view type two and row two from initial row zero.
- Disable value zero produces view type zero and row zero.
- The 60-byte movie row, the committed 4,144-byte history snapshot and published geometry remain unchanged by deselection.
- A further call to the original history getter still retrieves the saved context for software key seven, with its stack restored.

This is a parameter-history contract. The saved context contains processing state; it is not a validated RAW image buffer. Its persistence across deselection does not establish sensor DMA completion, cache visibility or an image-buffer lease.

The property callback is again bounded before its remaining diagnostics/notifications and acknowledgment. The first diagnostic cut is `0xFE3C8F40`, resumed at `0xFE3C8F44`. Within the called view selector, its diagnostic cut is `0xFE3C681A`, resumed at `0xFE3C681E`. Both continuations replace R0 themselves; no diagnostic return values are supplied. The selector executes its checked branch and returns through its original return instruction to the original callback at `0xFE3C8F86`. The callback's 224-byte frame is retained at that boundary, while the nested selector frame has been removed. The callback itself is not claimed to return. The separate history getter after deselection uses its normal fixture stack.

Extra writes during these calls are restricted to exact reviewed owner words and a 320-byte stack allowance covering both native frames. In particular, the test does not grant general writes to the source object or replace the view-selection helper. The owner begins with +152 zero, which bypasses its later task-notification branch, and +4828 zero, which takes the row-2 branch instead of its special row-6 route. Other consumed owner/manager state remains supplied. The active property values are supplied messages, not observed transitions from this camera's controls. Native property production, asynchronous dispatch, source-object allocation, other view transitions and the notification branches remain unverified.

[Native view-selection evidence](evidence/750d-raw-view-selection.json) records four connected enable/geometry/disable/history-read cases. The dual-record verifier checks this report, rejects unidentified records and rejects enabling this variant without the movie-property stage. Earlier reports remain unchanged. This closes the manual movie-row selection assumption **for the tested software path**, while live sensor interpretation and the completed-frame/copy contract remain open.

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

In the five-case synthetic regression the profile pointer and values are supplied inputs. The dual-record variant above loads the pointer through the original property request and reads the update defaults. Neither uses recovered live state. The selected branch sign-extends the four values into 32-bit words and rearranges their order for the downstream driver.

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
python scripts/probe_750d_raw_geometry_source.py /private/750d-analysis/record-06.bin --property-record /private/750d-analysis/record-03.bin
python scripts/probe_750d_raw_geometry_source.py /private/750d-analysis/record-06.bin --property-record /private/750d-analysis/record-03.bin --alternate-geometry
python scripts/probe_750d_raw_geometry_source.py /private/750d-analysis/record-06.bin --property-record /private/750d-analysis/record-03.bin --alternate-geometry --publish-history
python scripts/probe_750d_raw_geometry_source.py /private/750d-analysis/record-06.bin --property-record /private/750d-analysis/record-03.bin --alternate-geometry --publish-history --movie-property
python scripts/probe_750d_raw_geometry_source.py /private/750d-analysis/record-06.bin --property-record /private/750d-analysis/record-03.bin --alternate-geometry --publish-history --movie-property --select-movie-row
python scripts/verify_750d_native_evidence.py /private/750d-analysis/record-06.bin
python scripts/verify_750d_native_evidence.py /private/750d-analysis/record-06.bin --property-record /private/750d-analysis/record-03.bin
```

The experiment requires Unicorn 2.1.4 and the hash-identified 750D 1.1.0 main-code record. It uses Unicorn's Cortex-A15 scalar instruction model because the native history getter uses integer division; this is not an emulation of the camera's DIGIC processor or peripherals. Firmware is read/execute and explicit state pages are non-executable. Code guards restrict execution to the reviewed functions; writes are restricted to the native/supplied EVF stack, the 36-byte producer output and the publisher's configuration area. Physical register reads are rejected, and each stage has a 1,024-instruction/0.5-second bound.

The dual-record initialization continuation permits only its sixteen bank-pointer words and four property-pointer words in HIST state, plus the native/supplied stack. Both bank arrays are checked. This continuation has a 20,000-instruction/0.5-second bound. The produced profile/bank pointers are verified before the producer is entered; the supplied-profile synthetic block is not populated in this variant. The optional verifier checks wrong-size and wrong-hash rejection for both records and compares the saved original-profile report without rewriting it.

The logger cut, supplied manager/history/registry and branch conditions, separately entered initialization/caller stages, excluded mode-12 branch and untested alternative-provider overrides remain explicit limits. No complete HIST initializer or EVF handler, asynchronous delivery, driver start, sensor DMA, pixel access or buffer lease is tested here. Camera bindings remain disabled and the camera/SD card are untouched. [Original synthetic evidence](evidence/750d-raw-geometry-source.json).

The original property binding and both checked geometry branches now execute from original tables. The next missing format links are live context/branch selection, the sensor meaning of the resulting processing parameters, and whether the runtime property service selects or changes data differently from the supplied original-update registry. These experiments do not establish frame identity, cache visibility or the safe copy interval.
