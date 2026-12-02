# Native selected-writer geometry

Reviewed December 3, 2026. PC-only bounded execution of identified 750D 1.1.0 code; no camera or SD access.

The new `--selected-writer` mode extends [native mode-row initialization](750d-selector-source.md#native-initialization-of-the-upstream-mode-rows). It preserves the table actually published by the original movie/history/selector chain, then enters wrapper `0xFE30A6CC` and dispatcher `0xFE1C6C3E`. No host-forced row-3 selection replaces that result.

| Supplied movie scenario | Selected row | Native method entry | Driver state | Geometry width x height | Packing selector / format flag | Arithmetic row bytes | Packed descriptor word |
| --- | --- | --- | --- | --- | --- | --- | --- |
| Resolution 0, rate key 2500 | 5 | `0xFE28FF10` | `0x2F32C` | 1600 x 1062 | 196 / 29 | 3200 | `0x04250C80` |
| Resolution 1, rate key 5000 | 6 | `0xFE290D6C` | `0x2F37C` | 1600 x 636 | 196 / 18 | 3200 | `0x027B0C80` |
| Resolution 2, rate key 2500 | 7 | `0xFE291B0C` | `0x2F3CC` | 1600 x 638 | 200 / 80 | 3200 | `0x027D0C80` |
| Selector 14, direct profile | 3 | `0xFE28D8DC` | `0x2F244` | 1028 x 636 | 126 / 18 | 2056 | `0x027B0808` |

The selected methods copy the five published geometry words into channel-1 driver parameters. Original resource and packing getters execute. Row 3 consumes and clears four resource words before this geometry boundary; rows 5/6/7 have not consumed them at their corresponding boundaries. The assertions check this difference rather than imposing the row-3 sequence on every mode. The selected table and published geometry remain unchanged.

## Execution boundaries and fixtures

Method-specific logger bodies are explicitly omitted at reviewed continuations. Execution stops at `0xFE290040`, `0xFE290E9C`, `0xFE291C3C` or `0xFE28DA36`, respectively, with the native wrapper/method stack frames retained. These are configuration prefixes, not complete method executions or native returns.

Driver initialized/active flags, driver pointers, resource-manager state, auxiliary configuration pointers and property messages remain supplied fixtures. The original constructor helper and earlier OS initialization remain outside the replay, as documented in the mode-row report.

A separately entered RAW arithmetic slice consumes the resulting geometry. Its stack and scratch state are explicitly reset; this is not continuous execution from the selected method into a complete RAW initializer. All four nonzero format flags choose multiplier 16 in that scalar arithmetic. A native descriptor-packing slice then produces the words above and stops before its physical register store. Those flags and arithmetic widths are not measurements of sensor bit depth or promised recording resolutions.

The evidence establishes selected-method geometry propagation under the stated fixtures. Live activation, sensor pixels, completed-frame identity, safe reuse interval, primary MPU/cache visibility and physical DMA behavior remain unverified. Camera bindings remain disabled; roadmap milestones 4 and 5 remain partial.

## Reproduction

```sh
python scripts/probe_750d_raw_geometry_source.py /private/750d-analysis/record-06.bin \
  --property-record /private/750d-analysis/record-03.bin \
  --alternate-geometry --publish-history --movie-property --select-movie-row \
  --selector-history --initialize-mode-rows --selected-writer
```

[Derived evidence](evidence/750d-selected-writer-geometry.json) contains no firmware bytes or disassembly. The aggregate verifier replays all four cases, checks exact report equality, and rejects missing prerequisites and wrong-length/wrong-hash records. The complete saved verification passed 46 default probes plus optional report families, including this new dual-record mode. Earlier report families remain unchanged.

## Controlled address-field continuation

The optional `--selected-address-fields` mode resumes the retained native frame immediately after each selected geometry prefix. Eight controls (two per selected method) supply primary pointer `0x5C62C000`, secondary pointer zero or `0x5C72C000`, and a poison marker in the destination secondary field. These pointer values are controlled inputs, not addresses recovered from a running camera or native allocator.

For every method, native code propagates configuration +104 to driver +180. For a nonzero configuration +112 it sets driver +140 to 1 and copies the value to driver +184. With configuration +112 zero, it sets +140 to zero **without overwriting +184**: the poison marker survives. Driver +188/+192 are zero in both controls. A stale nonzero secondary address therefore cannot be interpreted without its enable field. These are software parameter semantics; they do not identify completed frames or establish hardware buffer roles.

Rows 5/6/7 also consume the four pending resource words in this continuation; row 3 has already consumed them in its prefix. All four converge with those values at driver +108..120 and the original resource slots cleared. Native geometry remains unchanged. Execution stops before the next 76-byte copy call, with original wrapper/method stack depth retained:

| Table row | Stop before native copy call |
| --- | --- |
| 3 | `0xFE28DA60` |
| 5 | `0xFE290092` |
| 6 | `0xFE290EEE` |
| 7 | `0xFE291C8E` |

At each boundary the original registers request a 76-byte copy from driver +124 into the object referenced by method-state +32, at offset 8. That copy and the destination object's initialization remain outside this experiment. No successful copy result is supplied. Each trial restores the original CPU context, driver bytes, resources and input fields before the separate arithmetic replay; no pointer control is silently carried into earlier evidence.

Append `--selected-address-fields` to the reproduction command above. [Saved derived address controls](evidence/750d-selected-address-fields.json) are checked by the aggregate verifier, including identified-record and prerequisite rejection. Physical stores, complete configuration methods, RAW initialization, pixel data, cache coherence and completed-frame ownership remain unverified.

## Shared parameter binding and actual native copy

The optional `--selected-parameter-copy` mode requires the address-field controls. It adds native binding of the destination object and executes the previously stopped 76-byte copy in all eight controls.

Static inspection identifies shared manager `0x36720`. Its initializer `0xFE380664` requests allocations of 264, 88, 4, 4, 288 and 56 bytes. Getter `0xFE3806B4` maps index 2 to manager +28, the slot receiving the 88-byte allocation. This experiment **does not execute that initializer or its allocator**. Manager-initialized state and storage at `0x10C800` are supplied. These are parameter-object storage addresses, not sensor-frame buffers.

The actual mode initialization caller slices load index 2, invoke the full native getter, and store its returned pointer at method-state +32:

| Selected row | Binding slice (end exclusive) |
| --- | --- |
| 3 | `0xFE28D35C..0xFE28D364` |
| 5 | `0xFE28F86A..0xFE28F872` |
| 6 | `0xFE2907C6..0xFE2907CE` |
| 7 | `0xFE291576..0xFE29157E` |

No host write substitutes for that final binding. Each slice is entered separately with its method-state base in R4; earlier initialization remains outside the replay. The caller CPU context is restored before entering the normal selected configuration route.

The address controls then continue through the original copy call, ARM veneer and original primary memcpy. Every destination byte at object +8..83 must exactly match driver +124..199. The eight-byte header, four-byte tail and eight-byte guard beyond the 88-byte object remain unchanged. The native wrapper/method stack depth is retained on return from memcpy. The next configuration instruction is not executed.

| Driver field | Copied object field | Meaning established in these controls |
| --- | --- | --- |
| +140 | +24 | Secondary-input enable flag |
| +144 | +28 | Channel value 1 |
| +148..164 | +32..48 | Original published geometry words |
| +180 | +64 | Supplied primary pointer |
| +184 | +68 | Supplied secondary pointer, or retained poison when disabled |

Both input pointer controls and the shared-manager storage remain fixtures. In particular, a disabled stale secondary pointer survives the native copy together with enable flag zero. This verifies the parameter handoff; it does not establish active image memory, allocation ownership, frame completion, sensor packing, DMA or cache visibility.

Append `--selected-parameter-copy` to the address-control reproduction command. [Derived binding/copy evidence](evidence/750d-selected-parameter-copy.json) is replayed by the aggregate verifier with input identity and missing-prerequisite checks. Earlier modes retain their saved reports unchanged. Camera bindings remain disabled and milestones 4 and 5 remain partial.

## Native pool/ring addresses through EVF publication

The optional `--publisher-address-fields` mode requires parameter-copy mode. It removes direct host assignments to configuration +104/+112 in the eight controls. The native getters and EVF packet stores now supply those fields through the complete original publisher `0xFE309F14`.

The newly executed path is:

1. Caller `0xFE2B91EC..0xFE2B91FC` invokes pool getter `0xFE2CEDBC` with indices 2 and 3. The native caller stores the returned pointers at SP +212 and +216.
2. Separate caller `0xFE2B9278..0xFE2B927E` invokes ring getter `0xFE26DAD4` and stores its return at SP +224.
3. The packet starts at SP +192. Publisher `0xFE309F14` maps packet +24 (SP +216) to configuration +104, packet +20 to configuration +108, and packet +32 (SP +224) to configuration +112. The same packet retains the original property-derived RAW geometry.
4. The retained selected-method frame resumes, propagates those addresses, and executes the previously checked 76-byte copy into the native-bound shared object.

The primary-input pointer therefore comes from **pool index 3 in this branch**; it is not the pointer returned for index 2. The secondary-input pointer comes from a different four-slot ring. This distinction matters when tracing allocation and reuse; the two inputs must not be assumed to belong to one alternating pool.

### Explicit supplied state and cuts

Pool initialization flag `0x2B29C`, pointer table `0x6B4E4`, original signature, owner storage, entry storage, selected index 0 and entry status zero are fixtures. Index-2 and index-3 entries hold `0x5C52C000` and `0x5C62C000`, respectively. Actual getter execution changes both tested entry statuses to 1. No native allocator or busy-entry search branch is executed, and that status change is not a sensor-completion signal.

The ring manager is `0x27130`; selected index 2 and its entry (zero or `0x5C72C000`) are supplied. This experiment executes its getter, not ring advancement, allocation or live producer code. It does not infer ring ownership or a safe lifetime from the getter.

Each pool getter explicitly omits its logger body at checked continuation `0xFE2CEEB2`; the ring getter similarly resumes at `0xFE26DAEE`. No logger return value is supplied or consumed. These are separately entered EVF caller slices, not the complete EVF handler. Temporary CPU context changes are restored before resuming the retained writer frame.

Before each control the prior configuration is restored, then native publication replaces its fields. The probe asserts exact primary/secondary provenance, native pool status changes and unchanged published RAW geometry. After the controls the complete saved configuration and original writer context are restored for the separate arithmetic replay. Re-publication can overwrite ancillary fields outside geometry; it is performed after the tested configuration prefix and does not establish that a complete driver method can run against all of that re-published ancillary state.

[Derived pool/ring/publication evidence](evidence/750d-publisher-address-fields.json) includes all eight controls and their downstream native parameter copies. Append `--publisher-address-fields` to the previous reproduction command. The aggregate verifier checks exact equality, prerequisite rejection and identified-record rejection. Earlier reports remain unchanged.

The final configuration address fields are now native outputs from explicit upstream fixtures. Their physical/live allocation, pixel contents, frame completion, reuse interval and cache contract remain unresolved. No camera or SD access occurred; bindings remain disabled and roadmap milestones 4 and 5 remain partial.

The subsequent [secondary-ring initialization and rotation experiment](750d-secondary-ring.md) executes the native resource getter and initializer without replacing this report. It shows that rotation ignores slot bookkeeping words and therefore cannot establish safe reuse by itself.
