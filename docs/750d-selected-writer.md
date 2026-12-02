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
