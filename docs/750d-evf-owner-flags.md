# EVF mode gates and two distinct software-state fields

Reviewed December 3, 2026. Original 750D 1.1.0 instructions executed in bounded PC experiments. No camera, SD card, pixel buffer or physical controller is accessed.

The [primary-pool replay](750d-primary-pool.md) supplied the handler-context fields deciding whether to select current buffers or retire them first. This extension derives the mode gates from the earlier original-property/history/selector chain and identifies separate native writes to the handler context and global EVF block. It does not execute complete EVF handlers or establish sensor-frame completion.

## Mode gates from the original selected registration

The `--evf-owner-flags` mode requires the existing native mode-row initialization replay. Its four property scenarios still select rows 5, 6, 7 and 3 through original mode initialization, property/view callbacks, history publication, history binding and selector/table publication. The host does not replace the selected mode index, table pointer or flag outputs.

A separately entered original caller at `0xFE2B9D6C` executes three wrappers and their complete scalar mode getters:

| Wrapper | Original getter | Native output destination |
| --- | --- | --- |
| `0xFE30ABD8` | `0xFE1C6A96` | Handler context +80 |
| `0xFE30ABDC` | `0xFE1C6AD0` | Handler context +84 |
| `0xFE30ABE0` | `0xFE1C6B0A` | Handler context +88 |

Each getter reads the actual retained mode index at `0x2725C` and executes its original branch table. All four scenarios produce `[1,0,1]` at those context fields. The probe checks the exact three index reads and six wrapper/getter entries, and preserves the earlier registration and published geometry byte-for-byte. These flags are mode classification results, not DMA completion or image availability.

## Handler context is not the global registration block

The earlier [native task-constructor replay](750d-evf-readout-source.md#message-and-task-dispatch) distinguishes a separately allocated 200-byte task/handler context from the state object and global block at `0x26B94`. The global block's first word contains the state-object pointer used by ML's `EVF_STATE`; it is not the allocated handler context.

This replay uses distinct memory for the supplied handler context (`0x10C000`) and the actual global block (`0x26B94`). Their fields at offset 52 must not be merged:

- Initializer slice `0xFE2B8838..0xFE2B8842` loads the original global-block literal, prepares zero and clears **global +52**. It leaves the handler-context marker unchanged.
- Separate setter slice `0xFE2B8CD4..0xFE2B8CD8` prepares one and writes **handler context +52**. Its surrounding handler and preceding operations are omitted.
- VD-handler slice `0xFE2B9054..0xFE2B9080` changes **handler context +52** from 1 to 4; another invocation with 4 leaves it unchanged. The logger body is omitted at exact continuation `0xFE2B9066`. Global +104 is supplied as zero to exclude unrelated shutdown/error work.
- Parameter-handler prologue slice `0xFE2B90C8..0xFE2B90D0` prepares native R10 = 1 and writes **handler context +56**. Separately entered tail `0xFE2B9528..0xFE2B952C` writes that retained R10 to **global +52**. The intervening history/configuration calls, original configuration method and unlock helper are not executed or supplied successful returns. Handler context +52 stays 4.

The checked pairs `(handler context +52, global +52)` are `(marker,0)`, `(1,0)`, `(4,0)`, `(4,1)`, `(4,1)`. This is an explicitly assembled sequence of original slices, not a captured camera timeline or complete state transition.

After context values 1 and 4 are generated natively, the original pool-admission prefix at `0xFE2B911A` is entered with the same context and native mode gates. It reaches pool-2 retirement with R0 = 2 under pairs `(1,0)`, `(4,0)` and `(4,1)`. Execution stops **before** `0xFE2CEEC0`; no pool storage or successful retirement is supplied in this mode. The global flag's update does not replace the context field controlling this branch. Complete selection/retirement behavior remains in the separate primary-pool report.

## Reproduction and scope

```sh
python scripts/probe_750d_raw_geometry_source.py /private/750d-analysis/record-06.bin \
  --property-record /private/750d-analysis/record-03.bin \
  --alternate-geometry --publish-history --movie-property --select-movie-row \
  --selector-history --initialize-mode-rows --evf-owner-flags

python scripts/verify_750d_native_evidence.py /private/750d-analysis/record-06.bin \
  --property-record /private/750d-analysis/record-03.bin
```

[Derived evidence](evidence/750d-evf-owner-flags.json) contains all four cases. The aggregate verifier compares exact output and rejects wrong length/hash for either identified record, missing mode-row initialization and combination with selected-writer replay. Existing default and optional reports remain unchanged.

The inherited native source-chain fixtures and omissions remain documented in [mode-row initialization](750d-selector-source.md#native-initialization-of-the-upstream-mode-rows). The new stages use guarded original code and data, non-executable writable fixtures and bounded 1,024-instruction / 0.5-second segments. New native writes are restricted to exact context/global fields and the existing stack range. No physical register or image access is introduced. The compatible scalar CPU model is not a camera-system emulator.

This removes directly supplied mode gates from the tested connection and distinguishes two software-state objects. Earlier handler admission, complete configuration, actual sensor transfer, exact completed source, reuse interval and cache visibility remain unvalidated. A set global flag is not a qualified RAW-completion observation. Camera source bindings remain disabled and milestones 4 and 5 remain partial.
