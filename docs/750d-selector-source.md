# Source-record contract before writer-table selection

The [writer-dispatch replay](750d-raw-geometry.md#native-selection-table-dispatch-and-configuration-prefix) selects table row 3 with supplied context words `1, 0, 5`. This experiment traces where that selector context is populated. It establishes a native field contract and rejects an unsupported shortcut between HIST mode numbers and writer method rows. All input records here remain synthetic; no live record identity or camera mode is established.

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

## Reproduction and limits

```sh
python scripts/probe_750d_selector_source.py /private/750d-analysis/record-06.bin
python scripts/verify_750d_native_evidence.py /private/750d-analysis/record-06.bin \
  --property-record /private/750d-analysis/record-03.bin
```

[Saved derived evidence](evidence/750d-selector-source.json) contains no firmware bytes or disassembly. The aggregate verifier discovers this probe, compares its report exactly and checks wrong-length and same-length/wrong-hash input rejection. Earlier reports remain unchanged.

The input record, object pointers, cached selector and RAM are supplied fixtures. Caller execution begins after earlier OS/driver work and stops before the next method call at `0xFE30A7B4`. Valid cases explicitly omit three logger bodies at reviewed continuations `0xFE248A12`, `0xFE248B1E` and `0xFE2489D2`; no logger return value is consumed or fabricated. The invalid case stops before its diagnostic body with the interface slot still zero and cached selector unchanged.

Only original code/runtime alias pages are executable. Writable storage is non-executable; instruction, read and write guards and 2,048-instruction/0.5-second stage bounds constrain the replay. Cortex-A15 executes the scalar subset, not the DIGIC hardware. No MMIO, selected mode-method execution, RAW initialization, sensor pixels, frame completion, cache coherence or safe buffer ownership is demonstrated. Camera bindings remain disabled.
