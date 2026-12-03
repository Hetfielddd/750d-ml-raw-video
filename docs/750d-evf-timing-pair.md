# Paired EVF parameter/readout timing registration

Reviewed December 3, 2026. This corrects the scope of the earlier isolated [readout-source experiment](750d-evf-readout-source.md). Bounded original-code execution; no physical camera, pixel memory or real interrupt timing.

## Registration order changes the physical timing slot

The earlier experiment cleared timing registry `0x6B650` and registered only event 5. That selected the first free slot, labelled HEAD2. This was valid for its explicit fixture, but did not establish HEAD2 as an unconditional hardware binding for readout-done.

The new experiment executes adjacent original registration call sites `0xFE2B9826` then `0xFE2B9832` while preserving the registry between them. Supplied object/mode/profile storage remains explicit. Entry into these adjacent slices is supplied; the surrounding mode-branch admission is not executed.

| Native registration | Selected registry slot | Timing IRQ label / number | Timing callback | EVF notification |
| --- | --- | --- | --- | --- |
| Parameter setup first | 0 | HEAD2 / 32 | `0xFE2A182C` | Event 4, zero payload |
| Readout second | 1 | HEAD3 / 48 | `0xFE2A18A6` | Event 5, zero payload |

The parameter callback comes from original literal `0xFE2B9B50`; the readout callback comes from the next literal. Complete profile lookups read separate line fields. The readout path applies its native minimum of 524; the parameter path does not apply that minimum. The common registration helper selects free slots from the real four-row registry. The first callback and its owner/threshold remain intact after the second registration.

Three supplied line pairs (160/700, 700/600, 128/523) exercise distinct values and the readout minimum. The reversed values in the second control are inputs, not a supported camera mode or evidence of physical event order.

## Native hardware-table and callback paths

The native HEAD2 and HEAD3 helpers request kernel IRQ setup, then publish their callback/owner pairs and update original register lists copied from the identified primary boot-data source. The configured register triples are `0xD0007064/705C/7060` for the first slot and `0xD000713C/7134/7138` for the second. Both are passive RAM in the probe. Kernel IRQ setup is explicitly omitted; the continuation does not consume its return value. Original logger bodies are omitted at reviewed continuations.

Each original timing callback executes its own native acknowledgement-list application and loads the installed callback/owner. Each then reaches its actual EVF notification function. After an explicit pre-post-helper cut, original instructions prepare task requests with event 4 or 5 and zero payload/extra. Execution stops before task allocation/enqueue; no queue success is fabricated. Neither request contains a frame pointer or frame identity. The probe maps no RAW DMA channel registers or pixel buffers.

This confirms two conditional timing-source routes under preserved native registration state. It does **not** establish which interrupt fires first physically, the camera's active mode, or when a RAW buffer is complete. Registration order is not interrupt arrival order. Other occupied slots and callback removal/re-registration remain outside this experiment.

## Reproduction

```sh
python scripts/probe_750d_evf_timing_pair.py /private/750d-analysis/record-06.bin
python scripts/verify_750d_native_evidence.py /private/750d-analysis/record-06.bin \
  --property-record /private/750d-analysis/record-03.bin
```

[Derived paired-timing evidence](evidence/750d-evf-timing-pair.json) contains three registration cases and six callback/request checks. The aggregate verifier discovers the new default probe and checks exact output plus wrong-length/wrong-hash rejection. Instruction, memory-read and write guards restrict execution; each stage is bounded to 256 instructions / 0.5 seconds. No physical device-register reads execute. Existing isolated reports remain unchanged and are now explicitly documented as empty-registry fixtures.

## Consequence for the first-frame attempt

A future diagnostic must identify the registered callback and event rather than assuming event 5 always belongs to the first hardware timing slot. Even correctly identified event 5 remains a timing notification with no completed-frame identity. A real RAW completion/address/cache contract is still required before image copying. The [first-frame readiness note](first-frame-readiness.md) records the remaining practical acceptance conditions. Camera bindings remain disabled.
