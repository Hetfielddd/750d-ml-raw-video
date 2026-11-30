# Native IRQ context and primary copy admission

The 750D's candidate copy wrapper cannot simply be called from any callback. A connected PC replay now links the original primary IRQ context-flag producer and nested exit logic to the actual public copy wrapper, rather than supplying a nonzero context flag by hand. In the tested state, the wrapper reaches the native assertion boundary while that flag is set, even though its supplied channel lock is available. After the native outer exit clears the flag, the same request reaches controller-submission preparation.

This establishes one required software admission condition. It does not identify the live EVF hook's context, prove that a channel is available, start a transfer or qualify the lifetime of a sensor frame.

## Original producer and nested lifetime

Reviewed primary IRQ code at source `0xFE0CD12C` contains architectural exception save, IRQ masking/mode selection, scalar context bookkeeping, controller/callback dispatch and exception return. The scalar prelude reads nesting word `0x44D0`, increments it and distinguishes outermost from nested entry. On outermost entry it saves the previous stack in R5, selects IRQ-stack top `0x80000800` and writes one to `0x44F8`. Nested entry preserves that flag and the outer saved stack.

The reviewed scalar exit decrements `0x44D0`. A remaining nonzero nesting count branches to the nested return without clearing `0x44F8`. Only the outermost exit clears the flag and restores SP from the saved R5. These locations are original literals and native-written values, not inferred solely from generic OS documentation.

The replay runs the following sequence in one emulator instance:

| Stage | Native nesting | Native IRQ flag | Effect on the same copy request |
| --- | --- | --- | --- |
| Initial supplied kernel state | 0 | 0 | No request yet |
| Original outer scalar IRQ prelude | 1 | 1 | Stops before assertion logger `0x1E0C` |
| Original nested scalar prelude | 2 | 1 | Preserves outer saved stack |
| Original nested scalar exit | 1 | 1 | Still stops before the assertion logger |
| Original outer scalar exit | 0 | 0 | Reaches `0xFE133B88`, before controller start |

The first native prelude selects its actual saved stack; the host does not synthesize R5 for the outer exit. A separate supplied stack permits nested scalar entry without pretending to execute architectural exception entry. There are no host writes to the nesting word or context flag between these stages. Restoring the saved outer CPU context does not restore RAM.

## Actual copy wrapper admission

Every attempted request enters original wrapper `0xFE133EB2` with channel 0, destination marker `0x5E000000`, source marker `0x5C62C000` and byte count 4,096. The wrapper supplies its own semaphore arguments. All requests use the same incoming CPU IRQ-mask bit, set, so admission does not result from the host changing that bit between tests.

While the native IRQ flag is one, both attempts reach the actual assertion/logger entry before channel lock acquisition. The complete supplied semaphore objects, channel-state row and controller window remain unchanged. The lock count remains one. The logger itself is not executed or forced to return.

After the original outer exit clears the flag, actual admission, lock take, list processing, descriptor construction and controller-payload preparation execute. The channel lock becomes zero, descriptor count is 4,095, controller source is `0x5C62C000` and destination is `0x5E000000`. The experiment stops before `0xFE133B88`; its hardware-start store is never executed or skipped ahead of. This positive stage does not execute completion waiting or return from the public wrapper.

All three attempts may read only supplied controller admission word `0xD6030000` among physical register locations. No image source or destination is mapped. The initial channel lock, generation-tagged handles, no-waiter object table, current-task pointer and artificial classifier flag 4 are supplied. Native `DSB SY` executes on that class-4 path without a cache-coherence model. The earlier [copy synchronization experiments](750d-copy-sync.md) separately characterize blocking waits, native signal propagation and shared status.

## Donor comparison and integration requirement

The pinned 7D2 implementation wraps four-argument `_memcpy_fast` and explicitly leaves all-context channel-0 safety untested in `platform/7D2.112/function_overrides.c`. Its full-width rectangle wrapper waits for that call to return before invoking the recorder's completion callback. ML's `src/dryos.h` also documents blocking semaphore take as forbidden in an interrupt context. Those source contracts agree with this target-specific native flag/admission result; the donor does not remove the 750D context requirement.

Before using the candidate 750D backend, determine whether the chosen EVF/RAW notification runs in a permitted primary task context. If a notification is delivered in IRQ context, a later task invocation is one possible design, but enqueuing a pointer alone is insufficient: the sensor source must remain owned and stable until copying finishes. Channel ownership, shared-result serialization, completion-signal freshness, live memory classification and cache visibility remain separate requirements. A clear IRQ flag alone does not certify a safe calling context.

This result narrows milestone 4's copy-context requirement. Milestones 4 and 5 remain partial, and camera capture bindings remain disabled.

The [next native queue replay](750d-evf-task-context.md) now follows the HEAD2 producer through actual FIFO insertion/removal to the EVF worker, removes the supplied receive pointer, and checks a separate copy request at the state-5/event-5 handler-entry boundary. It qualifies the intended task route while retaining the live frame-lifetime and copy-timing restrictions.

## Reproduction and explicit cuts

```sh
python scripts/probe_750d_copy_sync.py /private/750d-analysis/record-06.bin --context-lifecycle
python scripts/verify_750d_native_evidence.py /private/750d-analysis/record-06.bin
```

[Derived evidence](evidence/750d-copy-context.json) is separate from the unchanged original 29-case copy-sync report. The verifier checks exact replay plus wrong-size/wrong-hash rejection for this mode.

The IRQ prelude starts at `0xFE0CD138`, after unexecuted architectural exception save and CPS. It stops at `0xFE0CD16A` before controller/callback work. The nested exit is entered separately at `0xFE0CD19A` and stops before native stack restore/RFE at `0xFE0CD1CC`. The outer exit uses the actual saved prelude CPU context, enters the same scalar exit and stops at `0xFE0CD1B2`, after native flag clear/SP restoration and before remaining scheduling/exception-return logic. This is an explicit omission of the intervening dispatch, not a full IRQ execution or a supplied successful dispatch return. Copy attempts are separate invocations on supplied stacks, retaining all RAM effects.

Unicorn Cortex-A9 executes compatible scalar ARM/Thumb code. Read-only executable source/kernel mappings and non-executable data fixtures are guarded. IRQ stages have a 256-instruction/0.5-second bound; wrapper stages have a 2,048-instruction/0.5-second bound. Native calls are not stubbed. Physical IRQ delivery, architectural exception entry/return, callbacks, scheduler, live mode/context, hardware transfer, actual cache behavior and completed-frame ownership are not validated. No camera or SD access occurs, and no firmware bytes or private disassembly are distributed.
