# HEAD2 message, native queue and EVF task context

The hardware-slot selection in this report is the earlier isolated empty-registry fixture. The [paired timing experiment](750d-evf-timing-pair.md) places event 5 in HEAD3 after event 4 takes HEAD2; the native queue/task checks below remain valid for their supplied registration state.

A connected PC replay now removes the host-supplied receive pointer from the [HEAD2 event-5 investigation](750d-evf-readout-source.md). The native producer inserts its envelope into an actual primary-kernel FIFO fast path. Native receive then removes that same pointer, extracts its words and returns its real result through the original receive epilogue to the EVF worker and state dispatcher. At state 5 / event 5, the task route reaches `evfReadOutDoneInterrupt` with the IRQ nesting count and IRQ-context flag both zero.

This qualifies the intended software task route. It does not run a scheduler or measure live timing. A separately invoked candidate copy request at the paused handler-entry boundary also passes native admission and reaches controller preparation, with no DMA start or mapped image buffers.

## From the producer to an actual queued envelope

The existing constructor slices natively publish worker `0xFE268515` in the task object's +20 slot and supply low-kernel thread entry `0x2233` to task creation. Allocation, mailbox creation and thread creation remain explicit cuts with supplied objects/handles; they are not executed or replaced with successful stubs.

For the new replay, the supplied mailbox is tagged handle `0xE0002`, backed by a two-slot, no-waiter primary-kernel queue. The queue's table pointer, capacity and generation are fixtures. The original scalar IRQ prelude first increments nesting word `0x44D0` and sets context flag `0x44F8`. Its CPU context is saved before IRQ dispatch. HEAD2 handler acknowledgement and the reviewed producer continuation then construct the original four-word envelope:

```text
[EVF context, 5, 0, 0]
```

After the existing allocation cut, low-kernel post code enters actual send-now `0x2F04`. Its ARM import reaches `0x8000233A`, the original queue lookup, insertion helper and native IRQ save/restore. The FIFO contains the original envelope pointer and occupancy changes from zero to one. The producer's original success branch and saved-register return execute with result zero, while IRQ context remains active.

## Receive requires leaving IRQ context

An attempted entry into the actual task loop at `0x2232`, while native nesting remains one, reaches the real assertion/logger boundary `0x1E0C`. The upper receive wrapper checks nesting word `0x44D0`; it does not consume the queued item. The whole supplied queue object and ring remain unchanged. The logger is not executed.

The saved outer IRQ CPU context is then restored without restoring RAM. Entering the reviewed scalar exit separately decrements nesting to zero and clears the IRQ flag. Architectural IRQ entry/return, controller dispatch, callbacks and scheduling remain outside this cut.

The original task loop is entered again, now with nesting and IRQ flag zero. Actual receive `0x2DB0` reaches primary import `0x800022F0`, performs native lookup and removes the envelope through the FIFO helper. Occupancy becomes zero. The real envelope pointer reaches extraction; the host never writes it into the receive output slot.

The experiment stops before envelope free, makes that page inaccessible, and resumes at `0x222E`, immediately after the unexecuted free call. Native R7 already contains the actual receive result. The original epilogue moves it to R0, restores its saved registers and returns to the loop; the loop's success test executes without a supplied success value or restored output registers. It calls the natively installed worker `0xFE268514`, which enters the state dispatcher and reaches handler `0xFE2B9536` for supplied state 5 / event 5. All four extracted message fields come from the queued envelope, and dispatch succeeds while that envelope is inaccessible.

This distinguishes the interrupt-side producer from the task-side state transition. A handler's `Interrupt` name alone does not mean its body executes directly as a hardware ISR.

## Separate copy admission check at handler entry

At this boundary, the experiment enters copy candidate `0xFE133EB2` separately on another supplied stack, retaining the native-written IRQ context and queue state. This is an experimental request at a paused boundary, not an installed hook or a copy call found in Canon's EVF handler.

With supplied channel 0 availability, valid semaphore objects, controller admission status and artificial classifier flag 4, the 4,096-byte request acquires its lock and prepares source marker `0x5C62C000`, destination marker `0x5E000000` and descriptor count 4,095. It stops before controller-start store `0xFE133B88`, which remains unexecuted. Both pointer markers are unmapped. No camera source address is extracted from the EVF event, and the request does not represent a captured frame.

This removes the IRQ-admission obstacle for the **tested task-side boundary and supplied state**. It does not establish all-context safety, an exclusive copy channel, real primary memory attributes or successful copying. The [earlier copy-context replay](750d-copy-context.md) remains the negative control for direct IRQ-context requests.

The tested boundary is handler **entry**, not the donor's post-state-transition recording hook. The [actual 750D readout methods](750d-readout-methods.md) can prepare the next StartDriver inside the transition, so task context alone does not establish a safe before/after copy interval. A qualified completed RAW frame, its exact destination, cache visibility and reuse timing remain necessary. Milestones 4 and 5 remain partial; camera bindings stay disabled.

## Reproduction and limits

```sh
python scripts/probe_750d_evf_readout_source.py /private/750d-analysis/record-06.bin --queued-dispatch
python scripts/verify_750d_native_evidence.py /private/750d-analysis/record-06.bin
```

[Derived evidence](evidence/750d-evf-task-context.json) records queue occupancy `0 → 1 → 1 → 0`, the actual worker/handler, IRQ-context rejection, native receive epilogue, inaccessible-envelope dispatch and the separate copy-preparation boundary. The original readout-source report is unchanged. Both record size and SHA-256 are checked before native execution; the verifier also checks rejection of unidentified input in this mode.

The existing allocation/constructor, logging, hardware IRQ registration and producer pre-post-helper cuts remain. Heap free, physical IRQ dispatch/delivery, exception return, task creation and scheduling are not executed. Scoped primary kernel copies, objects, no-waiter FIFO and controller RAM are fixtures. Read-only executable code and non-executable data have execution/write guards; the only admitted physical read is the separate copy candidate's single controller admission-word read. RAW controller registers and image memory are unmapped. Native queue/copy-lock operations are not stubbed or supplied successful results. Regular stages have 512-instruction/0.5-second bounds; the separate copy request has a 2,048-instruction/0.5-second bound. No sensor pixels, DMA completion, cache-coherence model, live task latency or frame lease is established. No camera or SD access occurs; firmware bytes and private disassembly remain private.
