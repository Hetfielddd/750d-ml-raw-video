# Roadmap to first Canon 750D RAW recording

Reviewed November 30, 2026. Target: 750D firmware 1.1.0. This consolidates the earlier plan and saved project status into eight acceptance milestones. It separates completed PC preparation from camera integration; the milestone count is not a percentage of development time.

## Completed on the PC: 3 milestones

1. **Source, donor research and build environment.** Pinned ML source, Windows ARM toolchain, core/loader builds and bounded native-code execution are available. The closest working reference is 7D2/DIGIC6; 200D/6D2 are secondary DIGIC7 references. Camera execution is not part of this acceptance criterion.
2. **Readable target code.** The identified 750D 1.1.0 main-code update record was recovered privately and is used by identity-gated probes. This is not a reconstructed full ROM or a booting camera emulator.
3. **Offline recording pipeline.** Original RAW14 copy/queue/MLV/FIO/source-lifetime components execute with synthetic frames, including overflow and partial-write handling. The PC disk bridge has independently checked 36 recorded payloads from 48 synthetic submissions. This is reusable recorder logic, not sensor recording.

## Partially complete: 2 milestones

4. **Target-specific capture and copy bindings.** Candidate RAW address/channel, parameter routing, register shadows, geometry arithmetic and a primary fast-copy candidate have been traced and tested in bounded fixtures. Live geometry, packing, active mode/channel ownership and safe calling context remain unverified. Camera bindings are disabled.
   The original IRQ flag lifecycle now links to HEAD2 event 5 through actual primary FIFO enqueue/dequeue and the EVF task loop. No receive pointer or successful queue result is supplied. State 5 / event 5 reaches its handler with IRQ context cleared; a separately entered candidate-copy request at that boundary passes admission to preparation. Live mode/context, channel ownership, cache classification and the completed-frame copy interval remain unverified. [EVF task context](750d-evf-task-context.md).
   The native property-package getter finds the original RAW geometry defaults in the identified update. A connected dump replay now executes the actual property service with supplied registry state, and a separate initializer registers ten original mode-descriptor pointers. This replaces synthetic dimensions and removes the property-output substitution in that replay, but does not establish live mode selection or pixel packing. [Connected property lookup](750d-raw-dump.md#connected-dump-to-property-service).
   Native descriptor readers now consume those registrations: six pass their width checks and feed complete geometry and coordinate-multiplier calls; four zero-width defaults reach diagnostics. The sensor meaning and connection to RAW writer setup remain open. [Descriptor consumers](750d-raw-dump.md#registered-descriptor-readers-and-geometry-consumers).
   The native HIST producer supplies the EVF RAW fields through the actual publisher. Its profile is now obtained by native initialization from original property `0x30038`, with original bank-pointer publication also checked. Live context/branch selection and sensor packing remain open; enable one does not itself validate dimensions or frame completion. [Original profile binding](750d-raw-geometry-source.md#original-hist-profile-property).
   The alternative HIST geometry branch now executes the complete native parameter setter and table selection: original `0x30039` supplies mode keys, `0x3002C` selects an index, and `0x30038` supplies the geometry entry. Four supplied internal modes reach the publisher unchanged through the actual ARM copy implementation. This removes another geometry fixture; live mode mapping, pixel interpretation and buffer ownership remain unverified. [Alternative geometry](750d-raw-geometry-source.md#alternative-geometry-from-three-original-properties).
   Native source-row publication and a complete history commit now feed the original-property geometry chain. Four cases include history-ring wrap; the host no longer populates the selected history context. The upstream parameter rows and initial manager state are supplied, and software keys do not establish sensor-frame completion. [History publication](750d-raw-geometry-source.md#native-history-publication-before-geometry).
   The actual video-mode property dispatch now derives the selected movie row's mode, classification input and direct/alternative branch flag. Four supplied property messages reach the original-table geometry producer through native history publication; three choose the alternative branch and selector 14 chooses the direct branch. Initial owner/registry state and row selection remain supplied; live sensor geometry is unverified. [Movie property chain](750d-raw-geometry-source.md#movie-property-to-branch-selection).
   Native fixed-movie property dispatch and the actual view selector now choose movie row 2 from initial row 0; the host no longer selects it before geometry publication. Four connected cases also deselect the row and retrieve the unchanged saved parameter context through the original getter. Live camera property delivery and RAW image-buffer lifetime remain unverified. [View selection](750d-raw-geometry-source.md#native-selection-and-deselection-of-the-movie-row).
   Five bounded PC cases now execute the entire non-alternate driver-start function through its native return, with supplied channels, guards and extra processing disabled. All calls execute and the stack is restored. This verifies a software path, while live configuration and device behavior remain open. [Complete driver return](750d-processing-start.md).

5. **Completed-frame ownership and safe copying.** Native command order, notification routes, stop-like requests, event flags and several candidate completion chains are characterized. A qualified whole-frame completion event, its exact buffer identity, safe reuse interval and cross-core/cache contract are not yet established. This is the principal research uncertainty before a real source adapter can be trusted.

   Complete non-alternate StopDriver now executes through its original return with extra processing disabled or enabled, including after actual RAW start. Four enabled-processing cases identify exactly four finite 256-word register-table saves; these are not RAW completion polls. RAW channel access remains revoked during stop, and RAW state is preserved. Other peer modules, optional driver work, live configuration, physical drain/abort semantics and frame/cache ownership remain unverified. [Enabled processing stop](750d-raw-stop.md#enabled-processing-branches-and-table-saves).

   The full-mask driver timer callback now traces through its actual registration slot and Vtimer IRQ-326 preparation. Its checked handler can satisfy the native start-gate decision without consulting RAW state or channel registers. This rules out using the software gate alone as frame identity/completion evidence; the physical timer relationship remains open. [Vtimer source](750d-timer-irq-source.md).

   Initialized SAF start now executes through actual command and callback helpers. Empty SAF work can publish driver completion bit `0x40`, as verified through the native registration and real kernel event update. This further rules out treating aggregate notification alone as a completed-frame contract. [SAF checks](750d-saf-start.md).

   The native EVF event-5 message traces to `HEAD2` line timing with zero payload. Its downstream completion method can prepare the next `StartDriver` before returning. The remaining check is to associate RAW DMA completion with the address consumed at start and validate the copy interval. [EVF readout source](750d-evf-readout-source.md).

## Not complete: 3 milestones

6. **Camera recorder integration.** Connect verified capture/copy bindings and Canon file operations to the recorder, then build the camera-facing module. The source provider currently accepts PC synthetic sources only. Existing offline code does not complete this milestone.
7. **First real recording.** With separately authorized camera testing, obtain and independently inspect a real frame, then a short RAW sequence/MLV clip. Check packing, dimensions, frame order, image integrity and correct start/stop. No real sensor frame has been acquired by this project.
8. **Reliable usable recording.** Measure sustainable resolution/frame rate/card throughput, dropped frames, repeated start/stop, cleanup and longer-run stability. Synthetic timing cannot establish camera performance.

## What remains

Five milestones are not closed: two have partial research results, and three require integration/real-camera acceptance. The completed preparation milestones do not have the same effort or uncertainty as the remaining capture milestones. Counting native probes, lines of code or commits does not provide an honest percentage-to-working-RAW or a reliable calendar ETA.

The nearest useful research result is a justified completed-frame/copy contract for milestone 5, alongside validated format/copy requirements from milestone 4. It would make the camera source adapter concrete. It would still not substitute for milestone 7's image evidence.

The owner's PC-only constraint remains in force. No camera/SD installation or external contact is required by the current work. Real sensor recording cannot be validated by our bounded Unicorn fixtures; full-camera RAW emulation has not been demonstrated.

## Donor and upstream review

The [November 26 source audit](upstream-review-2026-11-26.md) rechecked upstream ML, the 750D-focused Tragic Lantern branches, relevant contributor branches and a localization fork. It also compared 7D2's newer V3 copy API with DIGIC7 V1/V2. No new 750D RAW implementation was found in the checked sources. The pinned baseline remains unchanged.
