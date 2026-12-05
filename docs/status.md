# Research status

Last updated: December 5, 2026.

The native SD input function now returns normally with an explicit high virtual
input. Its low control reaches the previous guarded assertion. The containing
Startup callback and remaining dependencies are still incomplete; this is no
full boot, FIO write/readback or RAW evidence.
[SD input comparison](750d-qemu-sd-pin.md).

The explicit owned-peer movie experiment now updates the original movie property
and clears the RscMgr Startup dependency through its native notifier. The paired
absent-field control retains the old descriptor-derived default. Startup then
advances the dispatcher's next-wait index to 3 and stops before an SD input-pin assertion body. Full
boot, FIO write/readback and RAW remain unverified.
[Movie update and resource readiness](750d-qemu-movie-ingress.md).

The unsupported estimated-size scalar is now traced from an original default
copy spanning adjacent MPU descriptor words, through the video-mode event and
native resource wrappers to the rejection. It is not a measured frame rate.
The unchanged generic-peer control retains that default; the separate owned-peer
update is qualified above. [Movie-input source](750d-qemu-movie-source.md).

Native SD metadata now has a paired propagation experiment: owned storage fields
allow the actual 2048-byte cluster value to reach RscMgr and satisfy its local
storage predicate. The next native path rejects an unsupported estimated-size
input; the observer stops before its assertion. Resource readiness and Startup
remain incomplete. [Storage/resource boundary](750d-qemu-resource-readiness.md).

The initial FileMgr `0x10` dependency now clears through the original property
handler and callback when an opt-in owned numbering scalar is present. Paired
FAT16 runs distinguish the absent field (pending `0x20010`) from owned zero
(pending `0x20000`); the other inputs match. This is a synthetic setting, not a
recovered camera default. Complete Startup, catalog completion, FIO write/readback,
GUI, ML and RAW remain unverified. [Native numbering notification](750d-qemu-file-numbering.md).
[Checked source branches remain unchanged](external-review-2026-12-05.md).

The PC-only QEMU startup experiment now compares empty and explicitly remapped
factory-property packages: seven original getters return the exact supplied
payloads, and two native first-word consumer stores are verified. Cross-namespace
semantics remain unproven; complete startup, GUI, ML execution and a real RAW
frame remain unachieved. [Virtual-package evidence](750d-qemu-factory-fixture.md).

Target: Canon EOS 750D / Rebel T6i, Canon firmware 1.1.0.
Scope: PC-only research. The owner's camera and SD card have not been used.

The [QEMU system-emulation review](750d-qemu-system.md) now identifies a concrete
normal-startup blocker: the update omits the initial PC word at `FC000000`, and
the required 8 MiB serial-flash image has not been reconstructed. The read-only
audit distinguishes known ROM intervals from gaps; it creates no substitute
flash images. A separate [explicit application-entry experiment](750d-qemu-entry.md)
uses private synthetic assets and an MPU fixture: native startup copies/BSS
checks pass, kernel setup dispatches the original initial task, and that task
reaches its final native startup handoff. This is not a normal boot or a closed RAW milestone.

A [paired startup-map check](750d-qemu-startup-map.md) now removes a fixture gap
that prevented further native initialization. The firmware reaches its UART
readiness/version messages, then reports missing property packages. This error
is preserved; no capture-init bypass or property-success substitution was applied.

The [native property-source observation](750d-qemu-property-sources.md) now
distinguishes a successfully selected original factory record from missing
RING/RASEN ROM headers and zero-filled persistent storage. Task/frame-qualified
reads and actual returns establish this distinction without a host-built registry.

A [nonzero serial-read comparison](750d-qemu-serial-alignment.md) exposed a
four-bit receive-alignment mismatch hidden by zero-filled data. An opt-in,
750D-only QEMU patch restores all 36 bytes through the original short-read
routine. Baseline/off controls retain the mismatch. Persistent settings and
automatic factory restoration remain unproven; the camera backend stays disabled.

The [native startup error chain](750d-qemu-startup-error.md) now proves that
`01000010` is optional at its observed caller. The first delayed abort originates
from the missing RING package. An explicitly empty RING control returns normally
through its constructor and shifts the first error to the missing RASEN package;
it supplies no calibration values and does not establish complete startup.

See the [eight-milestone roadmap](roadmap.md): three PC preparation milestones complete, two target research milestones partial, three camera-integration/recording milestones not complete. Five milestones remain open; this count is not a percentage of effort or an ETA.

## Completed

- Built separate non-QEMU control/diagnostic cores from 88 freshly compiled upstream objects, with modules/TCC and automatic ROM backup disabled. Both link without undefined symbols; original-header firmware-signature checks and linked observer/file-flow tests pass on the PC. No loader/install package or camera boot was performed. [Native diagnostic review](750d-native-diagnostic-review.md).

- Extended the source diagnostic journal to version 3: original handler-context identity, Canon publication, separate global parameter flag, mode index and guarded context switching/mode observations. ARM and full linked-core tests cover rejection/change/reentry cases, with no camera execution or RAW-source enablement. [Diagnostic journal](750d-event-trace.md).

- Checked the previously omitted two-buffer RAW-dump mode as a possible first-image shortcut. Its 14-bit count matches the setup allocation request; the 16-bit count exceeds it by 62,608 bytes, and zero-source controls reach the file-helper boundary. No image production or safe capture interval was established; direct use is not enabled. [Cached dump review](750d-cached-dump.md).

- Derived EVF mode gates from the original initialized-history-selected mode for all four movie scenarios. Native context/global writes and the pool-admission prefix now distinguish the handler's switching state from a separate global parameter flag; no completion signal is inferred. [EVF owner fields](750d-evf-owner-flags.md).

- Traced native primary-pool search, retirement/reuse and EVF branch admission. Exhausted supplied pools can return zero while the secondary ring still advances; separate native publication retains that distinction. This rules out matching ring steps to successful primary selections as a frame-ownership shortcut. Camera completion and a stable image source remain unverified. [Primary pool](750d-primary-pool.md).

- Completed a PC diagnostic path: primary guarded controls, version-2 RAW-state observations, stopped-file export, Debug-menu source and full private core relink. Linked callback tests execute the actual patched hook with an explicit original-transition test double, preserve arguments/results and write independently decoded PC logs. Real camera FIO/boot/completion remain unvalidated; no installation package was built. [Diagnostic journal](750d-event-trace.md).

- Added an original, default-off primary event journal and compile-checked ML hook patch for a future hardware diagnostic. ARM tests cover bounded before/after pairs and independent trace decoding. Individual patched state-object builds pass with the feature on/off. No camera image, installed module, physical RAW status observation or completed frame is claimed. [Diagnostic journal](750d-event-trace.md).

- Corrected the unconditional HEAD2/event-5 interpretation: preserving adjacent native registrations places parameter event 4 in HEAD2 and readout event 5 in HEAD3. Three paired cases and six callback/request checks verify the routes, without establishing physical completion. [Paired timing](750d-evf-timing-pair.md). [First-frame readiness](first-frame-readiness.md) records the remaining image-source requirements.

- Executed 48 actual EVF ring-caller/publication controls: getter-only publishes the current slot, while advance-before-get publishes the next slot and saves the previous pointer separately. The surrounding routine is labelled `evfSetParamInterrupt`, distinct from readout-done. Branch/event admission and frame ownership remain open. [EVF ring packet](750d-evf-ring-packet.md).

- Executed complete secondary-ring initialization through the actual resource getter, then 24 native getter/advance pairs. Native code fills four slots, but preserves the supplied read index. Advancement ignores the four slot bookkeeping words even when nonzero, so rotation alone cannot establish buffer availability or frame completion. Resource storage remains supplied. [Secondary ring](750d-secondary-ring.md).

- Removed direct configuration-address assignments in eight new controls: native pool-index-3 and separate ring getters feed EVF packet stores, the actual publisher, selected writer propagation and shared parameter copy. Original geometry is preserved. Pool/ring entries remain supplied fixtures; their allocation, live frame identity and reuse/cache ownership remain open. [Pool/ring address publication](750d-selected-writer.md#native-poolring-addresses-through-evf-publication).

- Connected each selected method's original index-2 getter/caller binding to its 76-byte native parameter copy. Eight controls preserve the destination header/tail and carry geometry, pointer values and secondary enable into the shared object. Shared-manager storage and input pointers remain fixtures; allocator execution and sensor-frame ownership remain open. [Shared parameter handoff](750d-selected-writer.md#shared-parameter-binding-and-actual-native-copy).

- Eight selected-method continuation controls establish conditional secondary-address propagation: driver +140 disables use when the input is zero, while driver +184 retains its previous contents. All four selected methods converge at a 76-byte parameter-copy boundary with resource values transferred. Pointer values are supplied controls, not live buffer identities. [Address-field continuation](750d-selected-writer.md#controlled-address-field-continuation).

- Executed the geometry prefixes of the configuration methods actually selected by four native movie/history cases (rows 5/6/7/3), then separately replayed RAW arithmetic and descriptor packing without replacing published geometry. This removes the forced row-3 assumption from this experiment; full method execution, physical stores and frame ownership remain open. [Selected-writer geometry](750d-selected-writer.md).

- Reviewed the supplied news/comparison text and traced its catalogue link to a separate unvalidated RAW candidate at `zahid-bio/magiclantern-750d-raw-experimental`. Recorder integration, diagnostics and software packing are useful references; address normalization, cache assumptions and frame ownership remain unresolved. Tragic Lantern's four checked heads are unchanged. [External source review](external-review-2026-12-01.md).
- Executed original owner mode-row initialization before the movie/history/selector chain. Native code writes 448 array bytes and gives selected row 2 its first discriminator 1; callbacks complete all 60 bytes of that selected row. Four supplied movie cases now select rows 5/6/7/3, and one geometry changes. Other rows' unwritten words, the full constructor/live activation and sensor capture remain open. [Mode-row initialization](750d-selector-source.md#native-initialization-of-the-upstream-mode-rows).
- Connected the original movie/history replay through the native current-history getter and EVF object binding to writer-table selection, without a host-supplied object history pointer. Four cases produce rows 5/0 or a diagnostic boundary; unmodified upstream row fields remain zero fixtures, so row 3 and live activation are not established. [History-to-selector binding](750d-selector-source.md#current-history-getter-connected-through-native-evf-binding).
- Traced the separate native publisher feeding writer-table selection: source-record +4/+8/+12 become selector-context +0/+4/+8. Seven bounded cases show that internal value 5 alone does not establish row 3; two HIST-like fixture prefixes select another row or reach diagnostics. The actual live source-record identity remains open. [Selector source contract](750d-selector-source.md).
- Native selector/publication and table dispatch now enter the complete prefix of the reviewed mode-3 configuration method before RAW geometry packing. Four cases retain original-property geometry; inactive-driver controls preserve the parameter block and resources. Selector context and initialized resource/driver state remain fixtures, so live activation is still open. [Writer dispatch](750d-raw-geometry.md#native-selection-table-dispatch-and-configuration-prefix).
- Original property/movie/HIST/EVF output now feeds the conditional mode-3 writer geometry and native DMA descriptor packer without host replacement of geometry fields. Four cases preserve row size and height; live method selection, sensor format and completed-frame ownership remain open. [Connected writer geometry](750d-raw-geometry.md#original-property-output-connected-to-the-writer-geometry).
- The copy wrapper's class-8 cache path now has checked source/destination/descriptor operands across explicit unexecuted CP15 writes. Four cases qualify the 16 KiB branch threshold, 32-byte range coverage and fixed 256-byte descriptor-block maintenance request. Live primary attributes and cache effects remain unverified. [Cache operands](750d-copy-cache.md).
- In the isolated empty-registry fixture, HEAD2 event 5 crosses actual primary FIFO enqueue/dequeue into the EVF worker without a supplied receive pointer. The native task route reaches state 5 / event 5 outside IRQ context, where a separate candidate-copy request reaches preparation. Sensor-frame ownership and the copy interval remain unverified. [EVF task context](750d-evf-task-context.md).
- The actual primary IRQ flag lifecycle now feeds copy-wrapper admission: requests are rejected while outer/nested IRQ context remains active; after the native outer flag clear, the same request reaches controller preparation. The live EVF hook context and safe source lifetime remain unverified. [Copy context](750d-copy-context.md).
- Complete non-alternate StopDriver now also returns with its extra processing branches enabled, including after native RAW start. Four additional cases distinguish finite saves of four processing register tables from RAW completion/status polling; the original stop reports remain unchanged. Other peer modules, physical drain and completed-frame ownership remain unverified. [Enabled processing stop](750d-raw-stop.md#enabled-processing-branches-and-table-saves).
- Executed original HIST property initialization for `0x30038`, `0x3002C`, `0x30002` and `0x30039` with the actual property service and identified read-only record. Three cases then use the native profile and bank publications in the RAW field producer/publisher. The direct branch forwards update defaults; live context selection and sensor interpretation remain open. [Original profile binding](750d-raw-geometry-source.md#original-hist-profile-property).
- The alternative HIST geometry branch now derives mode keys from original `0x30039`, selects an index through `0x3002C`, and copies the geometry entry from `0x30038` with native ARM code. Four internal-state cases reach the publisher unchanged. Live mode mapping, sensor pixels and buffer ownership remain unverified. [Alternative geometry](750d-raw-geometry-source.md#alternative-geometry-from-three-original-properties).
- Native source-row publication and a complete history commit now feed the original-property geometry chain. Four cases include history-ring wrap; the host no longer populates the selected history context. The upstream parameter rows and initial manager state are supplied, and software keys do not establish sensor-frame completion. [History publication](750d-raw-geometry-source.md#native-history-publication-before-geometry).
- The actual video-mode property dispatch now derives the selected movie row's mode, classification input and direct/alternative branch flag. Four supplied property messages reach the original-table geometry producer through native history publication; three choose the alternative branch and selector 14 chooses the direct branch. Initial owner/registry state and row selection remain supplied; live sensor geometry is unverified. [Movie property chain](750d-raw-geometry-source.md#movie-property-to-branch-selection).
- Native fixed-movie property dispatch and the actual view selector now choose movie row 2 from initial row 0; the host no longer selects it before geometry publication. Four connected cases also deselect the row and retrieve the unchanged saved parameter context through the original getter. Live camera property delivery and RAW image-buffer lifetime remain unverified. [View selection](750d-raw-geometry-source.md#native-selection-and-deselection-of-the-movie-row).

- Connected the full-mask timer callback to its real registration slot, IRQ-326 preparation and Vtimer handler. Four native cases execute the timer-register helper and event update, then reuse the same event object in the native ALL-bit decision. Only the enabled real callback satisfies that gate; RAW state and channel registers are not consulted. Physical timing and completed-frame ownership remain open. [Vtimer source](750d-timer-irq-source.md).

- Retained the five-case synthetic HIST producer regression through context lookup/profile extraction, an explicit logger cut, caller admission and the real publisher. It identifies signed field order, two banks, a mode-13 rejection, route mismatch and an admitted negative width. The separate original-profile replay above adds property binding; valid live configuration and frame readiness remain open. [Native geometry source](750d-raw-geometry-source.md).

- Executed native readers against the original descriptors registered by the checked initializer. Six nonzero-width descriptors return successfully; four zero-width defaults stop before Canon's diagnostic logger. Six complete geometry calls and six complete coordinate-multiplier calls verify downstream use without reseeding the pointer tables. Header publication remains a separate bounded slice, and live mode/sensor interpretation is open. [Descriptor consumers](750d-raw-dump.md#registered-descriptor-readers-and-geometry-consumers).

- Connected `lv_raw_dump` to the real native property service with no property-output substitution. All 55 cases execute the registry/package/getter chain against a supplied registry and the original read-only property record. A separate initializer slice consumes the native lookup pointer and registers ten mode descriptors through the actual setter. Mode 13 uses a separate slot; live menu mapping remains open. [Connected lookup and registration](750d-raw-dump.md#connected-dump-to-property-service).

- Executed the original Canon property-package getter on the identified 750D update property record. Five native lookups verify RAW property `0x30039`, neighboring entries and absent-property/group errors. All 55 dump decisions also pass using its original payload rather than synthetic dimensions. These are firmware defaults; live mode selection and pixels remain unverified. [Original property lookup](750d-raw-dump.md#original-firmware-property-lookup).

- Retained the original 55-case synthetic `lv_raw_dump` source/count regression. The file-helper source is the same EVF word `0x26BEC` used in RAW preparation, and twelve ordinary modes select dimension pairs from property `0x30039`. This original regression retains property/formatting cuts; the connected replay above removes the property cut. No file writer executes. Disabled-stream/zero-source controls show that the request boundary alone does not qualify a completed frame. [Canon dump investigation](750d-raw-dump.md).

- Compared native address-register priming and one/two RAW packet submissions through complete driver return. The real RAW setter consumes dedicated address/control packets before their pages are made inaccessible. Later start uses its copied pending value; A then B before one start selects B. This qualifies RAW argument consumption for the supplied peer-side path, not asynchronous message lifetime or a completed image lease. [Address handoff](750d-raw-redirection.md#address-handoff-through-the-complete-native-driver).

- Executed five entire non-alternate driver-start paths through native return at `0xFE750E88`. All five disable extra processing, cover the optional final channel off/on, restore the driver frame and return zero. Four standalone processing-start checks verify exact command order, software guards, original channel-table selection and channel-request clearing. No physical register reads or pixel DMA occur in the experiments. [Complete driver return](750d-processing-start.md).

- Executed the complete processing-commit call at `0xFE8B678E` through all 20 native helper entries and return. Sixteen standalone cases distinguish exact-value shadow checks and software gates from physical status reads. Two additional connected cases retain the original driver frame through commit return at `0xFE750E66`. Cases 21/22 now execute the processing-start/driver tail for disabled extra processing. [Processing commit](750d-processing-commit.md).

- Continued four connected driver scenarios past RAW return through the next three native helpers. The two-channel component's paired and incomplete-address states verify command order and asymmetric address retention/clear. The actual 48-byte service-template copy executes. All four stop before the larger processing-commit call at driver instruction `0xFE750E62`. [Post-RAW continuation](750d-start-after-timer.md#continuation-after-the-raw-sub-handler-returns).

- Executed initialized SAF inside six additional connected driver-start scenarios. The native logger filter, geometry/address/channel helpers and optional callback execute normally. Both SAF data-bearing branches execute, independently and together. A native loader-descriptor experiment identifies the original initialized-data source for the first branch's command table. Empty SAF with its real registered callback publishes driver bit `0x40` and kernel event `0x240`; pending second-channel work sends commands and leaves the SAF aggregation incomplete. [SAF findings](750d-saf-start.md).

- Replayed all 44 bounded native probes against committed evidence and verified rejection of wrong-length and same-length/wrong-hash records. The verification command leaves evidence unchanged. [Reproduction](750d-saf-start.md#reproduction-and-remaining-boundary).

- Retained the original timer, descriptor preparation and intermediate-component checks. Twenty-five start scenarios now include nineteen continuous paths from driver entry through RAW return, covering enabled processing and initialized/inactive SAF. Every physical register read is rejected in the executed paths. [Connected driver-start checks](750d-start-after-timer.md).

- Ran the two-buffer source through the ARM recorder and both PC file backends. The independent MLV parser verified exactly three valid frames in each delayed-completion run, including their timestamps, crop metadata and payload hashes. The four normal and short-write regression cases also passed. [Disk verification](raw14-disk-bridge.md#verified-scenarios).

- Added a two-buffer PC source through the existing capture API. ARM tests verify rejection of delayed, duplicate and partial completions, including reuse of the same address, plus ordered output and source protection during copy. The test producer supplies transfer identity and byte count. [PC source checks](raw14-capture-source.md#pc-verification).

- Verified native callers of the physical DMA address reader, including the channel-1 Image2 diagnostic and SAF stop path. Two peer teardown routines prepare waits over mask `0x7F`. In separately entered tails the reviewed RAW helper writes its trigger word and the SAF helper reads addresses for logging. Nine PC checks pass with passive registers and explicit wait/cleanup cuts. [Native DMA address callers](750d-dma-address-callers.md).

- Executed the reviewed RAW setup and start for three supplied selectors, including the actual geometry writer and channel route store. RAW and IPC program different routes on the same channel. The target driver has separate native readers for the physical address, low two status bits and bit 2. The PC tests supply the register values. [RAW configuration comparison](750d-raw-command-order.md#native-raw-setup-compared-with-ipc).

- Connected the 750D RAW writer's physical register block to a separately configured Canon IPC receive path. Its two native polls accept status 2 exactly and read the physical address for logging while waiting. Sixteen PC checks cover diagnostics, both receive phases and configuration. IPC status behavior remains a candidate to compare with Live View. [Channel status checks](750d-channel-status.md).

- Executed four nested peer IRQ vector scenarios from controller read through the natively registered channel-1 handler, RAW flag update, controller write/readback and exception return. Supplied status 0 and 4 both set the RAW flag. Passive register RAM supplies IRQ `0x41`; real delivery and the physical completion condition remain open. [Peer vector checks](750d-raw-notification.md#peer-irq-vector-through-native-exception-return).

- Verified ten command-to-IRQ scenarios on passive register RAM with native start, address publication, stop request, shadow read and interrupt forwarding. The destination chosen at start and the next pending address can diverge. The checked IRQ path preserves both and forwards the registered context without identifying a transfer. Physical completion and buffer reuse remain unverified. [RAW interrupt address checks](750d-raw-command-order.md#destination-state-at-the-raw-interrupt).

- Confirmed the 750D EVF event-5 producer and traced it through `HEAD2` line timing, native message preparation and task dispatch. Three registration paths and all ten state entries were checked on the PC. Head timing, readout notification and RAW destination ownership are distinct parts of the recording path. The event supplies no destination or frame number. Canon signatures and handler diagnostics associate the preceding SCS work with still capture. [EVF readout source](750d-evf-readout-source.md).

- Added six native SCS flag/readiness/reset scenarios. Exact flag1 causes completion reentry, while 0/2 skip it without clearing the flag. Another handler natively publishes owner +56 readiness before rechecking the retained condition; reentry then reaches the nonzero completion branch's mode-query boundary. A separate actual reset slice clears the completion flag and another software field. Middle helpers, full handlers and live timing remain unexecuted; this is capture-job ordering, not a RAW lease. See [SCS flag lifecycle](750d-scs-event.md).

- Rechecked live upstream, 750D-focused and contributor branch heads and inspected key platform files. No new 750D RAW binding found in the checked sources. Compared 7D2's newer V3 full-width synchronous copy API with DIGIC7 V1/V2 and updated the integration plan without switching our baseline. See [November 26 source audit](upstream-review-2026-11-26.md).

- Executed the primary SCSState constructor/event7 matrix across 18 states plus two rejection controls, then six additional constructor/worker scenarios. Native publication links owner +8 to its queue and +12 to SCSState; the queue-selected worker resolves that same association through the real dispatcher. With owner +56 zero, a native post-logger branch sets a software flag and returns to the next receive boundary. Allocation, queue delivery, live ownership, other handler branches and a RAW-frame lease remain unverified. See [SCSState event7](750d-scs-event.md).

- Identified the primary ShtCapture receiver and actual operation-13/14 callback registrations in six PC scenarios. Two real caller slices publish different CMOS callbacks; a checked operation-13 continuation prepares primary task event 7 with zero payload. Separate receiver epilogues prepare flags `0x1000`/`0x2000`; native null-callback controls still reach those boundaries. No callback completion, query/logger return, OS clear/set, transport delivery or EVF/RAW-frame association is inferred. See [primary CCD completion receiver](750d-ccd-receiver.md).

- Traced CCD writer completion through actual callback registration, task-event preparation and separately entered native state dispatch in five PC cases. Conditional channel-2 writer callback reaches ShtCapture event/return operation 13; a separate callback reaches 14, both with zero payload. A native constructor slice publishes service `0x00010000`. The relationship to EVF readout/RAW channel 1 remains unverified; the later receiver checks above do not establish a frame identity or lease. See [CCD writer completion](750d-ccd-completion.md).

- Expanded the RAW IRQ probe to 20 cases plus two separate real stop-callback preparations. Eight sequences derive software request flag 1 through native configuration/start/stop-like request code, read status bit 2 with an actual helper and then invoke the shared IRQ body. The request flag remains set after notification. Two statically reviewed callers install dedicated callbacks and prepare semaphore waits; their native callbacks reach the signal boundary. Physical stopping, partial-frame validity, live IRQ delivery and the status bit's meaning remain unverified. See [channel stop and IRQ qualification](750d-channel-stop.md).

- Executed no-work RAW entry -> real driver callback -> actual kernel event lookup/update -> return in eight supplied-state/IRQ scenarios, plus two direct IRQ/forwarding controls. The no-work path sets bit `0x10` without any capture-register page mapped. With other bits explicitly preseeded, native ALL-bit wait first reaches its blocking boundary, and a separate post-notification wait returns zero. Application RAW/aggregate task callbacks are null; no task delivery, blocked wakeup, live stale-event sequence or completed sensor frame is asserted. See [RAW notification qualification](750d-raw-notification.md).

- Executed the complete reviewed non-alternate RAW software sub-handler in ten supplied-RAM scenarios, including actual address/control/command/format writers, native CPSR save/restore, pending clear and return. The six-bit format RMW follows the channel-command store; pending clear follows both command stores. Skip-address still permits command submission. Repeated invocation requires republication to emit another nonempty command sequence. This validates software ordering only, without peripheral acceptance, sensor pixels or a frame lease. See [RAW command order](750d-raw-command-order.md).

- Expanded native service `0x20002` routing checks to twelve cases. A separately entered real driver epilogue returns through the worker/task loop to the next receive without return transport, with parameter pages inaccessible; the omitted driver body is not executed. Two FIFO-accepted configurations consume stable A/B blocks in order but replace a single pending RAW address, so subsequent start preparation selects B. Queue acceptance therefore does not count captures. Existing FIFO/full/empty/rejection checks still pass. Allocation/free, mailbox delivery, full configuration, scheduling, consumption acknowledgment and image-buffer lifetime remain unverified. See [RAW parameter lifetime](750d-raw-param-lifetime.md) and [queue execution](750d-task-queue-order.md).

- Executed the real shared override-configuration setter and expanded the RAW redirection probe from eight to 19 scenarios. Native sequences verify repeat-override snapshot loss, a restore/configure/switch sequence, duplicate-restore overwrite and seven geometry boundaries. Bounded reference searches did not establish the intended caller. No channel start, sensor pixels, frame ownership or camera binding validated. See [override lifecycle and geometry](750d-raw-override-contract.md).

- Traced RAW destination overwrite and a native snapshot/override/restore mechanism. Eight PC scenarios verify pending-address precedence, the correct 44-byte flag-row stride, native flag-controlled suppression, ten-word restore and auxiliary state that remains changed. This is a destination-control candidate; channel start, physical completion, source lifetime and safe use remain unverified. See [RAW redirection](750d-raw-redirection.md).

- Executed actual primary semaphore fast paths and connected wrapper admission, native cache-dispatch/descriptor preparation, separately invoked IRQ signaling and actual take/result/unlock paths across an explicit omitted hardware-start store. Twenty-nine scenarios include zero-size, absent/stale signals, uninterrupted native IRQ unlock-to-callback preparation, channel initialization and Canon property-save channel-0 use. Corrected reversed source/destination labels in the earlier direct-builder probe. Scheduling, live context/channel ownership, cache coherence, pixels and hardware completion remain unverified. See [copy synchronization and channel use](750d-copy-sync.md).

- Executed copy-engine IRQ cleanup through signal/unlock boundaries, separately checked callback forwarding and all 16 post-wait status nibbles, and verified shared-status dependency across two supplied channel IRQs. All 53 cases pass. Zero and eight both decode to zero; OS synchronization and concurrency constraints are still required before treating any return as verified completion. No DMA or OS calls executed. See [copy completion](750d-copy-completion.md).

- Executed the actual primary copy descriptor builder, ARM zero helper, address conversion and linked-list publication in ten two-descriptor scenarios. Nine separately entered submission preparations consume those native-written structures and stop before the start store after six checked payload writes to artificial register RAM. No DMA transfer, OS synchronization or completion validated. See [copy descriptors and submission](750d-copy-descriptor.md).

- Identified primary copy candidate `0xFE133EB2`, its list core, address classifier and cache preparation route. Fourteen native cases verify admission, attribute decoding, two address conversions and cache-helper dispatch with explicit fixtures. OS wait, maintenance, DMA submission and completion remain unexecuted; no platform stub enabled. See [primary copy preparation](750d-copy-entry.md).

- Observed seven peer MPU-region preparations and two primary entry operands without executing CP15 writes. The peer assigns access `0x121` / `0x12C` to the cacheable/uncached candidate ranges respectively; the primary's inherited region boundaries remain unknown. This narrows the address/cache question without validating coherence or pixel reads. See [RAW aliases](750d-raw-alias.md).

- Thirteen selection sequences include VD counter updates and ten propagation/start checks: the native selected word passes through publisher, mode-3 configuration and separately invoked peer configuration into pending state. Zero skips destination submission but can notify the supplied callback. Transport/live ordering, full lifecycle, transfer completion and frame ownership remain unverified. See [counter-restricted selection](750d-raw-selection.md).

- Resolved the low IRQ-import mismatch with a distinct scoped peer-kernel page from source `0xFE744D60`. Sixteen native cases verify registration into slot `0x01ACB264`, IRQ-mask restoration, separate dispatch using that natively written slot and enable bounds. The dispatcher selects the RAW handler with channel argument 1. Boot relocation and physical controller delivery remain unverified. See [IRQ registration and dispatch](750d-irq-registration.md).

- Executed the RAW channel IRQ body and actual write helpers through application callback forwarding in 12 artificial-register cases. Four derive software flags from the actual configuration/start functions: both words become zero, selecting a narrower IRQ branch. The reviewed 7D2 registration overrides are empty and do not supply hardware IRQ semantics. Controller delivery and physical completion remain unverified. See [the RAW IRQ experiment](750d-raw-irq.md).

- Verified the driver's ALL-bit start gate, preceding preparation wait and timer enable/cleanup slices. Event-2 table/veneers establish preparation before start. Twenty-one bounded native cases pass. The timer can request all bits used by either wait; neither wait alone establishes RAW-DMA completion. Scheduling, live timing and frame ownership remain unverified. See [the start gate](750d-start-gate.md).

- Executed real readout method selection/publication and rows 3/9 in four native fixtures. Enabled-driver completion processing prepares `StartDriver` operation 2 before returning; disabled fixtures skip it. Transport and actual restart remain unexecuted. This identifies a concrete pre-submission interception boundary, not a frame lease. See [real readout methods](750d-readout-methods.md).

- Followed readout-done processing into four registered-method calls and a separate internal-phase slice. Three callback-dispatch cases and ten phase fixtures pass. The real methods remain unexecuted; internal phase is distinct from the VSYNC state-object state. Post-transition copy safety remains unverified. See [readout-done processing](750d-readout-done.md).

- Traced RAW start preparation to the control RMW at `0xD0004104` and start value 1 at `0xD0004100`, with four native cases stopping before physical stores. Separate native calls verify software pending-address consumption. Decoded the target EVF state-5/input-5 readout-done entry corresponding to the 7D2 synchronization pattern; a frame lease remains unverified. See [RAW start](750d-raw-start.md).

- Identified a message-37 receiver branch that supplies pool constants `0x58830000` / `0x06B48000`. Two bounded native cases propagate these through six setup stages to candidate RAW preparation address `0x5C62C000`. Service dispatch and resource configuration are supplied; live activation, pixels and per-frame ownership remain unverified. No platform binding enabled. See [constant-pool provenance](750d-pool-provenance.md).

- Identified the asynchronous pool request's actual callback, 48-byte service object and minimum-size contract. Five native boundary checks verify request/object preparation and callback publication versus undersized assertion. The 90 MiB threshold does not establish actual allocation capacity; OS allocation/delivery and per-frame timing remain unexecuted. See [the pool request](750d-pool-request.md).

- Identified the original manager address writer: resource-22 lookup, expected count one, actual class-2 provider for reviewed configuration modes 1/2. Seven native cases now include pool-base setup/alignment to 16 KiB, the pool-relative address, reported 30,791,680-byte resource size, skip and diagnostic behavior. Static mode-selection callers are identified; live configuration and sensor frames remain unobserved. See [the RAW resource route](750d-raw-resource.md).

- Followed manager resource fields `+0x710 -> +0x748` into ADST slot-2 descriptor population and EVF RAW preparation. The actual population code fixes the slot count at one. Four native scenarios pass, including zero/one assertion inputs; original allocation and per-frame timing are still unverified. See [descriptor population](750d-raw-population.md).

- Identified the producer of candidate RAW preparation word `0x26BEC`: EVF activation reserves ADST slot 2 and stores descriptor word zero there. Four bounded native supplied-registry scenarios verify acquisition, repeat diagnostics, end-handler release and reacquisition. This establishes reservation behavior, not per-frame ownership. See [RAW memory reservation](750d-raw-reservation.md).

- Traced the separately registered RAW return callback to EVF event 19 and the handler labeled `evfAfPathCompleteInterrupt`. Five bounded native stage checks and four independent small-pool checks pass; all ten table entries are decoded. This qualifies the earlier notification as an AF consumer path, with no proof of a recorder-ready frame or ownership of the earlier sensor buffer. See [the EVF RAW-return event](750d-evf-raw-event.md).

- Followed supplied completion events through the native task dispatcher and actual application table: event 6 prepares return operation 2, event 7 prepares operation 6. Ten dispatch cases and four separately invoked receiver checks pass. Static review identifies mode-dependent registration of the separate RAW callback. No queue/transport delivery or safe frame ownership is established. See [completion dispatch](750d-completion-dispatch.md).

- Distinguished RAW-component notification from seven-bit aggregate completion in the actual driver. Ten native synthetic-order scenarios verify callback ordering, repeated events and mask reset; two separate native checks identify application task events 7 and 6, stopping before queue delivery. This does not establish frame identity or buffer lifetime. See [completion events](750d-completion-events.md).

- Traced width, height and a row-size selector from the actual EVF caller structure through the native publisher and reviewed mode configuration into DMA descriptor arithmetic/packing. Six native PC fixtures pass, including deliberately invalid inputs that demonstrate truncation and height underflow. Physical register writes and real dimensions/packing remain unverified. See [the geometry route](750d-raw-geometry.md).

- Traced a reviewed preparation branch into a candidate DMA destination: channel index 1 / register base `0xD0004100`. Four native PC cases stop before the destination store, verify address alias clearing and zero-address skipping, and check channel callback registration/forwarding through an artificially invoked dispatch tail. No hardware interrupt, pixel capture or camera binding enabled. See [the destination trace and limits](750d-raw-destination.md).

- Identified two actual 750D register-shadow readers and executed their pointer setters, shadow-only writers and readers with synthetic RAM: 28 reads and four expected unmapped-read faults pass. Traced RAW parameter submission to a Postman mailbox sender; 12 native command-preparation cases pass, stopping before mailbox writes. Peer delivery and DMA completion are unverified. No camera binding enabled. See [register shadows and the message boundary](750d-register-shadows.md).

- Traced the RAW setter's consumers into the actual 750D Live View preparation handler. Seven bounded native-code PC cases verify flag-dependent address selection, counter restriction, fallback behavior and propagation into two parameter locations. The selected address is not established as a completed frame; DMA channel, geometry and ownership timing remain unverified. See [the address route](750d-raw-address-route.md).

- Decrypted the actual 750D 1.1.0 updater and nine-record firmware container using isolated native crypto from a public 70D 1.1.2 ROM. Both native verification calls pass, deliberately corrupted ciphertext is rejected, the decoded checksum matches, and main record 6 matches `SIG_750D_110`. Executed the target's identified `lv_save_raw` setter against synthetic RAM in four bounded cases. All 27 Python tests pass. This is readable target code and function-level evidence, not real-frame capture. See [the plaintext milestone](750d-plaintext-milestone.md).

- Distinguished the M3 FI2 wrapper from the target EOS FIR format using Canon's file description and CHDK source. Identified published cross-model unpacking evidence based on a 60D ROM, without obtaining a new EOS dump. Strengthened the actual 750D FIR inspector with region-map and extended-header alignment validation; 23 Python tests pass. See [the FIR follow-up](rom-analysis.md#fir-framing-follow-up-and-an-older-eos-reference-route).

- Obtained a public CHDK EOS M3 1.01A full ROM and traced its firmware-update parser to AES-128 and a CBC length wrapper. Native routines execute on the PC and pass a known-answer vector plus four generated-frame cases. Direct M3 key/IV/wrapper application to the 750D FIR fails length bounds; no 750D plaintext acquired. Added ADR candidate decoding with GNU assembler verification. Twenty-one Python tests, five ARM suites and 19 upstream layout assertions pass. See [the M3 experiment](m3-crypto-reference.md).

- Read the previously reader-blocked public 750D forum in a browser and found a specific external 2017 image lead, described in later posts as firmware 1.0.0. The external folder was blocked by browser site safety; no image acquired or validated. An older image cannot establish 1.1.0 stubs. See [forum follow-up](rom-analysis.md#public-forum-access-and-an-older-image-lead).

- Investigated the selected FIR-only/public-source route using primary DIGIC 6 research, the public installer dependency chain, and a local exact-marker scan of both actual ciphertext regions. No usable plaintext or decryption key acquired. Saved the bounded negative result and firmware-byte-free evidence in [ROM analysis](rom-analysis.md#fir-only-investigation-after-choosing-the-pc-only-route). Camera access remains outside scope.

- Followed the original contributor's RAW/d6 branches and upstream EDMAC cleanup branch; reviewed 750D files still lack the RAW channel/copy/shadow-reader implementation. Rechecked the actual Canon FIR with stronger section-bound checks and explicit legacy-XOR exclusion for its extended header. Nineteen Python tests pass. No plaintext firmware or validated capture address acquired; see [the bounded follow-up](rom-analysis.md#older-branches-and-the-actual-fir-boundary).

- Audited 750D history and current Tragic Lantern platform sources; no missing validated RAW addresses found in reviewed material. Excluded unsupported DIGIC 6 DMA-table decoding and a DIGIC 8 ROM-dependent decryptor as ready solutions. Added read-only Thumb address-load candidate scanning, checked against GNU-assembled instructions and a full artificial ROM fixture. Fifteen Python tests pass; see [source audit](rom-analysis.md) and [instruction candidate tool](thumb-xrefs.md).

- Added a completed-frame source lifecycle/lease layer, gated to PC synthetic sources. It validates fixed RAW14 geometry and sequence, holds source ownership through synchronous copy, releases dropped frames, and retries failed cleanup. Integrated it into all four disk scenarios with immediate source-buffer overwrite after release; recorded payloads remain correct. Five ARM suites pass. Traced donor callback ordering and startup ownership; no 750D firmware calls enabled. See [source integration](raw14-capture-source.md).

- Added a portable adapter for ML-style signed writes and absolute-position seeks, with verified unchanged-EOF checks when truncation is unavailable. Normal synthetic recording finalizes without truncation; partial-tail errors refuse false success. Four ARM suites and four real-PC-file scenarios pass. This uses injected operations, not camera firmware bindings. See [FIO adapter](raw14-fio-adapter.md).

- Executed the ARM recorder against real PC file operations through a test bridge. Independently verified all 36 recorded payloads from a 48-submission queue-overflow scenario and a separate partial-write recovery file. Reviewed upstream FIO contracts and identified the missing public truncation operation as an adapter design requirement. See [disk bridge and FIO findings](raw14-disk-bridge.md).

- Connected synthetic frames through the ARM copy core and queue to a C MLV writer with short-write handling, rollback, and error finalization. Exported a two-frame test clip to disk and independently checked payloads/metadata in Python. All three ARM suites, 19 actual-upstream wire-layout assertions, and nine Python tests pass. This is an offline pipeline, not sensor recording or verified editor compatibility. See [the MLV writer](raw14-mlv-writer.md).

- Added a fixed-buffer frame queue with successful-copy publication, FIFO writer ownership, explicit overflow handling, and stale-lease protection. Both the copy and queue C suites execute successfully under ARM emulation; the queue suite includes a 1,000-step reference-FIFO scenario. No camera/DMA/filesystem integration is implied. See [the queue contract](raw14-queue.md).

- Implemented an original experimental RAW14 full-width copy component in C, with explicit buffer bounds and an injected synchronous backend. Compiled it for Cortex-R4/Thumb and executed its C tests under Unicorn's Cortex-R5 ARMv7-R model. This is tested transfer logic, not yet integrated into Magic Lantern or Canon DMA. See [the component and tests](raw14-copy-core.md).

- Traced the 7D2 RAW-enabling commit and the shared stream/callback/copy/MLV path; compared DIGIC 7 alternatives on 200D/6D2 and same-generation 80D/5D4 configurations. Added a compile-only 750D RAW probe that fails as expected on seven missing identifiers. The 750D shadow-register reader also remains a zero-return placeholder. See [similar-camera implementation details](similar-camera-raw.md).

- Added a read-only ROM inspector with four synthetic tests. It checks the upstream additive firmware signature and searches selected RAW-related strings and literal pointer candidates. No real ROM was available for analysis; see [ROM analysis](rom-analysis.md).

- Downloaded the upstream source at commit `142472e95054d73640f50789ac0fd66325499d82`.
- Compiled and linked the QEMU-configured core and loader as ARM ELF files on Windows, using Arm GNU Toolchain 13.3.Rel1.
- Kept the default module-system and TCC support enabled.
- Reviewed the existing 750D platform definitions and compared them with the 7D Mark II implementation.
- Inspected the official Canon update container with both an existing parser and an independent read-only script.

## Existing source evidence

The 750D port defines `EVF_STATE` at `0x26b94`. This address has not been independently verified on hardware by this project.

The 7D2.112 port uses a Canon `_memcpy_fast` function to copy frames while bypassing parts of the incomplete EDMAC implementation. Its function address and behavior cannot be assumed to apply to the 750D.

The 750D port does not enable RAW recording. Some EDMAC functions are empty placeholders. Enabling the recording module alone is insufficient.

## Missing information

- A verified RAW Live View channel or buffer source, frame geometry, and pixel packing.
- A verified fast-copy function for 750D 1.1.0, including channel, alignment, cache, and calling-context constraints.
- Confirmation of frame synchronization and buffer lifetime.
- Complete boot/flash inputs for full-camera QEMU execution. The main-code update record is now available for cross-reference analysis; a full ROM dump has not been reconstructed.

### Distance to a first real RAW recording

The offline recorder logic is implemented and tested with synthetic frames. Its copy, queue, MLV writing, file-error handling and source-lifetime contracts are reusable work, but have not been integrated with Canon's actual capture events or filesystem.

The first real recording still depends on these uncompleted stages:

1. Readable target firmware is now obtained. Validate 750D 1.1.0-specific bindings beyond the small RAW-control setter already tested on the PC.
2. A RAW preparation-address route is now traced and tested. Identify its actual writer, stream geometry/packing, completed-frame event and buffer lifetime.
3. Integrate verified copying, cache handling and Canon file operations with the recorder.
4. With separate owner authorization for hardware work, capture and independently check a real frame, then a short sequence, then recording stability and throughput.

No real sensor frame has been acquired by this project. Additional synthetic tests and donor crypto execution do not complete stage 2. The current phase is firmware research and offline preparation; a percentage-to-finished or a reliable completion date is not supported by the evidence. The PC-only constraint remains in effect.

QEMU EOS test infrastructure requires `ROM1.BIN` for DIGIC 6 cameras. Existing 750D emulation patches bypass OmarInit; they do not demonstrate accurate RAW pipeline emulation.

## Official update inspection

File: `CCF23110.FIR`

- Size: 23,626,960 bytes.
- SHA-256: `91ae807b6ac27dcb9c2c6351557c131768cc06736957600fdd0f5014e5531450`.
- Model ID and firmware version match the 750D / 1.1.0 target.
- Structural checksum passes.
- Cryptographic signature authenticity has not been independently verified.
- The original update remains unchanged on disk. Its updater and firmware-record payload have now been decrypted privately; this is not a complete ROM dump. See [the successful extraction](750d-plaintext-milestone.md).

## Build validation and limitations

Produced the core ELF, its embedded binary image, and the loader ELF. The loader has no undefined symbols. The core symbol table lists six symbols forced by upstream linker flags; dependencies of every separate module have not been validated.

The linker reports RWX load segments. Bundled TCC uses its own warning settings. A reduced build with modules and TCC disabled failed to link because of `module_exec_cbr`; the successful configuration uses the default module support.

No full-camera QEMU execution, physical-camera execution, real RAW frame capture, camera recording throughput measurement, or camera stability test has occurred. Experimental C components have executed under Unicorn ARM emulation, including real PC file operations through a test bridge.
