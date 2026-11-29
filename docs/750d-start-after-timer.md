# RAW start consumes timer-produced event flags

Twenty-five PC sequences connect the actual timer callback, kernel event lookup and update, driver's start wait and clear, and RAW start call. Nineteen scenarios now execute the intervening component and SAF paths as well, preserving the native driver frame from entry to the RAW function's return. The software reaches address and command programming with no physical register reads in the executed path. [Start gate](750d-start-gate.md) · [No-work notifications](750d-raw-notification.md).

## Native sequence

Timer callback `0xFE750D04` checks driver offset 40 and sets event mask `0x8000007F` through the actual kernel wrapper, lookup and no-waiter update. The fixture's other event bit `0x200` remains set. The timer leaves software component word `driver + 4` at supplied marker `0x22`.

The start prefix at `0xFE750E1C` stores the component word in the caller's descriptor at offset 84. It reaches another component helper, where the experiment stops. The separately entered continuation at `0xFE750E2E` executes the actual ALL-bit wait and clear, then zeros the software component word. All those native calls return normally in the ready fixtures. The unrelated event bit `0x200` survives the clear.

Another independent slice begins at the real RAW call site `0xFE750E52`. It executes the actual ARM import and RAW software handler through return to the driver. A nonzero pending address produces the destination, control, channel-command, packing and sensor-path command stores already characterized by the command-order probe. A zero pending address instead invokes the registered RAW callback, whose real no-waiter kernel update sets event bit `0x10`. [RAW command order](750d-raw-command-order.md).

## Controls

- Timer disabled, initial event word `0x27F`. All seven component bits are present, but bit 31 is absent. The native wait reaches its blocking boundary, preserving the pending address and event flags.
- Timer enabled, initial word `0x200`, nonzero pending address. Timer update creates `0x8000027F`, the native start wait succeeds, and the RAW slice programs normalized destination `0x1C62C000` and commands.
- Timer enabled with the same initial event word and zero pending address. The wait and clear succeed. The RAW slice emits no channel commands and leaves event flags at `0x210` after its callback.
- Timer disabled, initial word `0x8000027F`. The preseeded full mask permits the native wait and the subsequent RAW start slice.
- Timer enabled with nonzero pending address and the descriptor preparation helper executed. With its extra-processing selector zero, the actual helper returns to the native start frame, and the subsequent gate and RAW programming match the earlier enabled-timer case.
- Timer enabled with the extra-processing selector set to one. The entire preparation helper, including all reviewed setup calls, executes and returns before the wait. It configures four processing blocks with the supplied dimensions and rectangle, then the native wait and RAW command slice execute.
- Two connected driver-start cases use enabled descriptor preparation and run the intermediate component helper with and without pending work. In both, SAF is supplied uninitialized with a null callback. All calls from driver entry through the RAW start and return execute in sequence.

The test guards reject every physical register read. These cases therefore demonstrate how software event state admits the reviewed start path. A successful wait alone leaves the completion state and identity of any earlier physical transfer unresolved.

- Four additional connected cases supply initialized SAF, with both pending addresses empty or only the second populated. Each state is checked with a null callback and again after the actual native registration tail installs the real driver callback. Empty work with the callback publishes driver bit `0x40` and kernel event `0x240`; pending second-channel work programs the channel without that aggregate notification. [Initialized SAF details](750d-saf-start.md).

- Two more connected cases supply first-only and both-pending SAF work. The original command-table values are imported from the initialized-data segment identified by native loader preparation. Both SAF channel paths execute before RAW programming. [Table provenance](750d-saf-start.md#native-loader-descriptor-establishes-the-command-table-source).

## Execution boundaries

In the fifth and sixth cases the descriptor helper at source `0xFE8B7DDC` executes through its real import, configuration writers and return. It receives `descriptor + 8`, stores the input selector at offset 20 in its own global state, and selects an internal configuration value using that state's offset 40. Another supplied input field selects the write of `0x111` to `0xD001A014`, through the actual register writer and shadow update. The full helper restores its stack before returning to `0xFE750E2E`.

The sixth case supplies selector 1, dimensions 2,048 by 1,080 and an origin of zero. The helper retains four additional supplied words in global memory, packs dimensions as `0x07FF0437` and rectangle bounds as `0x043707FF`, and invokes the native configuration routines for blocks based at `0xD0048000`, `0xD0048900`, `0xD0048A00` and `0xD0048B00`. Its 39 physical-location stores include the initial processing configuration, four dimension/rectangle groups and the later control commands. Every corresponding shadow write executes normally. The read guard rejects any physical register read, including channel status or address. The enabled processing path reaches its real return under that guard. Hardware effects and any later completion of these processing blocks remain unmodeled.

The descriptor helper remains a cut in the original four cases. Driver preparation between the gate and RAW call, and the SAF start are omitted in the first six cases. The last nineteen execute that interval through real ARM imports and native returns, using the unchanged driver stack. Observation stops at instruction boundaries preserve all CPU and memory state between calls. Each resumption starts at the instruction where execution stopped.

The intermediate component helper is source `0xFE839EAE`, selected by import `0xFE74F1E0`. With an initialized component and a nonzero pending field, it calls `0xFE8EF62E` and `0xFE8EF544`. Native writers store 1 at `0xD000A100`, zero at `0xD000A014` and 4 at `0xD000A00C`, updating their shadows. The component moves its pending word into its current field and clears pending. With no pending work and a null callback it simply returns. In both scenarios the next real call reaches `LV_SAF_PATH_Start` at `0xFE83A61A`. The supplied uninitialized SAF state and null callback cause its native return without additional work. The driver then calls the actual RAW start and receives its normal return at `0xFE750E56`.

This removes the omitted calls before RAW start for the nineteen connected supplied states. Cases nine through twelve execute initialized SAF with supplied first pending address zero. Second pending address/channel/geometry and the optional native callback select the reviewed branches. Cases thirteen and fourteen execute the first SAF data-bearing branch, independently and together with the second branch, using the command table identified by the native loader descriptor. Live state/channel selection remains unverified. Four further cases continue through the three helpers after RAW return, as detailed below. Cases 15 through 18 stop before the processing-commit call at driver instruction `0xFE750E62`; cases 19/20 execute it and stop at `0xFE750E66`. Cases 21 through 25 now execute the remaining tail through the actual driver return, with extra processing disabled. [Complete-return checks](750d-processing-start.md). The timer is directly invoked with supplied enabled state and an event object without waiters. Physical register words have ordinary RAM behavior. This verifies a possible native software path and leaves the camera's active state, real DMA completion and timing unresolved.

## Continuation after the RAW sub-handler returns

Cases 15 through 18 retain the same driver frame after `0xFE750E56` and execute three further helpers through their real returns:

1. ARM import `0xFE74F178` selects the two-channel component at source `0xFE839AC8`, state `0x01AC2268`.
2. Driver helper `0xFE752A5C` copies a 48-byte service template from runtime `0x8000F874` onto its stack. The actual ARM copy at peer runtime `0x140C`, source `0xFE74616C`, executes. The probe observes its arguments, compares the copied bytes before later stack reuse, and checks frame restoration. This is a service-template copy, with no pixel buffer involved.
3. Driver helper `0xFE7533CC` returns for supplied inactive state at `0x01AC21B8` and a null callback. Helper `0xFE752A5C` likewise receives inactive state at `0x01AC2144` and null callbacks.

The first component is tested inactive, active with both address fields present, active with only the first address, and active with only the second address. Supplied channel indices are 4/5. With first address `0x5D000000` and second `0x5F000000`, it writes normalized destinations `0x1D000000`/`0x1F000000`, control/start words for both channels, and 1 to `0xD0008120` and `0xD0037218`. It preserves the first address field at offset 28 and clears the second at 32.

When the first address is present and the second is zero, the same native branch programs the second destination as zero and starts both supplied channels. When only the second address is present, the branch emits no register stores and preserves that second address. These deliberately supplied incomplete states characterize the code's branch condition; they do not establish valid camera configurations or a usable recording mode.

The probe checks the exact eight stores in each active-submission case, the two address fields, native template-copy arguments and bytes, unchanged event/component flags, preserved driver stack and incoming interrupt mask. Every physical register read remains rejected. Observation stops before the next driver instruction `0xFE750E62`, which calls processing commit through `0xFE74F40C` to source `0xFE8B678E`. Cases 19/20 now continue through that entire commit helper and return to `0xFE750E66`. Cases 21 through 25 now execute processing start and the final driver helper through the actual return at `0xFE750E88`, for supplied disabled-extra-processing states. [Processing-commit checks](750d-processing-commit.md).

The concrete result is that RAW sub-handler return precedes additional channel commands in these supplied states. It therefore does not by itself mark the end of whole-driver startup or identify a completed image. Real completion, live state selection, cross-core visibility and safe source reuse remain unresolved.

Cases 23 through 25 additionally compare earlier native register programming with publication through the actual RAW parameter import/setter. One/two separate argument packets are made inaccessible after consumption. All three cases execute through the full driver return and verify the final destination and pending clear. [Complete address-handoff results](750d-raw-redirection.md#address-handoff-through-the-complete-native-driver).

```sh
python scripts/probe_750d_start_after_timer.py /private/750d-analysis/record-06.bin
```

Requires the identified 750D 1.1.0 main record and Unicorn 2.1.4. Identity gates run before importing Unicorn. The compatible scalar code runs in the Cortex-A9 model with guarded code, reads and writes, and a 0.5-second limit per slice. Post-RAW stages have a 2,048-instruction limit; other enabled-processing stages use 1,024 and the simpler slices use 320. Native event and RAW calls execute without success stubs. Register pages are passive RAM. Physical DMA, pixels, cache coherence, scheduling and source-buffer reuse timing remain unverified. [Machine-readable evidence](evidence/750d-start-after-timer.json).
