# First real frame: current readiness and smallest useful experiment

Reviewed December 5, 2026. Target: Canon EOS 750D firmware 1.1.0. No sensor frame has been acquired. Camera and SD testing remain outside the owner's current PC-only authorization.

## What is usable now

For broader PC execution, see the [QEMU system-emulation review](750d-qemu-system.md).
The existing 750D machine model needs startup data absent from our update records;
its availability does not establish a complete firmware boot or a sensor model.
The explicit [movie-peer experiment](750d-qemu-movie-ingress.md) now clears the
native resource-ready dependency and reaches a later SD input-pin check. It
provides no sensor image or full-boot evidence. A further [owned SD input](750d-qemu-sd-pin.md)
passes its original pin-check function while later startup work remains incomplete.
The separate [fixture-based application entry](750d-qemu-entry.md) now reaches
the native initial-task handoff after verified startup relocation, kernel dispatch
and early service setup;
the missing reset assets and real RAW acceptance requirements remain open.

The project has readable identified target code, an ARM build environment, bounded execution of relevant Canon paths, and reusable copy/queue/file-writing code tested with synthetic images. Native experiments identify conditional RAW preparation addresses and geometry, parameter submission, event routes and callback behavior. These are software findings under explicit supplied state; they do not provide a verified camera source.

The first-frame adapter must still return UNVERIFIED. The current C capture API explicitly rejects the Canon 750D source without invoking its callbacks. No result here authorizes enabling it.

## What still prevents one real frame

| Required fact | Current evidence | What remains |
| --- | --- | --- |
| Which memory contains the intended image | Conditional preparation address and native parameter routing | Actual active source and address interpretation in the tested camera mode |
| How to interpret its bytes | Original-property dimensions and scalar descriptor arithmetic | Runtime geometry, row stride, packing and a real image check |
| When the write is complete | Canon IRQ/callback/event paths | A qualified transfer completion tied to that exact source |
| How long the image stays readable | Native pool/ring rotation and next-start order | A stable copy interval or verified ownership mechanism |
| Whether the CPU sees current data | Native copy/cache operands | Actual primary memory attributes and visibility |
| How to export the bytes | Tested PC file pipeline and Canon dump-request reference | Camera-side file integration and a verified bounded source read |

Successful notification alone is insufficient: existing native controls can set RAW/aggregate flags with no image transfer. Ring rotation alone is insufficient: the advance function ignores slot bookkeeping words. Event 5's hardware timing slot also depends on preceding registrations. These are concrete reasons the camera source is still disabled, not extra requirements added for video quality.

The [primary-pool replay](750d-primary-pool.md) now also shows that primary selection can fail while the separate secondary ring advances in the supplied EVF branch. A secondary pointer or matching event count cannot substitute for the actual primary source/address and its completion history.

## Smallest useful route

The first acceptance target is one inspectable sensor image with its dimensions, stride and packing recorded. A continuous MLV movie, high resolution, high frame rate and sustained card speed are subsequent goals.

Before copying pixels, a minimal diagnostic needs to correlate the active configuration, address submitted to RAW, relevant completion/status observation, and the next reuse/start. It must retain the identity of each submitted request. Hardware observations would test relationships that passive-register PC fixtures cannot establish. Its source reads and memory/cache assumptions must be reviewed before use; being a diagnostic does not make arbitrary hardware reads safe.

Only after a usable source interval is established should a one-shot path copy a bounded image and export bytes plus metadata for independent inspection. A raw payload with metadata can satisfy this first-image investigation; video packaging is not the initial blocker. Canon's existing `lv_raw_dump` is an address/size reference, not an already validated shortcut: current tests stop before its file helper and show that disabled or zero-source conditions can still prepare requests.

The separately checked [cached-buffer dump path](750d-cached-dump.md) does not provide a qualified freeze/completion operation either. In particular, its 16-bit request exceeds the associated setup allocation request, while the matching 14-bit count still lacks an image producer/completion association.

PC tests can validate instructions, argument propagation, software synchronization and file handling against supplied inputs. They cannot establish that this owner's sensor wrote a real image, or measure its actual completion/reuse interval. Further software-only checks must be reported as preparation; they cannot close the real-frame acceptance condition. The next required external evidence is a bounded, separately authorized observation on actual 750D hardware (or equivalent trustworthy hardware traces), followed by inspection of an exported image. The current PC-only constraint remains in force.

This note is a readiness decision, not a camera test package or an installation procedure. No camera module is claimed ready. The next research should resolve completion/address ownership or prepare the concrete observations needed to resolve it; expanding unrelated firmware coverage does not by itself advance the first-image acceptance condition. An ETA cannot be inferred from probe counts or code volume.

The [primary event journal](750d-event-trace.md) now has primary task controls, a source menu, stopped-file export, a fully linked research core and PC tests through the actual patched hook and file flow. No loader or installation package was built. Camera execution, physical completion observation and the frame-ownership acceptance conditions remain open.

Its version-3 source now records context/publication identity and guarded context switching/mode fields alongside the distinct global parameter flag. This makes the software selection conditions observable in a future diagnostic, with rejected context reads marked unavailable. The arithmetic pointer filter and link checks are not a completed hardware review, MPU validation or authorization to run it on the camera.

The [non-QEMU diagnostic core](750d-native-diagnostic-review.md) now builds separately from freshly compiled objects and passes firmware-data preflight plus PC callback tests. A loader/install package, boot handoff, complete startup and live observation remain outstanding; this does not close real-frame readiness.
