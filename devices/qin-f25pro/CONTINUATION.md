# Qin continuation: offline results, 23 December 2026

This extends the original v2.0.7–v2.0.9 packages. No phone was connected,
firmware executed or flashed. Native XNU boot and cellular operation remain
unverified. The original archives and original test sources are preserved.

## Implementation

- The v4 host layout keeps an optional payload beyond both the serialized
  kernel copy and declared runtime/BSS extent. Previously a shorter serialized
  image could put the payload inside that declared extent. Regression fixtures
  cover this case and preservation of all 1536 cmdline bytes. The packer still
  refuses signed/trailed input and only assembles unsigned layouts in memory.
- The saved-FDT parser now bounds total bytes, nodes, depth, reservations and
  properties; validates single-cell metadata; recognizes unitless memory nodes;
  and reports memory status and reserved-memory translation constraints.
- `host/lk_memory.py` checks explicitly supplied intervals for all protected
  boot components, candidates, RAM banks and reservations. It rejects missing
  roles, unknown/dynamic reservations, translated/nested reservation trees,
  disabled RAM and candidate collisions. It never chooses a physical address.
  Successful interval arithmetic still returns HOLD and no boot authorization.
- `host/run_tests.py` runs originals plus new regressions. It explicitly skips
  the seven legacy-LZ4 codec cases if the native library cannot be loaded, so
  missing-library exceptions cannot masquerade as successful rejection tests.

These are host implementations. There is no new native LK reporter, allocator,
UART driver, verified diagnostic output path or XNU entry path. The root loader
remains Infinix-specific. A compiler/toolchain for the native target was not
available on this host; no installation was performed.

## Reproduced factory evidence

Detailed local results are retained in the enclosing workspace under
`rea-output/continuation-2026-12-23/`; proprietary inputs remain in ignored
`firmware/qin/`. Nothing from those binaries is embedded in the target.

| Check | Result | Limit |
| --- | --- | --- |
| Factory boot/vendor_boot/DTBO parsing | v4; boot gzip; vendor_boot table and DT parsed | Structure, not bootloader acceptance |
| AVB functional verification | Embedded-key signatures, chain-key comparisons and selected hashes match | No device trust, rollback, GKI signature or new hashtree verification |
| Raw boot kernel | 46,844,260 serialized bytes; 44,630,016 declared extent; 63,388 recognized unwind-shaped records | Narrow recognizer; no CFI instruction proof |
| Sparse super identity | `dced13854dfdaf7ba0ad7386fef0b7326009a86c25eff0462ad229a0d20293eb` | Baseline byte identity, not hardware trust |
| LP metadata | Primary geometry/header/table checksums and duplicate geometry match | Not a full filesystem/backup-slot validation |
| Selected vendor files | 55/55 match original byte lengths and SHA-256 | Selected files only |
| Stock CCCI selected port table | 7/7 TX/RX mappings reproduced from relocations | No runtime table selection or transport execution |

Full `super.img` extraction initially exhausted free disk space. Only the newly
created incomplete output was removed. The complete archive was then streamed
with its sparse-image SHA-256 checked, retaining only vendor_a as a local
488,214,528-byte ext4 file. Selected files were read without mounting it.

## Radio ABI research

The selected stock library is
`vendor.mediatek.hardware.mtkradioex@3.0.so`, SHA-256
`46e5e1ff05f5ca612da20ca876a7f397d814a69b12ee578168617a9362469b1f`.
Exported C++ symbol spellings corroborate these parameter *types*:

| Method | Observed exported parameter types |
| --- | --- |
| setImsEnable | int, bool |
| setImsCfgFeatureValue | five ints |
| setCallIndication | five ints |
| hangupAll | int |
| imsRegistrationInfo | RadioIndicationType, two ints |
| audioIndication | RadioIndicationType, two ints |
| callInfoIndication | RadioIndicationType, const hidl_vec<hidl_string>& |
| incomingCallIndication | RadioIndicationType, const IncomingCallNotification& |
| imsRegStatusReport | RadioIndicationType, const ImsRegStatusInfo& |

These are static symbol observations, not decoded Parcel payloads or recovered
struct layouts. Matching names do not prove semantics, callback initialization,
complete request handling or XNU compatibility. Both MTK and IMS callback
interfaces export similarly named methods; their transaction spaces must stay
separate. The saved 24-transaction instruction-recognition result remains prior
evidence; it was not independently rerun here because LLVM is unavailable.

Five FuriLabs source blobs were retrieved by exact Git blob identity from the
v2.0.8 manifest and independently rehashed before inspection. The observed
string-vector and scalar callback types agree with the selected source paths.
The previously reported six-entry call-info check followed by a seventh-entry
read is still present in that exact source. This is source inspection, not a
demonstrated Qin runtime bug. No GPL/LGPL implementation was copied into the
loader. Source hashes and exact API retrieval URLs are recorded locally.

## Tests and outstanding gates

`python host/run_tests.py`: **70 tests, 63 passed, 7 skipped**, no failures.
The seven skips are legacy-LZ4 codec coverage, not verified passes. Direct
original v4 packing tests still report a missing-library error if run without
liblz4; the original archive's tests have not been weakened or rewritten.
The v2.0.8 call model passed 13/13 and the super reader/audit suite passed 3/3.
These are host tests with synthetic fixtures and static checks.

REA's current Windows Ghidra bridge advertises native PE x86/x64 targets and
raw 6502, not this ARM/AArch64 ELF route. The retained session inventory records
that boundary. No ARM decompilation result is claimed and no provider installed.

Remaining prerequisites are the exact handset/build identity, authenticated
same-boot LK RAM and full protected reservations, native bounded capture and
safe handoff integration, and hardware validation of that integration. A
saved-FDT Boolean or successful interval check cannot establish completeness.

No exact iOS 16.5 build 20F66 CommCenter/kernelcache/dyld-cache input is present.
Apple-facing user-client selectors, request/response sizes, async completion,
baseband personality, voice indications and audio contract remain unresolved.
The HIDL observations cannot substitute for that contract or the raw MTK modem
and speech ABI. Cellular registration, data, SMS, VoLTE, calls and two-way audio
must be demonstrated separately on hardware after implementation.
