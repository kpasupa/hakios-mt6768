# Qin F25 Pro — offline bring-up target

Status: research only. This target does not build or boot XNU. The existing root
loader and flashing scripts are specific to the Infinix X6826B and must not be
used on Qin. No Qin RAM, MMIO, IRQ or DMA address is selected here.

`host/bootlab.py` derives from the MIT-licensed v2.0.7 next-gates experiment,
with its original license and tests. Qin changes keep the payload outside both
the serialized copy and the kernel's declared runtime/BSS extent. It builds v4 layouts only in memory and
rejects signed or trailed inputs; its CLI reads images without writing them.
`boot_audit.py` and `memory_guard.py` are the v2.0.9 host diagnostics; their
interval check is not an LK allocator or authorization to boot. The upstream
research archives and their original tests remain in the enclosing workspace.

Factory archive candidate, not a handset dump: boot SHA256
`36eb01c8858e14b307caf6582b2d7815d39658210deb360716aec206188d64e9`,
vendor_boot `7bf2aa3af930bf8c433a59e3ea69d9978bbfbc322ce2170368b9824b4d042a24`,
dtbo `a963d372bc9a0915acfd1038df03240ab879c1603e51ebdafe99f2638555f0fc`.
Boot v4 uses gzip and carries a boot signature and AVB trailer. Internal AVB
hash checks matched these files; device trust, rollback and GKI signature were
not established. The factory image is not proof of a particular phone identity.

`host/lk_memory.py` now reports a bounded saved FDT and checks an explicit JSON
placement plan. It requires loader, stack, chain source/destination, payload,
ramdisk, DTB, framebuffer, firmware, modem and secure intervals; rejects
unresolved dynamic reserves, translated/nested reservations, disabled RAM and
overlapping candidates; and always returns HOLD. It never selects addresses.
All plan addresses must be integers; every protected role must contain at least
one `[base, size]` interval. Candidates contain `name`, `base` and `size`.
The conservative checker refuses plans with unknown or absent components.

Run `python lk_memory.py saved-fdt` for a diagnostic or append
`--plan reviewed-plan.json` to check explicitly supplied placements.

A real target still needs a native LK FDT reporter and a fail-closed loader using the live
map and all boot component reservations before any payload placement. Static
FDTs and the host guard cannot establish those conditions. Cellular requires a
Qin-specific transport, verified radio and speech contracts and the exact iOS
20F66 CommCenter ABI. Stock HIDL observations are not the raw modem ABI; the
Apple interface and hardware behavior remain unknown. Never flash these labs.

Host tests: from `host`, run `python run_tests.py`. To run the originals directly,
use `python -m unittest -v` and
`python -m unittest discover -s tests -v`. Legacy LZ4 cases require liblz4.
The original research packages remain unchanged outside this Git checkout.
New parser and placement changes are tested separately from those originals.

See [the continuation report](CONTINUATION.md) for reproduced factory and radio
evidence, test limitations and remaining hardware/Apple ABI gates.
