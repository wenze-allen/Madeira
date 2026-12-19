# Madeira's DXMT patches

Changes to DXMT (the `dxmt` submodule) that live in this repository until
they are in DXMT's own repository. `apply.sh` applies them, in file-name
order, to the `dxmt` working tree before `build/dxmt-ios/build.sh` (the unix
side and the native Direct3D 9 frontend in `libdxmt_combined.a`),
`build/wine-i386/build.sh` (the 32-bit DLLs, whole farm or `dxmt` alone) and
the ARM64EC PE build (`app/Madeira/arm64ec-windows/d3d9.dll`) build DXMT; it
skips a patch that is already applied, and `apply.sh --revert` takes them out.
The `dxmt` submodule pin does not change. (The mechanism is upstream's, from
9bb81d3.)

| Patch | What it fixes |
|---|---|
| `0001-airconv-tessellation-atomic.patch` | `get_next_index` in `src/airconv/shaders/air_tessellation.metal` called the compiler-internal `__metal_atomic_fetch_add_explicit` builtin, which the Metal compiler of the Xcode 27.3 beta (the 21e6697 Mac build) rejected, so `build/dxmt-ios/build.sh` could not make `air_tessellation.h`. It now uses the Metal standard library's `atomic_fetch_add_explicit` on a `threadgroup atomic_int`, relaxed order; a threadgroup atomic's scope is the threadgroup, as before. |
| `0002-d3d9-index-range-per-draw.patch` | A 32-bit Direct3D 9 indexed draw copies only the index bytes it reads, instead of the whole index buffer before every draw after a lock (Call of Duty: Black Ops drew at 2 to 20 FPS). `env.MADEIRA_D3D9_INDEX_RANGE = 0` goes back to the whole copy. Checked by `tests/host/check-d3d9-index-range.py`. |

A patch must apply on the current `dxmt` pin. When the pin moves, rebase the
patches onto it (or drop a patch the new pin already covers).

## Additional December fixes

- `0003-resource-initializer-uaf-and-ref-guard.patch` keeps the initializer alive through completion and guards reference counts.
- `0004-d3d11-getdata-bounded-park.patch` bounds GetData polling and parks the thread after repeated misses.
- `0005-dynamic-linear-texture-pitch-and-sync.patch` uses the mapped row pitch and synchronizes dynamic texture reads.
- `0006-dxmt-clear-discard-store-x64.patch` keeps cleared attachments for x64 clients.
- `0007-dxmt-occlusion-no-flush-and-bc-stream-quiet.patch` avoids unnecessary occlusion query flushes and reduces BC upload logging.

The earlier behavior is available with `env.DXMT_CLEAR_DISCARD_STORE = 0` and
`env.MADEIRA_D3D11_OCCLUSION_NO_FLUSH = 0`. The corresponding checks are
tests/host/check-dxmt-clear-discard-store-x64.py and tests/host/check-dxmt-occlusion-no-flush.py.
