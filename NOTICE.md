# Native Usenet engine provenance

NuvioTV's native engine adapts the shared progressive article/flight model,
NZB planning, lazy archive strategy, RAR volume naming and real NNTP benchmark
harness from [AltMount](https://github.com/kipsilabs/altmount), commit
`3fd79fad97772d193b6916e316753b9a267c6520` (MIT, Javier Blanco).
The original license is in `licenses/AltMount-MIT.txt` and is packaged in the APK.

Dependencies and adaptations:

| Source | Version | Use / local changes |
| --- | --- | --- |
| javi11/nntppool | v4.23.0, MIT | Vendored pipelined NNTP pool. Commit buffered replies before writing decoded bytes; suppress callbacks for abandoned attempts; decode straight into the memory of a writer that offers it; join the reader before reusing a connection's slab. Regression test included. |
| javi11/nzbparser | v0.5.5, MIT | Subject parsing; XML handling adapted to decode one NZB file at a time and preserve addon file indices. |
| javi11/rardecode | v2.2.4, BSD | RAR4/RAR5 header fields, stored-data extent mapping, header/file encryption records and the RAR4/RAR5 AES key schedules adapted from archive15.go, archive50.go and archive_info.go. No decompression code is included in the engine. |
| mnightingale/rapidyenc | 7aafef1eaf1c, MIT | Chunked yEnc wrapper. Android link targets added; upstream desktop archives retained for host tests. |
| animetosho/rapidyenc | 480bd7b5896f8b3edecc721d23f1384d767ffe2f, public domain / CC0 | Native SIMD kernels compiled from source for every APK ABI. CRC component disabled; Go CRC32 validates articles. |
| google/boringssl | 0.20261208.0 (`c7106ddc0d6b65b3bfbc82513f521ab7f53dbe94`), Apache-2.0 | AES, GHASH, ChaCha20 and Poly1305 assembly for 32-bit ARM (`internal/nativetls`), unmodified but for file names; its Poly1305 driver as C. Only the armeabi-v7a binary contains it. |
| dlclark/regexp2 | v2.7.2, MIT | ECMAScript addon file selectors, with bounded matching time, backtracking stack and retained filename buffers. |
| javi11/sevenzip | ca961b7f1239 (fork of bodgit/sevenzip), BSD | 7z directory parsing only, including LZMA-compressed and AES-encrypted headers. Entry payloads are mapped and AES-decrypted by the engine, never extracted through the library. Linked dependencies: andybalholm/brotli (MIT), bodgit/plumbing and bodgit/windows (BSD), hashicorp/golang-lru (MPL-2.0), klauspost/compress (BSD), pierrec/lz4 (BSD), spf13/afero (Apache-2.0), ulikunitz/xz (BSD), go4.org (Apache-2.0). |

PAR2 repair (`internal/engine/gf16.go`, `par2_set.go`, `par2_repair.go`,
`repair.go`, `repair_manager.go`) is a Go port of the PAR2 repair in
[AIOStreams' engine](https://github.com/AIOStreams/engine), commit
`f0906efd3a542dd7721d9e69c2d1d72e20f0c27b` (crates `gf16`, `usenet/src/par2`,
`usenet-engine/src/repair` and `engine/src/serve/usenet/repairs.rs`), licensed
under the GNU Affero General Public License version 3. Those files remain under
the AGPL-3.0; GPL-3.0 section 13 permits combining them with this GPL-3.0
engine, and the combination carries the AGPL's terms for those parts. Local
changes: a portable table kernel, and on ARM a NEON one written for this engine
(`internal/gf16neon`), replace the SIMD kernels; holes whose place in
their file isn't known yet are planned for from their posted size and placed by
the first pass, which runs again if one turns out to lie in a slice it already
folded; rebuilt articles are kept in their own folder beside the NZB cache and
served through the session's article client; where a release's articles are
cut evenly and its slices are wider than what was lost, a narrow read first
reads only the places within the slices that the lost articles hold, then the
rest of each lost slice, falling back to reading every byte when an article
isn't where the even cut puts it or a rebuilt slice fails its checksum; the
narrow read reads only each recovery block's window, hopping between packet
headers, checks its solution against spare recovery rows in place of reading
large lost slices whole for their MD5, and leaves the census of every article
to repairs that read everything. A file whose first articles are lost is
placed from the first article read after them, and recovery progress is
counted in bytes.

Matroska hole rewriting and container protection (`internal/engine/ebml_fill.go`,
`container_damage.go`) are a Go port of `usenet/src/ebml`, `usenet/src/container.rs`
and the critical-range rule of `usenet/src/holes.rs` from the same commit, under
the same terms. Local changes: held bytes are kept as copies rather than counted
zeros; the damage limits stay this engine's own (the user's article counts) in
place of AIOStreams' fixed byte and share limits; a file whose head is unread or
of an unknown format keeps only its first bytes, as well as its first article,
from zeros.

AltMount's stored archive fixtures and NNTP test server are included under its
MIT license. `third_party` retains upstream source notices. `licenses` is an APK
assets source directory; Android packages these notices with the engine.

NuvioTV base checkout: `23d1fe478e380860dae3eb41c8770533361a0cc5`.

## Repository extraction

This repository was extracted from `native/usenet` in
[haaihond/NuvioTV](https://github.com/haaihond/NuvioTV), branch `full-nntp`,
at commit `f222d044f69967764804236a65c6ec7d877b377d`. The source snapshot
was verified byte-for-byte before the standalone repository adjustments.

The filtered history retains engine changes, the project license, the native
asset download tests, and the engine CI/publishing workflows. Original authors
and commit messages are retained; commit IDs change and original commit
signatures cannot survive the extraction. Original pull request discussions
remain in NuvioTV. The NuvioTV Android application is not included.

The inherited project license is included in `LICENSE` (GNU GPL version 3).
Upstream components retain their own licenses and notices as listed above.
