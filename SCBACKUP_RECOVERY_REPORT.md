# Recovering a Legacy Secret Calculator Backup

## Scope and evidence policy

This report records an authorized archival-recovery investigation. Names, paths, sizes, hashes,
timestamps, logs, and recovered content have been removed. Proprietary engine assets are described
but are not redistributed. “Confirmed” means reproduced against the studied format; “inferred” is a
best explanation; “unresolved” identifies evidence the investigation could not settle.

## Initial format discovery

The file extension did not identify the container, so the investigation began with signatures and
metadata rather than execution. **Confirmed:** the outer backup was ZIP-shaped and its central
directory listed three expected logical payloads: document storage, application-support storage,
and exported metadata. The two storage payloads used a nested ZIP form. Empty nested storage was a
valid empty ZIP, not missing data.

## Static analysis

The local headers, central directory, flags, methods, sizes, and CRC fields were compared. Outer
entries had the traditional ZIP encryption flag. The archived application included a JavaScript
loader and WebAssembly engine implementing the original extraction behavior. Static strings and API
shape guided a probe but did not justify claims about source-level intent.

**Confirmed:** encryption behavior matched traditional ZipCrypto state updates once the correct raw
interoperability password was used. **Inferred:** the application treated its embedded engine as the
format authority. **Unresolved:** the precise historical implementation decision behind the
incompatible header-check behavior.

## Failed PIN derivation tests

Early tests considered whether a user PIN, transformed PIN, or device-derived value supplied the
ZIP password. Candidate derivations failed full decompression or CRC validation. These negative
results ruled out the tested hypotheses only; they did not prove that no release ever used a PIN
derivation scheme.

## Known-plaintext limitation

Expected nested ZIP signatures provided useful diagnostics, but known plaintext alone could not
establish the password or validate an entire entry. A plausible prefix can occur under an incorrect
state or damaged stream. The acceptance criterion therefore remained complete decompression plus
exact size and CRC-32 agreement.

## Minimized samples

A minimizer copied one encrypted local record and its matching central-directory record byte for
byte, rewrote only structural offsets and counts, and emitted a one-entry archive. This reduced
iteration cost while preserving the encryption header, ciphertext, flags, method, sizes, and CRC.
Only synthetic minimized files belong in this repository; encrypted personal samples remain
sensitive even when reduced.

## Official WebAssembly probe

A controlled Node harness loaded legally archived JavaScript and WebAssembly assets, supplied the
candidate archive through the engine filesystem, captured engine diagnostics, and compared results.
The probe established behavioral compatibility without publishing those assets. Integration tests
remain opt-in because the engine is proprietary and unavailable to continuous integration.

## Standard-tool incompatibility

The platform ZIP utility rejected the studied encrypted entries. The official engine recovered
them, and independent streaming decryption produced the declared uncompressed size and CRC-32.
That is evidence of interoperability trouble, not proof of its generator-side cause. In particular,
this report does not claim to have proven why the malformed or incompatible ZipCrypto check byte
occurred.

## Memory failure and NODEFS workaround

The first official-engine extractor placed the entire backup into MEMFS. That required a large
JavaScript byte array and duplicated data in the virtual filesystem. As archives grew, contiguous
array allocation and memory pressure failed before extraction completed.

Mounting a host directory through NODEFS removed the initial in-memory copy. The engine could read
from disk while retaining its known-compatible ZIP implementation. This solved the memory problem
for files that remained addressable by the archived runtime.

## Signed 32-bit boundary

Testing then exposed a separate limitation near the 2 GiB boundary. The archived engine's file
offset path behaved as signed 32-bit state. NODEFS changed storage placement but could not change
that internal representation. The observation is scoped to the archived runtime; it is not a claim
about modern JavaScript or WebAssembly generally.

## Independent streaming implementation

The large-file path parses central-directory metadata, seeks to each local header, skips variable
header fields, initializes traditional ZipCrypto, consumes the 12-byte encryption header, and
decrypts ciphertext in bounded chunks. Stored bytes pass through directly; DEFLATE bytes go to a raw
streaming decompressor. The implementation intentionally does not accept or reject a password solely
from the legacy header byte because that check was incompatible in the studied archives.

Plaintext is written to a sibling `.partial` file. The file is renamed only after the exact declared
size and CRC-32 match. Failures remove the partial. Nested ZIPs are expanded with traversal and
symbolic-link rejection, again through temporary files. Multi-gigabyte inputs are never loaded as a
single buffer.

## Validation and outcome

For every recovered outer entry, the extractor checked:

1. bounded ciphertext consumption;
2. successful stored/DEFLATE completion;
3. exact uncompressed byte count; and
4. CRC-32 equality with central-directory metadata.

The authorized recovery completed through the appropriate extraction path and passed these checks.
No recovered content, real report, hash, filename inventory, or backup sample is included here.

## Security findings

Traditional ZipCrypto is obsolete and weak. A fixed interoperability password is not a protective
secret, even if applications obscure it. Encrypted archives can still expose metadata and should be
treated as sensitive. Command-line password arguments may leak through history or process listings.
The recovery tooling also treats archive paths as hostile and refuses traversal and symbolic links.

## Edge cases

The workflow accounts for empty nested ZIPs, stored entries, raw-DEFLATE entries, data-descriptor
flags, wrong passwords, CRC mismatches, truncated data, unsafe member names, symbolic links, and
cleanup after failure. ZIP64, unsupported methods, damaged central directories, newer format
variants, and adversarial resource exhaustion may require additional research.

## Closing assessment

The strongest result was not a guessed historical explanation; it was a reproducible validation
chain. The official engine supplied a compatibility reference, NODEFS separated memory limits from
offset limits, and the independent streaming extractor recovered large entries with bounded memory
and complete CRC validation. The remaining historical details are explicitly unresolved.

