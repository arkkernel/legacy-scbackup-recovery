# Threat model

The intended operator has authorization and works locally. The principal assets are sensitive
backup contents, metadata, names, credentials embedded in recovered documents, and the original
archive. Threats include accidental commits, cloud synchronization, permissive output modes,
shell-history exposure, malicious paths, symbolic links, corrupted input, and residual partials.

Encrypted personal samples are still sensitive: legacy ZipCrypto is weak, filenames and metadata
may leak, and future techniques may improve recovery. Keep originals and outputs outside the
repository. Tests must generate disposable content in temporary directories, use synthetic names
and passwords, and clean up automatically.

