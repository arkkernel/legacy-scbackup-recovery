# Architecture

## Backup structure

```mermaid
flowchart TD
  A["Outer ZIP container"] --> B["Documents.sczip (encrypted)"]
  A --> C["AppSupport.sczip (encrypted)"]
  A --> D["Metadata JSON (encrypted)"]
  B --> E["Recovered documents"]
  C --> F["Recovered support files"]
```

## Official engine

```mermaid
flowchart LR
  A["Authorized backup"] --> B["Archived JavaScript loader"]
  C["Archived WebAssembly engine"] --> B
  B --> D["MEMFS or NODEFS"]
  D --> E["Validated output"]
```

## Large-file streaming pipeline

```mermaid
flowchart LR
  A["Encrypted disk bytes"] --> B["ZipCrypto decryption"]
  B --> C["Raw DEFLATE decompression"]
  C --> D[".partial output"]
  D --> E["Size and CRC validation"]
  E --> F["Final rename"]
```

