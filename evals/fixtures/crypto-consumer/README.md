# Release fetcher

The fetcher downloads a release archive over HTTPS with the standard
library's default TLS settings, then compares the archive's SHA-256 digest
with the published value. Its only cryptography is the standard library's TLS
and SHA-256 calls.
