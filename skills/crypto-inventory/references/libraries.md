# Library signals

Starting points for finding cryptographic use and judging post-quantum support by ecosystem. Library support changes with each release, so treat a version stated here as a lower bound known when this file was written and read the resolved version from the lockfile. When a library or version is not covered, record `unknown`. Standard names: ML-KEM is FIPS 203, ML-DSA is FIPS 204 and SLH-DSA is FIPS 205. The hybrid TLS 1.3 groups are `X25519MLKEM768`, `SecP256r1MLKEM768` and `SecP384r1MLKEM1024`; the hybrid SSH key exchange is `mlkem768x25519-sha256`.

## Any ecosystem

Configuration often decides the outcome more than the library does. Look for an explicit TLS group or curve list that names only classical groups, a cipher string, protocol list or maximum version that excludes TLS 1.3, SSH `KexAlgorithms`, `HostKeyAlgorithms` and `PubkeyAcceptedAlgorithms` lists, JWT, JOSE and COSE algorithm allowlists (`RS256`, `PS256`, `ES256` and `EdDSA` are all classical), X.509 key generation in scripts and CI (`openssl genrsa`, `openssl ecparam`, `ssh-keygen -t`, `cosign generate-key-pair`, `gpg --gen-key`), and release signing steps in workflows.

A wrapper supports at most what its backend supports. A language binding over OpenSSL, a TLS client built on the platform stack, or a framework that vendors a TLS library is limited by the linked backend version, and a static link or a bundled copy fixes that version at build time. The wrapper's own API can trail the backend, so a backend with ML-KEM does not establish that the binding exposes it; check the binding's version too. Record the backend as its own `libraries` entry with `relation: system` when the checkout does not pin it.

The hybrid TLS groups exist only in TLS 1.3. A stack capped at TLS 1.2, or configured with a protocol list that omits 1.3, cannot negotiate one whatever its group list says, and the cap is the `needs-config` setting to name. A TLS 1.2 minimum leaves 1.3 available and changes nothing here.

A library version does not fix the default on its own. Measured builds of one library at one version have offered different groups because of a Cargo feature, the Go language level of the main module, a linker setting, a distribution's system-wide policy or a bundled copy of the TLS library. Read the build files, container base images and packaging in the checkout for these before recording `on_by_default: yes`, and record `unknown` when the deciding setting is outside the checkout. One host can also carry several TLS stacks: a tool built on libcurl uses the backend that libcurl was built with (OpenSSL, GnuTLS, NSS, Mbed TLS or the platform stack), which can differ from the system OpenSSL and from the stack of the language runtime beside it.

Pre-standard names: `X25519Kyber768Draft00` (TLS group 25497), `Kyber512`, `Kyber768`, `Kyber1024`, `Dilithium2`, `Dilithium3`, `Dilithium5` and `SPHINCS+` parameter sets are drafts. A hit on one of these is a `pre_standard` use, never `in-use`.

## Infrastructure

Configuration checked into the repository often decides what a deployment offers. Record each as a `configuration` use at the file and line, with `control: project` when the file in the checkout is what gets deployed.

- nginx: `ssl_protocols`, `ssl_ecdh_curve`, `ssl_ciphers`, and the `ssl-protocols` and `ssl-ecdh-curve` keys of an ingress-nginx ConfigMap.
- Apache httpd: `SSLProtocol`, `SSLOpenSSLConfCmd Groups` or `Curves`, `SSLCipherSuite`.
- HAProxy: `ssl-default-bind-curves`, `curves` on a `bind` line, `ssl-min-ver`, `ssl-max-ver`.
- Envoy and meshes built on it: `ecdh_curves`, `tls_minimum_protocol_version`, `tls_maximum_protocol_version`.
- Other proxies and servers (Caddy, Traefik, Kubernetes Gateway and Ingress annotations): the curve, group and protocol version keys of their TLS options.
- Infrastructure as code: load balancer and CDN TLS policy names (`ssl_policy`, `minimum_protocol_version`, `min_tls_version`, `security_policy`), and key specifications for managed keys and certificates (`key_spec`, `customer_master_key_spec`, `key_algorithm`, `algorithm` on a private key resource). A named managed policy selects groups on the provider's side, so record the policy name and `pq_path: unknown` unless the checkout documents its contents.
- VPN and tunnels: strongSwan or Libreswan `proposals`, `ike=` and `esp=` lines, OpenVPN `tls-groups` and `tls-version-max`, WireGuard configuration (classical handshake; note whether a pre-shared key is set).
- SSH daemons and clients: `sshd_config` and `ssh_config` files and fragments.
- Containers and images: the base image names the operating system release, the language runtime and often a bundled TLS library, and commands such as `update-crypto-policies --set` change the system-wide policy. Two images with the same OpenSSL version can ship different default group policies.
- Certificates: key type and size in ACME client and issuer configuration (`--key-type`, `privateKey.algorithm`, `key_type`), chain selection (`preferred_chain`, `--preferred-chain`), ACME profile selection, and certificate or SPKI pins in clients. A pin is an agility blocker: record which chain element it names and what has to ship for a rotation.

## Certificate chains

`P-256`, `prime256v1` and `secp256r1` are one curve, as are `P-384` and `secp384r1`. A hit on a curve name can be a CA key, a subscriber key or a key-exchange group, and these are different uses: record a key-exchange group under `key-exchange`, and a certificate key under `certificate` with `chain_role` saying whether the key belongs to a root, an intermediate or the leaf.

Look for chains and issuers in the checkout: PEM certificates and bundles (`*.pem`, `*.crt`, `ca-bundle`, `fullchain`), trust stores and pinned roots shipped with a client, issuer configuration (step-ca `ca.json`, cert-manager `Issuer` and `ClusterIssuer` resources, EJBCA and Boulder profiles, `openssl.cnf` CA sections), and scripts that create a CA (`openssl ecparam -name`, `openssl req -x509`, `step certificate create`, `cfssl gencert -initca`). Read the key algorithm from the configuration or generation command. For a checked-in certificate, the algorithm is in the DER body and is not visible in the PEM text; decode it with `openssl x509 -noout -text` when that tool is present, and record `chain_role: unknown` with the file path when it is not. Test fixtures and example certificates are not uses.

A migration between classical algorithms can have its own deadline, separate from post-quantum readiness. Chrome has announced that it intends to stop trusting CA keys that use ECDSA P-256 in publicly trusted chains ([announcement](https://blog.google/security/keeping-https-connections-safe-in-chrome/)); a P-256 subscriber key alone is outside that rule. When a `root` or `intermediate` use with a P-256 key belongs to a chain served to browsers, or an ACME or issuer configuration selects such a chain, say so in `notes` and in `summary`, name who can select a replacement chain in `control`, and tell the reader to check the current date in the announcement. Every classical CA key is still `quantum_vulnerable: true`, whichever curve it uses.

## Rust

Search for `rustls`, `ring`, `aws-lc-rs`, `aws_lc_rs`, `openssl`, `native-tls`, `boring`, `ed25519-dalek`, `x25519-dalek`, `p256`, `rsa`, `ml-kem`, `ml-dsa`, `slh-dsa`, `pqcrypto`, `oqs`, `rcgen`, `quinn`, `reqwest`, `ureq`, `hyper-rustls` in `Cargo.toml` and `Cargo.lock`. Read enabled features from the manifest; `cargo tree` output is not available without running cargo.

- `ring` has no post-quantum algorithms. A dependency that selects `ring` as its backend (rustls with the `ring` feature, `quinn` or `rcgen` with their ring features) is `none` for that purpose until the backend changes.
- `rustls` provides hybrid key exchange through the `aws-lc-rs` provider. Which 0.23 releases include it, and whether the `prefer-post-quantum` feature is needed to offer it first, changed between releases; older ones needed the separate `rustls-post-quantum` crate. Read the resolved version and the enabled features, including `default-features = false`. A build can include the hybrid group and still rank a classical group first, in which case a peer that accepts both gets the classical one; that is `needs-config`, naming the feature. Record `needs-config` when the resolved version's own source or documentation in the checkout shows support that the features turn off or rank last, `none` while the `ring` provider is selected, and `unknown` otherwise.
- An HTTP client such as `reqwest` or `ureq` takes its TLS provider and features from its own dependency declarations and from Cargo feature unification across the workspace. Read `Cargo.lock` and the feature lists of every crate that depends on `rustls`, not only the top-level manifest.
- `native-tls` uses the platform TLS stack, so support depends on the operating system and is `unknown` from the checkout.
- The `openssl` crate supports what the linked OpenSSL supports; see OpenSSL under C and C++. A `vendored` feature pins the bundled version.
- RustCrypto publishes `ml-kem`, `ml-dsa` and `slh-dsa` crates for direct use of the primitives.

## Go

Search imports for `crypto/tls`, `crypto/rsa`, `crypto/ecdsa`, `crypto/ecdh`, `crypto/ed25519`, `crypto/mlkem`, `crypto/x509`, `golang.org/x/crypto/ssh`, `golang.org/x/crypto/nacl`, `github.com/cloudflare/circl`, `filippo.io/age`, `github.com/golang-jwt/jwt`, `github.com/go-jose/go-jose`. Read the `go` and `toolchain` directives in `go.mod`, and in `go.work` when the repository builds as a workspace, for the standard library version.

- `crypto/mlkem` exists from Go 1.24.
- `crypto/tls` from Go 1.24 offers `X25519MLKEM768` by default when `Config.CurvePreferences` is nil. Later releases add `SecP256r1MLKEM768` and `SecP384r1MLKEM1024`. An explicit `CurvePreferences` list with no hybrid group in it is `needs-config`.
- The toolchain version alone does not establish that default. Go compiles default `GODEBUG` settings into each binary from the `go` line of the main module, so a Go 1.24 or later toolchain building a module whose `go` line is older, or a build outside module mode, produces a client with `tlsmlkem=0`. In workspace mode the `go` line of `go.work` takes that role, so a module at `go 1.22` under a `go.work` at `go 1.24` builds with the hybrid group on. The same settings can be set by a `godebug` block in `go.mod` (in a workspace the `godebug` lines of `go.work` apply and those in `go.mod` are ignored), a `//go:debug` line in the main package, a linker flag in the build files or the `GODEBUG` environment variable in a Dockerfile or service unit. The switches are `tlsmlkem` and `tlssecpmlkem`. Any of these turning the hybrid groups off is `needs-config`; a distribution rebuilding the project with its own settings is outside the checkout.
- Go 1.23 offered the draft `X25519Kyber768Draft00` by default (switch `tlskyber`), and Go 1.24 removed it. The same build conditions apply: the draft group is offered only when the `go` line of the main module, or of `go.work` in a workspace, is 1.23 and no `godebug` block, `//go:debug` line, linker flag or `GODEBUG` setting gives `tlskyber=0`. A module built that way with Go 1.23 that leaves `CurvePreferences` nil is a `pre_standard` use with `pq_path: needs-upgrade`. With an older `go` line or `tlskyber=0` the client offers classical groups, which is a quantum-vulnerable use with `pq_path: needs-upgrade`.
- FIPS mode overrides both defaults. A program that imports `crypto/tls/fipsonly`, or from Go 1.24 is built or run with the FIPS 140-3 module turned on (`GOFIPS140` at build time, `GODEBUG=fips140=on` or `only`), restricts TLS to the FIPS group list of its Go release, and that list is P-256, P-384 and P-521 in Go 1.23 and P-256 and P-384 in Go 1.24.0, with no draft or hybrid group in either. Check for these before recording a draft Kyber or hybrid default. Later releases changed the FIPS list, so record `on_by_default: unknown` for a FIPS build on a later release unless the toolchain source in the checkout shows the list.
- `golang.org/x/crypto/ssh` support for `mlkem768x25519-sha256` depends on the module version; check the resolved version's source if it is present in the module cache, otherwise `unknown`.
- `github.com/cloudflare/circl` has ML-KEM, ML-DSA and SLH-DSA in recent versions.

## C and C++

Search for `#include <openssl/`, `EVP_PKEY_`, `SSL_CTX_set1_groups`, `SSL_CTX_set1_curves`, `SSL_CTX_set_cipher_list`, `CURLOPT_SSL_EC_CURVES`, `curl --curves`, `wolfSSL_`, `mbedtls_`, `gnutls_`, `botan`, `oqs/`, `OQS_`, `crypto_box`, `crypto_sign` (libsodium), and the build files that select a TLS library and its version.

- OpenSSL 3.5 and later include ML-KEM, ML-DSA and SLH-DSA and offer `X25519MLKEM768` in the default TLS group list. Earlier 3.x releases need the separate `oqs-provider`. A groups call that names only classical groups is `needs-config`. Distributions can override the default group list through the system OpenSSL configuration or a system-wide cryptographic policy, so the same OpenSSL version has shipped with and without the hybrid group offered.
- `libcurl` uses the TLS backend chosen when it was built. The backend and its default group list have `control: platform` for a project that calls libcurl, or a language binding over it, unless the checkout builds or pins libcurl itself. A group list the project sets through `CURLOPT_SSL_EC_CURVES` or the `--curves` command-line flag is a `configuration` use with `control: project`, since the project can change the list or remove it to restore the backend default. Whether a hybrid group can be named there still depends on the backend.
- On microcontroller boards a network coprocessor's firmware can perform TLS on behalf of the application (for example a Wi-Fi module driven over SPI). The application's library version then says nothing about the handshake; record the module as the provider with `control: platform`.
- BoringSSL, AWS-LC, wolfSSL and Botan have ML-KEM and, in recent versions, ML-DSA; wolfSSL support is selected by build options.
- libsodium and Mbed TLS: record `unknown` unless the checkout's copy shows a post-quantum API.
- `liboqs` carries many algorithms including pre-standard ones; record the exact algorithm name used.

## Java and JVM

Search for `java.security`, `javax.crypto`, `KeyPairGenerator.getInstance`, `Signature.getInstance`, `KeyAgreement.getInstance`, `KEM.getInstance`, `SSLContext`, `org.bouncycastle`, `org.conscrypt`, `com.nimbusds.jose`, `io.jsonwebtoken`. Read the Java release from the build file.

- JDK 24 and later include ML-KEM and ML-DSA in the standard providers. Hybrid TLS key exchange in JSSE depends on the JDK release; record `unknown` unless the checkout establishes it.
- JDK distributions differ at the same update level: vendors backport algorithms and ship different provider lists, so one vendor's Java 17 build can generate an ML-DSA key where another's cannot. Record the vendor and build when a Dockerfile, toolchain file or CI configuration names it, and `unknown` when only the Java release number is known.
- `getInstance` with no provider argument resolves through the installed provider list at run time, and some libraries route one algorithm through different backends depending on which signer or factory the caller constructs. Name the provider the call site selects when it selects one, and otherwise record the JCA lookup with `control: platform`.
- Bouncy Castle has ML-KEM, ML-DSA and SLH-DSA in its provider and hybrid groups in `bctls` in recent versions.

## Python

Search for `import ssl`, `cryptography.hazmat`, `Crypto.` (PyCryptodome), `nacl`, `jwt`, `jose`, `paramiko`, `OpenSSL`, `hashlib`, `hmac`, `secrets`.

- `ssl` and `cryptography` use OpenSSL, so TLS support follows the linked OpenSSL version. A `cryptography` wheel bundles its own copy, separate from the one the interpreter's `ssl` module links, while a source or distribution build uses the system's. HTTPS through `ssl`, `urllib`, `requests` or `httpx` follows the interpreter's copy, and upgrading the `cryptography` package does not change it.
- `pycurl` follows libcurl's backend; see C and C++.
- PyNaCl exposes classical libsodium primitives only.
- `paramiko`: check the resolved version's key exchange list, otherwise `unknown`.

## JavaScript and TypeScript

Search for `node:crypto`, `require('crypto')`, `crypto.subtle`, `tls.`, `https.`, `jsonwebtoken`, `jose`, `node-forge`, `tweetnacl`, `@noble/`, `libsodium-wrappers`, `ssh2`.

- Node.js TLS follows the OpenSSL version bundled with the Node.js release named in `engines`, `.nvmrc` or the container image. Upstream binaries and the official images bundle their own OpenSSL, while a distribution's Node.js package can link the system library, so the image or install method decides which copy an update has to reach.
- A package that decodes a token, certificate or key is not a verifier. `jwt-decode` and similar parsers read a JWT without checking its signature; record the package that performs the verification. `node:crypto` key generation and signing for ML-KEM and ML-DSA arrived in later Node.js releases than the OpenSSL upgrade did, so record `unknown` for those unless the checkout establishes the runtime version and its API.
- Web Crypto support for ML-KEM and ML-DSA depends on the runtime and its flags; record `unknown` unless the checkout pins a runtime that documents it.
- `node-forge` and `tweetnacl` are classical only. `@noble/post-quantum` implements ML-KEM, ML-DSA and SLH-DSA.

## .NET

Search for `System.Security.Cryptography`, `RSA.Create`, `ECDsa.Create`, `ECDiffieHellman`, `MLKem`, `MLDsa`, `SlhDsa`, `SslStream`, `BouncyCastle.Cryptography`.

- .NET 10 adds `MLKem`, `MLDsa` and `SlhDsa` types whose availability depends on the operating system's cryptographic backend.
- `SslStream` and Kestrel use the operating system's TLS stack: the loaded OpenSSL on Linux and the Windows TLS provider on Windows, where an administrator may have to enable the hybrid groups. Record TLS key exchange with `control: platform`.
- The publish mode in the project file decides who delivers a runtime fix. A framework-dependent application picks up an installed runtime update on restart, and a self-contained one (`SelfContained`, `PublishSingleFile`, `PublishAot`) needs a new release from the project. Assemblies with cryptographic names can be type-forwarding shims; do not record them as implementations.

## Ruby, PHP and others

Ruby's `openssl` extension, PHP's `openssl` extension and most other language bindings follow the linked OpenSSL version. `rbnacl` and PHP's `sodium` extension expose classical libsodium primitives. PHP's curl extension and HTTP clients that use it follow libcurl's backend, which is a separate interface from PHP's `openssl` extension, and a Perl client's `Net::SSLeay` can link a different library from the host's OpenSSL. Record the binding and the backend separately.

## SSH and other protocols

OpenSSH 8.9 added the hybrid `sntrup761x25519-sha512@openssh.com` key exchange to the default list below the ECDH methods, and 9.0 made it the first preference. Release 9.9 added `mlkem768x25519-sha256` to the default list and the unsuffixed name `sntrup761x25519-sha512`, and 10.0 made `mlkem768x25519-sha256` the first preference. SSH selects the first method in the client's list that the server also supports, so the ranking matters on the client side: a client on 8.9 with the default list ranks a classical method first, which is `needs-config`, and one on 9.0 or later with the default list is `in-use`. For a server, record the hybrid as `in-use` when its list enables it, whatever its position, and say in `evidence` that the client's order decides the method negotiated. A pinned `KexAlgorithms` list written for an older release can therefore omit all of them. SSH host and user keys are classical in those releases. WireGuard's handshake is classical with an optional pre-shared key. `age` has a hybrid recipient type in recent versions. Record the protocol, the implementation and its version.

## Signing and supply chain

Record how the project signs what it ships: release tags and commits (GPG or SSH keys), artifacts (Sigstore, minisign, GPG), packages (registry signatures and attestations), containers and firmware images. Derive the algorithm from the signing command and the verifier's configuration: most release signing uses RSA, ECDSA or Ed25519, while some firmware signers support ML-DSA, LMS or XMSS. Record `data_lifetime`, `key_lifetime` and whether the verifying side has an agility blocker such as a pinned key type.

A client that ships the key it verifies with, such as a package manager carrying a registry's public key or an updater with a compiled-in release key, has `control: counterparty`: the signer and every installed client have to change together, and upgrading the runtime underneath leaves the key in place. Note whether the format can carry two signatures at once, which lets a publisher add a post-quantum signature while older clients keep checking the classical one.
