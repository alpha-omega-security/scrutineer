module scrutineer

go 1.27.0

toolchain go1.27.5

require (
	filippo.io/age v1.4.0
	github.com/alpha-omega-security/harness v0.1.23
	github.com/ecosyste-ms/ecosystems-go v0.5.1
	github.com/git-pkgs/clone v0.8.0
	github.com/git-pkgs/clone/gogit v0.1.2
	github.com/git-pkgs/cwe v0.1.1
	github.com/git-pkgs/enrichment v0.7.5
	github.com/git-pkgs/magic v0.6.0
	github.com/git-pkgs/pom v0.1.9
	github.com/git-pkgs/purl v0.3.0
	github.com/git-pkgs/sarif v0.2.0
	github.com/git-pkgs/sbom v0.2.0
	github.com/git-pkgs/skills v0.2.2
	github.com/git-pkgs/vulns v0.3.0
	github.com/glebarez/sqlite v1.11.0
	github.com/google/uuid v1.6.0
	github.com/jackc/pgx/v5 v5.13.0
	github.com/robfig/cron/v3 v3.0.1
	github.com/santhosh-tekuri/jsonschema/v6 v6.0.3
	github.com/yuin/goldmark/v2 v2.1.17
	go.yaml.in/yaml/v4 v4.0.0
	golang.org/x/crypto v0.61.0
	golang.org/x/net v0.65.0
	golang.org/x/sys v0.51.0
	golang.org/x/term v0.49.0
	gorm.io/driver/postgres v1.6.3
	gorm.io/gorm v1.31.2
	maragu.dev/goqite v0.4.0
)

require (
	filippo.io/edwards25519 v1.2.0 // indirect
	filippo.io/hpke v0.4.0 // indirect
	github.com/ProtonMail/go-crypto v1.5.2 // indirect
	github.com/apapsch/go-jsonmerge/v2 v2.0.0 // indirect
	github.com/cloudflare/circl v1.6.5 // indirect
	github.com/cyphar/filepath-securejoin v0.7.0 // indirect
	github.com/dustin/go-humanize v1.1.0 // indirect
	github.com/git-pkgs/registries v0.16.0 // indirect
	github.com/git-pkgs/spdx v0.3.7 // indirect
	github.com/git-pkgs/vers v0.7.2 // indirect
	github.com/github/go-spdx/v2 v2.8.0 // indirect
	github.com/glebarez/go-sqlite v1.23.0 // indirect
	github.com/go-git/gcfg v1.5.1-0.20230307220236-3a3c6141e376 // indirect
	github.com/go-git/go-billy/v5 v5.9.2 // indirect
	github.com/go-git/go-git/v5 v5.19.4 // indirect
	github.com/jackc/pgpassfile v1.0.0 // indirect
	github.com/jackc/pgservicefile v0.0.0-20240606120523-5a60cdf6a761 // indirect
	github.com/jackc/puddle/v2 v2.2.4 // indirect
	github.com/jbenet/go-context v0.0.0-20150711004518-d14ea06fba99 // indirect
	github.com/jinzhu/inflection v1.0.0 // indirect
	github.com/jinzhu/now v1.1.5 // indirect
	github.com/klauspost/compress v1.21.0 // indirect
	github.com/mattn/go-isatty v0.0.24 // indirect
	github.com/ncruces/go-strftime v1.2.1 // indirect
	github.com/oapi-codegen/nullable v1.2.0 // indirect
	github.com/oapi-codegen/runtime v1.10.0 // indirect
	github.com/package-url/packageurl-go v0.1.7 // indirect
	github.com/pandatix/go-cvss v0.6.4 // indirect
	github.com/pjbgf/sha1cd v0.8.0 // indirect
	github.com/remyoudompheng/bigfft v0.0.0-20230129092748-24d4a6f8daec // indirect
	github.com/ulikunitz/xz v0.5.18 // indirect
	go.yaml.in/yaml/v3 v3.0.6 // indirect
	golang.org/x/sync v0.25.0 // indirect
	golang.org/x/text v0.45.0 // indirect
	gopkg.in/warnings.v0 v0.1.2 // indirect
	modernc.org/libc v1.83.2 // indirect
	modernc.org/mathutil v1.7.1 // indirect
	modernc.org/memory v1.13.2 // indirect
	modernc.org/sqlite v1.64.0 // indirect
)

// v1.23.0 plus https://github.com/glebarez/go-sqlite/pull/191, which stops a
// cancelled statement's interrupt racing with Close or reaching the
// connection's next statement. Drop this once a release includes that change.
replace github.com/glebarez/go-sqlite v1.23.0 => github.com/wangzw/go-sqlite v1.23.1-0.20261125030802-70f02631de24
