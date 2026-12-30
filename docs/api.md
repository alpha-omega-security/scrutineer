# HTTP API

Scrutineer's HTTP endpoints are split by caller and trust boundary. They are not one uniformly authenticated public API: running skills use short-lived scan tokens, the browser UI and host-side operator tools use the operator token, and federation peers reach a separately deployed claim-check endpoint.

The complete method, path, parameter, request, and response definitions are in the [OpenAPI document](../openapi.yaml). See the [threat model](../threatmodel.md) for the DNS-rebinding, CSRF, runner, and federation threats these controls address. Developers adding a route should also read the [development guide](development.md#skill-http-api) and add the route to `openapi.yaml`; route coverage tests reject undocumented API handlers. This page explains how callers reach those routes and which authentication rule applies.

## Surfaces

| Surface | Intended caller | Access rule |
|---|---|---|
| `/api/*` | A skill running inside an active scan | Per-scan bearer token |
| Browser UI, `/api/v1/*` | The operator, through a browser or host-side scripts | Operator token as a cookie or bearer, plus the Host check (loopback or `allowed_hosts`) |
| `/claim-check` | A federation peer through an operator-configured reverse proxy | No bearer token; disabled by default and limited to a loopback or `allowed_hosts` Host without a proxy |
| `/api/openapi.yaml` | Host-side discovery or a running skill | Loopback or `allowed_hosts` Host without a token, otherwise a per-scan bearer token |

Scrutineer normally listens on loopback. The Host checks described below are a defence against DNS rebinding, not a replacement for authentication: any non-browser client can send `Host: 127.0.0.1`, so the operator token is what keeps the browser UI and `/api/v1/*` closed to other callers. Do not publish them directly.

To reach them through a reverse proxy, list the hostname the proxy forwards in `allowed_hosts` in the config file. Entries are exact hostnames or IP literals compared with the request's `Host` without its port, and every other `Host` is still refused. There are no wildcards or CIDR ranges, because the list names what the browser may call Scrutineer, not which networks may connect: restrict client networks at the proxy or the firewall. A listed name still needs the operator token, and since the cookie is scoped to the hostname that set it, open the logged `/login?token=...` path under the proxy's hostname. The scan-token routes under `/api/*` never check the `Host`, so the list does not affect them. A proxy on the same host can keep the loopback `addr`.

## Skill API: `/api/*`

Every skill scan receives a random bearer token when it is enqueued. The worker places it in `context.json` together with the API base URL, scan ID, and repository ID:

```json
{
  "scrutineer": {
    "api_base": "http://host.docker.internal:8080/api",
    "token": "<per-scan token>",
    "scan_id": 42,
    "repository_id": 7
  }
}
```

Requests send the token as an HTTP bearer credential:

```text
Authorization: Bearer <token>
```

The token is accepted only while its originating scan has status `running`. Repository-, scan-, and finding-scoped handlers also verify that the requested resource belongs to the token's repository. A token from one repository cannot read or modify another repository. Request bodies on this surface are capped at 1 MiB. Enqueue requests return `429` once the token's repository already has `max_agent_api_open_scans_per_repository` scans queued or running (default 32).

A candidate scan's token (see [candidate experiments](candidate-experiments.md)) reaches only an allowlist of repository-context reads, its own report validation and a streamed-findings POST that validates and discards. Its scans and findings reads are an as-of view of the production scans older than its baseline, minus its own skill's. On these routes every other token's `GET /repositories/{id}/scans` omits candidate scans and `GET /scans/{id}` returns 404 for one. The operator export `GET /api/v1/scans` does include them, marked by `candidate_of_scan_id`.

The skill API lets an active skill read repository context and prior scan data, validate a report, enqueue repository- or finding-scoped skills, and update finding records. The exact routes and schemas are in [`openapi.yaml`](../openapi.yaml). See [Writing skills](skills.md#calling-scrutineer-from-a-skill) for the workspace-facing contract and examples of bundled skills that use it.

## Operator API: `/api/v1/*`

The `/api/v1` surface is for commands running on the Scrutineer host. It passes through the same security middleware as the browser UI: it rejects a request whose `Host` is not `127.0.0.1`, `localhost`, `::1` or an `allowed_hosts` entry (with or without a port), and it requires the operator token. A scan bearer token is not accepted here. Browser POST requests through this middleware also check `Sec-Fetch-Site`, or compare `Origin` with the `Host` when a browser omits it towards a plain-HTTP name. Non-browser clients such as `curl` send neither header.

On first run Scrutineer generates the operator token, writes it to `<data>/operator-token` (mode `0600`), and logs a `/login?token=...` link. Every later start logs the same link along with the absolute path of the file, so a browser that has lost its cookie can sign in again from the latest log line, and scripts can read the file. Opening the link sets an `HttpOnly`, `SameSite=Strict` cookie for the browser UI, named `operator-` plus a short hash of the token, so two instances on `127.0.0.1` with different ports do not overwrite each other's cookie. Cookies set on `127.0.0.1` are not sent to `localhost`, so use the same hostname the link uses. Deleting the file and restarting rotates the token and signs every browser out.

Send the token as a bearer credential from the host:

```sh
curl -H "Authorization: Bearer $(cat data/operator-token)" http://127.0.0.1:8080/api/v1/repositories
curl -H "Authorization: Bearer $(cat data/operator-token)" http://127.0.0.1:8080/api/v1/findings
curl -H "Authorization: Bearer $(cat data/operator-token)" http://127.0.0.1:8080/api/v1/scans
```

`GET /api/v1/findings` defaults to streaming JSONL; `format=sarif` returns a bounded SARIF 2.1.0 log grouped by repository and revision (10,000-finding maximum; exceeding it returns 400). It accepts `severity`, `status`, `sub_path`, `scope=findings`, `repository_id`, `since` (creation time) and `updated_since` (modification time) filters, combined with AND. See `openapi.yaml` for the exact semantics.

`GET /api/v1/repositories/{id}` and `GET /api/v1/findings/{id}` return a single row as JSON, with the same shape as a line of the matching JSONL export. A malformed ID returns `400` and an unknown one `404`. They reject `encrypt`, `scope`, `include` and any `format` other than `jsonl` with `400` rather than returning plaintext, as do the repositories and scans exports. `scope=findings` is accepted only by the findings exports, `/api/v1/findings` and `/api/v1/repositories/{id}/findings`.

This surface includes JSONL exports, repository finding bundles, report imports, operator delete operations, and instance-wide audit exports. Because these routes can read or modify data across the whole instance, they are kept outside the repository-scoped skill API.

`scrutineer mcp` is a read-only client of this surface for coding assistants. It keeps the token to itself and offers three fixed queries over a chosen set of repositories. See [mcp.md](mcp.md).

Detailed workflows:

- [Importing findings](import.md) covers `POST /api/v1/import`, accepted formats, repository resolution, and revalidation, plus `POST /api/v1/import/oss-crs` and the retained OSS-CRS evidence.
- [Encrypted findings sharing](encrypted-sharing.md) covers repository bundles, archival exports, age encryption, and round trips through the import route.
- [Exporting findings as SARIF](sarif-export.md) covers `format=sarif` on both the repository and global findings exports and handing the log to OSS-CRS as bug candidates.
- The [OpenAPI document](../openapi.yaml) defines the JSONL exports, filters, delete operations, and audit endpoints.

## Federation claim check: `/claim-check`

`POST /claim-check` is registered at the server root, not below `/api`. It is disabled unless `federation_salt` is configured. Disabled instances and unsupported methods return `404`, so the endpoint does not advertise whether federation is enabled.

On its normal loopback listener, claim-check has the same Host restriction as the browser UI and `/api/v1`, but it does not require the operator token or a scan bearer token. Making it available to federation peers is an explicit deployment decision. The recommended reverse proxy should expose only `POST /claim-check` and rewrite the upstream `Host` to the Scrutineer loopback address. Do not proxy the rest of the UI or operator API with it.

See [Federation interchange](interchange.md#claim-check-endpoint) for the hash contract, responses, configuration, and reverse-proxy guidance.

## OpenAPI discovery: `/api/openapi.yaml`

The repository copy of [`openapi.yaml`](../openapi.yaml) is authoritative and is also embedded in the binary. A running server exposes that copy at `GET /api/openapi.yaml` under two access rules:

- A host-side caller using a loopback or `allowed_hosts` Host may fetch it without credentials.
- A skill whose container-facing API hostname is not loopback must send its active scan bearer token.

This hybrid rule applies only to OpenAPI discovery. It does not make the rest of `/api/*` available without a token or the rest of `/api/v1/*` available to a container token.
