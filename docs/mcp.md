# Read-only MCP server

`scrutineer mcp` lets a coding assistant, or any other Model Context Protocol (MCP) client, ask a running Scrutineer a few fixed questions: which scans ran, what they used and cost, and how many findings sit at each status. It cannot change anything, and it only sees the repositories you name when you start it.

It is a client of the [operator API](api.md#operator-api-apiv1). It reads the operator token itself, so the assistant never gets the token or the rest of the API.

## Running it

The client starts the command and talks to it over standard input and output. Scrutineer has to be running on the same machine.

```sh
scrutineer mcp -data /path/to/data -repo 12 -repo https://github.com/acme/widget
```

| Flag | Meaning |
| --- | --- |
| `-repo` | A repository ID or URL the tools may read. Repeat it for each repository, up to 50. Required. |
| `-data` | The data directory holding `operator-token`. Defaults to the `-config` file's `data`, then `./data`. Give an absolute path, since the client picks the working directory. |
| `-addr` | The address Scrutineer listens on. Defaults to the `-config` file's `addr`, then `127.0.0.1:8080`. It must be loopback. |
| `-config` | A config file to read `data` and `addr` from. Unlike the server, the bridge does not read `./scrutineer.yaml` on its own: the client picks the working directory, so that file could come from any checkout and point `addr` at another listener. |

A repository's ID is the number in its dashboard address, `/repositories/12`. A URL is normalised the same way as when a repository is added (a trailing slash and `.git` are dropped, and the path is lowercased only on GitHub, GitLab, Bitbucket and Codeberg), must then match a repository's URL exactly, and is looked up on first use, so the client can start the bridge before Scrutineer is up.

Most clients take an entry like this in their MCP settings:

```json
{
  "mcpServers": {
    "scrutineer": {
      "command": "/usr/local/bin/scrutineer",
      "args": ["mcp", "-data", "/home/me/scrutineer/data", "-repo", "12"]
    }
  }
}
```

The bridge never creates the operator token. Start Scrutineer once with the same data directory first.

## Tools

| Tool | Arguments | Returns |
| --- | --- | --- |
| `list_scans` | `repository_id`, `status`, `limit` (1 to 100, default 20) | Scans newest first: ID, repository, skill, kind, status, commit, model, created and finished times, and `candidate_of_scan_id` on a [candidate experiment](candidate-experiments.md) |
| `get_scan_usage` | `scan_id` | Status, start and finish times, elapsed seconds, turns, input, output and cache token counts, cost when the backend reported one, and `candidate_of_scan_id` on a candidate experiment |
| `list_findings` | `repository_id` | For each repository: totals and counts by status and by severity, split into `findings` and `scanner_findings`, and a link to its dashboard page |

`repository_id` is optional and defaults to every repository the bridge was started with. A repository outside that set gets `repository not in scope`.

`get_scan_usage` only searches the scan lists of the configured repositories, so a scan from any other repository gets `scan not found`, the same answer as an ID that does not exist.

A scan with `candidate_of_scan_id` is a trial run of a changed skill or model, compared against the scan it names. It is not a production result, so don't read its status or model as the repository's latest scan.

`list_findings` counts every finding of the repository in one of two buckets. `findings` is what the Findings tab draws from: deep dives, vulnerability scans, investigations and imports. `scanner_findings` is everything the dashboard files under its Scanners tab, such as semgrep, zizmor and other tool skills. Unlike the tabs, both include closed statuses such as `fixed` and `rejected`: use `by_status` for what is still open. A status or severity that is not one of Scrutineer's own values is counted as `other` or `unrated` rather than repeated.

## What it never returns

Finding titles, descriptions, locations and other finding text, patches, reports, prompts, scan logs, credentials and the operator token. Skill, kind and model names are dropped unless they are short identifiers, and commits unless they are hexadecimal, since an imported scan can carry any text.

Tool errors are one of a fixed set: `invalid arguments`, `repository not in scope`, `scan not found`, `scrutineer is not reachable`, `unexpected response from scrutineer` and `scrutineer API returned status N`. They never quote an API response.

## Limits

- **Results leave the machine if the client sends them.** An MCP client can pass tool results to a hosted model or keep them in a transcript. Scan metadata and finding counts still say something, for example that a repository has a new critical finding, so only list repositories you are comfortable sharing that much about.
- **It does not stop a client that has a shell.** The token sits in `<data>/operator-token`, readable by your user. A client that can run commands as you can read it and call the whole operator API, writes included. The tool limits hold for a client whose only access is these tools.
- **Loopback only.** Wildcard addresses and `localhost` become `127.0.0.1`, and any other host is refused at startup. The bridge ignores `HTTP_PROXY` and treats a redirect as an error instead of following it, so the token is only ever sent to the configured address. That address is not proof the listener is Scrutineer, though: while Scrutineer is stopped, another user on the same machine can listen on its port and receive the token with the next tool call. On a shared machine, run the bridge only while Scrutineer is up.
