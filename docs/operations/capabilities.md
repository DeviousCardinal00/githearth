# Compatibility discovery

Send `GET /api/v1/capabilities` to the installation's HTTP(S) origin before
working with a repository. The request needs no credentials or repository
name. A Hybrid installation with a running SSH listener returns this JSON.

```json
{
  "installation_mode": "hybrid",
  "revision_formats": [
    { "format": "git", "algorithms": ["sha1", "sha256"] }
  ],
  "transports": ["git-smart-http", "git-ssh"],
  "workflow_scheduling": true
}
```

- `installation_mode` is the effective installation setting. Configurations
  from before the setting was introduced use `hybrid`.
- `revision_formats` lists the algorithms the server accepts for typed
  revisions. A Git revision uses `git:<algorithm>:<full lowercase object ID>`.
  Use the algorithm of the selected repository and continue to pass ordinary
  Git object IDs to Git clients.
- `git-smart-http` covers Git clone, fetch and push over the deployment's
  HTTP(S) origin. `git-ssh` appears only when the embedded SSH listener is
  enabled and bound. The transport list describes server support. Routing
  through a proxy or firewall and repository permissions still apply.
- `workflow_scheduling` reports whether the installation profile supports
  workflow scheduling. Hybrid supports it and Scion only reports `false`.

A Scion only installation advertises native typed revisions and its sparse
HTTP API.

```json
{
  "installation_mode": "scion_only",
  "revision_formats": [
    { "format": "scion", "algorithms": ["sha256"] }
  ],
  "transports": ["scion-source-api-v1"],
  "workflow_scheduling": false
}
```

Pass the complete `scion:sha256:<id>` revision to the source API and
`githearth remote read`. For a write, pass the typed base and expected branch
tip to `githearth remote edit`. [Scion client setup](install.md#first-client-round-trip)

The response carries `Cache-Control: no-store` because transport availability
can change. It contains installation-wide capabilities only.
