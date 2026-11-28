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
  "transports": ["git-smart-http", "git-ssh"]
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

The response carries `Cache-Control: no-store` because transport availability
can change. It contains installation-wide capabilities only.
