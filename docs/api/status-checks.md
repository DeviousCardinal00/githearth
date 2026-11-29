# Required status checks and producers

The paths below are relative to `/api/v1/organizations/{org}/repositories/{repo}`.

## Branch protection

A branch rule's `required_status_checks` lists the contexts that must pass on
the prepared merge candidate. The most specific rule for the target branch
supplies both the required contexts and their producer bindings.

Producer bindings gate pull-request merges. To prevent direct pushes to the
existing target branch and require changes to go through a pull request,
enable `require_pull_request`.

Use `POST /protection` to create a rule and `PATCH /protection/{id}` to update
it. Both require `repository.update`. This example trusts one service
account for `ci/build` and leaves `ci/lint` unbound.

```json
{
  "pattern": "main",
  "require_pull_request": true,
  "required_status_checks": ["ci/build", "ci/lint"],
  "required_check_producers": {
    "ci/build": [
      {"kind": "service_account", "id": "f3e17cfd-d501-46b5-986d-019718ff12b6"}
    ]
  }
}
```

- Each binding key must name a context in the rule's required list. A binding
  can contain up to 100 distinct producers. Each producer is an `account` or
  `service_account` identified by its UUID. All credentials for the same
  principal share that producer identity. Each credential still needs the
  repository permissions and token scopes required to report a status.
- A missing key leaves the context **unbound**. Any authorized repository
  writer's candidate status can count for an unbound context. Each migrated
  rule starts with `{}`, preserving legacy behavior until a maintainer
  configures producers. `GET /protection` returns the map on each rule.
  Branch settings label unbound contexts and show the IDs of bound producers.
- On PATCH, supplying `required_check_producers` replaces the map. To change
  one binding, include the other bindings you want to keep. Omitting the
  field preserves bindings for retained contexts. Removing a context also
  removes its binding. Set a context's list to `[]` to revoke every producer
  and keep the check required and blocked.
- Binding a context or changing its list immediately filters existing evidence
  by the new policy. Historical candidate statuses by an allowed producer
  can count. Removing a producer makes its previous results ineligible.
  Revoking a credential stops new requests with that credential. To withdraw
  evidence from a producer, remove the producer from the rule.

## Commit status API

`POST /commits/{sha}/statuses` accepts `context`, `state` (`pending`,
`success`, `failure`, or `error`), and optional `description` and `target_url`.
Use the full lowercase candidate OID for `sha` and include the prepared
candidate's `candidate_id` to report merge evidence. Candidate evidence is
matched by repository, OID and candidate ID. Omit `candidate_id` to post an
informational result. The reserved `githearth/legacy-require-checks` context
always rejects status posts.

The caller must have `status.create`. The endpoint accepts account sessions
and account or service-account tokens with API audience and write access to
the repository. The server derives the producer from the authenticated
principal. A candidate status for a bound context from an unlisted producer
returns `403` with `producer is not authorized for this required check`.
Only successful posts create statuses and auto-merge triggers.

A successful POST returns `201` with the recorded status, including
`creator_kind` and `creator_id`. `GET /commits/{sha}/statuses` requires
`repository.read` and returns append-only history newest first, including
statuses that became ineligible. The merge gate selects the newest **eligible**
status for each required context. A missing eligible status or an eligible
result other than `success` blocks the gate.

Completed `Idempotency-Key` receipts replay the original status to a caller
that can still read the original repository. The current rule determines
eligibility of the original status.
