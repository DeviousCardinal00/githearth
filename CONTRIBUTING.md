# Contributing

Pull requests are reviewed by a maintainer other than their author. Run `./scripts/ci.sh` before asking for review; it must pass on the exact prospective merge commit. Before merging, record the candidate digest and staging results from the private application and PostgreSQL deployment. If the target changes the merge result, test the new candidate. [Live qualification before every merge](docs/plan/08-delivery-backlog.md#live-qualification-before-every-merge)

For a two-parent merge candidate, follow the [private staging candidate verification runbook](docs/verification/staging-candidate.md) to record and recheck its commit, refs and artifact.

## License of contributions

GitHearth is licensed under the [Business Source License 1.1](LICENSE), and the maintainers also offer it under commercial licenses. By submitting a contribution, you confirm that you have the right to submit it, and you grant the Licensor named in `LICENSE` a perpetual, worldwide, royalty-free, irrevocable license to use, modify, sublicense and distribute it under any terms, including commercial licenses. You keep the copyright in your contribution.
