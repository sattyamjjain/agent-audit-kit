# For platform teams

You run AAK across many repositories and many developer machines, and you want one
policy, one gate and reports that land where your team already looks.

## Repositories

- [CI quickstart](../quickstart/ci.md), then the page for your system:
  [GitLab](../gitlab-ci.md), [Azure Pipelines](../azure-pipelines.md),
  [Jenkins](../jenkins.md), [Bitbucket](../bitbucket-pipelines.md),
  [CircleCI](../circleci.md), [Tekton](../tekton.md) or
  [any container runner](../ci-generic-container.md).
- [Org policy](../how-to/org-policy.md): defaults every repository starts from, a floor
  none can loosen, and allow and deny lists for MCP servers, hosts and packages.
  [The policy file](../reference/policy.md) lists every key.
- [Gate PRs on new findings only](../how-to/new-findings-only.md), so adopting AAK
  does not fail every open pull request.
- [Monorepos](../monorepo.md): a config per package, and a code-scanning category per
  package.
- [Put AAK into a project](../integrate.md) writes the MCP server and the
  config-gate hooks into the configs a team commits.

## Machines

- [Discover and scan this machine](../discover.md): `aak scan --machine` reads every
  client's user and machine-wide files, offline.
- [Fleet inventory](../fleet.md): Jamf, Kandji and Intune scripts, an osquery pack,
  and `aak inventory merge` to join many machines' inventories.

## Runners and alerts

- [Run in air-gapped CI](../how-to/air-gapped-ci.md) and [the stale-feed
  warning](../how-to/stale-feed.md): keeping the offline feeds current where the
  runner has no network.
- [Notifications](../integrations/notify.md) to Slack, PagerDuty, Linear, Jira, Teams
  or a webhook, and [DefectDojo](../integrations/defectdojo.md).
- [Configuration](../reference/configuration.md), [environment
  variables](../reference/environment.md) and [exit codes](../reference/exit-codes.md).
- [Verify a release](../verify.md) before you pin it in a shared image.
