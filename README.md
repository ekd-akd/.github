# ekd-akd/.github — org-wide defaults

This special repo holds **org-wide GitHub defaults** for the `ekd-akd` organization:
reusable Actions workflows, a composite action, the public org profile, and the
default community-health files every repo inherits.

Adapted from [`astrojones/.github`](https://github.com/astrojones/.github), trimmed for
the AKD setup: **no ephemeral Hetzner runners** (we use persistent self-hosted runners,
not just-in-time VMs) and **no Hetzner/DNS-01 wildcard** (the controller issues per-host
certs over HTTP-01).

## Reusable workflows

Apps call these with `uses:` — they don't duplicate the logic.

| Workflow | Runs on | What it does |
|---|---|---|
| `ci.yml` | `ubuntu-latest` (input `runs-on`, private AKD repos pass `["self-hosted", "akd"]`) | Minimum CI baseline: lint + test for `python` \| `node` \| `static`. Steps self-skip when their tooling is absent. Meant to be the required status check on `main`. |
| `app-ci.yml` | `ubuntu-latest` | Build + push one or more images to `ghcr.io/ekd-akd/<repo>/<name>` from a JSON matrix. No runner needed — keeps image builds decoupled from the controller. |
| `release.yml` | `[self-hosted, akd]` (override to `["ubuntu-latest"]` on public repos) | Conventional-commit, no-PR release: derive next version, stamp version files, commit `[skip ci]`, tag, then the GitHub release with grouped notes via `release-notes.yml`. |
| `release-notes.yml` | `[self-hosted, akd]` (override to `["ubuntu-latest"]` on public repos) | Creates the GitHub release with generated notes for an existing tag, if it has none. Idempotent; never touches tags or commits. Also backfills releases for all existing SemVer tags (see [Release notes](#release-notes)). |
| `nuk-apply.yml` | `[self-hosted, akd]` | Deploy-only: pull already-built GHCR images into the shared daemon, then `nuk apply`. |
| `nuk-deploy.yml` | `[self-hosted, akd]` | Build + push + `nuk apply` in one shot (single-image apps). Writes per-app + org-shared env files. |
| `nuk-preview.yml` | `[self-hosted, akd]` | Per-PR ephemeral preview stack at `pr-<n>.<base_host>`, cap-enforced, with a sticky PR comment. `deploy` / `teardown` / `cleanup` modes. |
| `migration-shadow-check.yml` | `[self-hosted, akd]` | Pre-deploy safety gate: shadow-migrate a snapshot of the **live** controller Postgres and fail if rows are lost. |
| `stand-next.yml` | `[self-hosted, akd]` (input `runs-on`) | Stand action: from the status report (`bartixcloud/workflows`, `stand report`) pick the next step, plan an approved spec or build an approved plan, deliver the result as one PR (`stand/plan-*`, `stand/bau-*`). Jobs `report`, `waehle` (Pax agent without a shell, Ollama Cloud), `bau` (agent as `nobody`), `veroeffentlichen` (checked patch, App token). Called by `workflow_dispatch` in the target repo; no GitHub secrets, values come sops-encrypted from the repo (`secrets/stand.enc.env`). Outputs `aktion` (`planen`, `bauen`, `belegt`, `keine`) and `pr-url`. |

`actions/calver/` is a pure composite action that computes a `YYYY.MM.N` CalVer from git tags.

`actions/agent-sandbox/` runs a coding agent (`claude -p` or `opencode run`, binary pinned by version and SHA256) as the
unprivileged user `nobody` on a copy of the checkout and returns the changes as a patch. The agent gets only its model
credential, never a GitHub token. An optional `prepare-command` runs once as root before the agent (network and the job's git
URL rewrite, no model credential) to install the gate's dependencies below the sandbox home; afterwards the copy must be
unchanged, a canary scan must find no token in any file, and agent and gate run offline. An optional `format-command` runs
after the agent and before the patch is taken (as `nobody`, offline, the gate's environment, no credential): the agent has no
shell and cannot run a formatter, and a format step inside the gate would change only the copy, not the patch. Its changes
are part of the patch and are checked by `stand-publish` like any other; a non-zero exit fails the run without a patch. For self-hosted Linux runners; unit tests: `uv run --project actions/agent-sandbox pytest actions/agent-sandbox/tests`.

`actions/stand-publish/` checks a patch (paths, symlinks, binaries, document headers, size), creates `stand/plan-<spec>` or
`stand/bau-<plan>`, applies the patch and opens the PR with the token of a GitHub App (PRs opened with `GITHUB_TOKEN`
start no workflows). No agent, no GitHub secrets. The branch is created on the freshly fetched tip of the base branch, not on the
checked-out commit: if the base moved during the run (for example a workflow file changed), a branch on the old commit would
carry the old version of that file and GitHub refuses the App's push without the `workflows` permission. A patch that no longer
applies to the current base fails the step before anything is pushed (the patch stays an artifact of the run), and so does a base
that moved again between creating the branch and pushing it. Unit tests: `uv run --project actions/stand-publish pytest actions/stand-publish/tests`.

`actions/python-toolcache/` and `actions/sops-env/` are small helpers of the stand workflow: the first keeps Python caches
and a toolcache entry below the runner temp directory (setup-python has no build for Debian 13), the second decrypts values
of a sops dotenv file with the box's age key into the job environment (masked), instead of GitHub secrets.

## Runner model

The `nuk-*` and `migration-shadow-check` workflows run on the controller's **persistent
self-hosted runner**, labelled `[self-hosted, akd]` — they need the host docker socket,
the shared `nuk-postgres`, and the `/opt/nuklaut` bind-mount. Register **at least two**
runners with the `akd` label on the controller so deploys queue rather than block.

> The ephemeral Hetzner-VM runner pattern from `astrojones/.github`
> (`runner-up`/`down`/`sweep` + cloud-init) is intentionally **not** included: AKD has no
> Hetzner Cloud API token, and the persistent model is what we use. It can be added later
> if a burst-capacity need appears.

## Required org Actions secrets

Set these at **Org → Settings → Secrets and variables → Actions**; callers must use
`secrets: inherit`:

| Secret | Used by | Notes |
|---|---|---|
| `ORG_SENTRY_DSN` | `nuk-deploy.yml` | Optional. Written into `/opt/nuklaut/secrets/_shared.env` on every deploy. Edit the list in the workflow to add more. |
| `ORG_ANTHROPIC_API_KEY` | `nuk-deploy.yml` | Optional. Injected as `ANTHROPIC_API_KEY` into deployed apps. |

The deploy workflows authenticate to GHCR with the built-in `GITHUB_TOKEN` — no PAT.

## Release notes

Every versioned repo gets a GitHub release with notes per `v*` tag. **`release-notes.yml`** creates the release
for an existing tag (previous tag = SemVer predecessor, `latest` only for the highest stable tag, pre-release
tags flagged) and can backfill all tags without a release, oldest first. A tag that already has a release is
never touched.

The notes are grouped centrally by the Conventional-Commit prefix of each PR title (`feat!:` breaking, `feat`,
`fix`, Dependabot / `(deps)`, `docs`, `chore`/`ci`/`build`/`refactor`/`test`/`perf`/`style`/`revert`, everything
else under "Weitere Änderungen"). No per-repo `.github/release.yml` and no labels needed: GitHub's own categories
only work on labels from a file in each repo, and PRs here are rarely labelled. A repo that does ship its own
`.github/release.yml` keeps GitHub's categories untouched.

Pick the trigger by who creates the tag:

| Tag is created by | Use |
|---|---|
| a human, a PAT or a signed tag (e.g. `ekd-akd/infra`) | `push: tags: ["v*"]` plus the dispatch backfill, as below |
| the `GITHUB_TOKEN` (org `release.yml`, werkbank's `release.yml`) | `workflow_dispatch` backfill only. A tag pushed with the `GITHUB_TOKEN` triggers no workflow; org `release.yml` calls `release-notes.yml` itself in the same run, and so should any other release workflow that pushes tags with the `GITHUB_TOKEN` |

```yaml
# .github/workflows/release-notes.yml
name: release-notes
on:
  push:
    tags: ["v*"]            # drop this trigger where the GITHUB_TOKEN creates the tag
  workflow_dispatch:
    inputs:
      backfill:
        description: Create releases for all existing SemVer tags without one
        type: boolean
        default: false
      dry-run:
        description: Only show what would be created (notes are still generated and checked)
        type: boolean
        default: true
permissions:
  contents: write
jobs:
  notes:
    uses: ekd-akd/.github/.github/workflows/release-notes.yml@main
    with:
      backfill: ${{ inputs.backfill == true }}
      dry-run: ${{ format('{0}', inputs.dry-run) }}
      # runs-on: '["ubuntu-latest"]'   # required for PUBLIC repos
```

`dry-run` is `auto` by default: a backfill is a dry run unless `dry-run: false`, a single tag is created for real.
A backfill stamps all new releases with the date of the run (GitHub cannot set it) and fires `release` events;
check the repo for `on: release` workflows first.

## Consuming from an app repo

```yaml
# .github/workflows/ci.yml
name: ci
on:
  pull_request:
  push:
    branches: [main]
jobs:
  ci:
    uses: ekd-akd/.github/.github/workflows/ci.yml@main
    with:
      language: python   # python | node | static
```

```yaml
# .github/workflows/deploy.yml — build, push, and deploy on push to main
name: deploy
on:
  push:
    branches: [main]
jobs:
  deploy:
    uses: ekd-akd/.github/.github/workflows/nuk-deploy.yml@main
    secrets: inherit
```

App manifests live at `.nuklaut/deployment.yml` in the app repo (see the controller
README in `ekd-akd/vps` for the manifest shape).

### Superseded runs (concurrency)

GitHub has no org-wide default for `concurrency`; every workflow file sets its own. Rules for the org:

- **`ci.yml` cancels itself.** Its `ci` job carries a job-level `concurrency` group built from the caller's
  workflow name, the ref and all inputs, with `cancel-in-progress` on. A caller that only calls `ci.yml` needs
  nothing. Input `cancel-superseded: false` (or an expression such as
  `${{ github.event_name == 'pull_request' }}`) switches it off, for callers whose main-branch run also deploys.
- **A caller with its own extra jobs** (web build, e2e, a separate test workflow) adds a workflow-level block, so
  the whole run is cancelled, not just the `ci` job:

  ```yaml
  concurrency:
    group: ${{ github.workflow }}-${{ github.ref }}   # never start the group with `ci-reusable-`
    cancel-in-progress: true
  ```

- **Never cancel** anything that pushes, tags, releases or deploys: image push to GHCR, `release.yml`,
  `release-notes.yml`, `nuk-deploy.yml`, `nuk-apply.yml`, `migration-shadow-check.yml`, tag runs. Where tests and
  a deploy share one workflow run, cancel only pull-request runs
  (`cancel-in-progress: ${{ github.event_name == 'pull_request' }}`).
- Same group string in a caller and in a workflow it calls cancels the running caller (`github.workflow` in a
  called workflow is the caller's name), hence the `ci-reusable-` prefix above.

Because the only central place for `concurrency` is a reusable workflow, a repo's CI should be a call of `ci.yml`
rather than a copy of its steps. Inputs for the repos that used to carry their own CI:

- `lock-tools: true` (python): `uv sync --locked`, then `uv run ruff` / `uv run ty` / `uv run pytest`, so the gates
  run the versions from `uv.lock` (not `uvx ruff@<pin>`), a failing sync fails the job, and every gate runs even
  when an earlier one is red.
- `ruff-paths`, `working-directory` (node: package in a subdirectory), `setup-uv` (uv for `static` repos).
- `commands`: repo-specific extra gates as a bash script, run last in the same job (generator drift, shellcheck,
  docker build, manifest validation). Keep it to checks that have no input; it comes from the caller's own
  workflow file, never from PR content.
- The job is named `ci`, so a caller job `x` shows as the check `x / ci`.

### `actions/private-deps` (composite action)

One implementation of the read token for private `ekd-akd` git dependencies (host file on the self-hosted runner,
else a token input), used by `ci.yml` and by app repos that call `uv sync` or `docker build` themselves:

```yaml
- uses: ekd-akd/.github/actions/private-deps@main
  with:
    token: ${{ secrets.ORG_PAT || secrets.SUBMODULE_TOKEN }}   # fallback when the host file is absent
    only-if-needed: "true"     # skip unless pyproject/uv.lock declare a git dependency on ekd-akd (default)
    fail-if-missing: "false"   # "true": fail the step without a token instead of warning
    buildkit: "false"          # "true": also export PRIVATE_DEPS_TOKEN for `docker build --secret`
```

`nuk-deploy.yml` still carries its own copy for the image build (deploy path, not changed here).

### Private submodules

`ci.yml`, `app-ci.yml` and `nuk-deploy.yml` can check out **private git submodules**
into the caller's workspace. Two things opt a caller in:

- Input `submodules` — passed straight to `actions/checkout` (`'false'` | `'true'` |
  `'recursive'`). Defaults to `'false'`, so a caller that sets nothing keeps today's
  behaviour exactly.
- Secret `SUBMODULE_TOKEN` — a token that can read the private submodule repos.
  Set it as a **repo secret in the caller** (not an org secret) and expose it with
  `secrets: inherit`. A fine-grained PAT or a GitHub App installation token with
  **Contents: read-only** is enough; nothing broader is needed. `actions/checkout` uses a
  single `token` for the whole step, so this token authenticates **both** the caller
  repo's own fetch **and** the submodules. It must therefore read the submodule repo(s)
  and — when the caller repo is private — the caller repo itself; a public caller repo
  needs read on the submodule repo(s) only.

Both HTTPS and `git@github.com:` SSH URLs in `.gitmodules` work: `actions/checkout`
rewrites SSH URLs to HTTPS when no `ssh-key` is set, so the token is applied either way.
Prefer the **HTTPS** URL (`https://github.com/ekd-akd/<repo>.git`) — that is the form AP5
records submodule URLs in. The token just needs read access.

```yaml
# .github/workflows/ci.yml
jobs:
  ci:
    uses: ekd-akd/.github/.github/workflows/ci.yml@main
    secrets: inherit
    with:
      language: python
      submodules: 'true'   # 'recursive' to pull nested submodules as well
```

```yaml
# .github/workflows/deploy.yml
jobs:
  deploy:
    uses: ekd-akd/.github/.github/workflows/nuk-deploy.yml@main
    secrets: inherit
    with:
      submodules: 'true'
```

**Build context:** a `.dockerignore` can exclude the checked-out submodule (or the
Dockerfile may not `COPY` it), giving a green checkout but an image that lacks the
submodule. Ensure the build context includes the submodule when the image needs it.

Without `SUBMODULE_TOKEN` the checkout **fails on purpose**: `actions/checkout` then
falls back to the automatic `github.token`, which is scoped to the caller repo and
cannot read a private submodule repo. A caller that sets `submodules: 'true'` but never
provides a readable token gets a hard clone failure — a deliberate signal, not silent
misbehaviour.

### Private git dependencies (Python)

A Python repo can depend on a private ekd-akd repo as a git dependency, e.g.
`akd-auth = { git = "https://github.com/ekd-akd/akd-auth.git", tag = "v0.1.0" }` in
`[tool.uv.sources]`. `ci.yml` and `nuk-deploy.yml` detect this (`git = "https://github.com/ekd-akd/…"` in
`pyproject.toml` / `uv.lock`) and, only then, look for a read token. Source, first hit wins:

1. **Host file `/etc/nuklaut/secrets/private-deps-token`** (first non-blank line = the token). The self-hosted
   runners (`akd-runner-1/2`) run their jobs as root and mount `/etc/nuklaut` read-only, so every job on them sees
   this file. No GitHub secret is needed in any consuming repo. The file is delivered by hand on the box (see
   `ekd-akd/infra`, `docs/runner-private-deps.md`); nuk's `sopsFile` decrypts only into `/run/nuklaut` on the host,
   which the runner containers do not mount.
2. Secrets `ORG_PAT` / `SUBMODULE_TOKEN` (for GitHub-hosted runners or boxes without the file). Callers pass them with
   `secrets: inherit`. On the org's Free plan an org-level secret is not delivered to private repos (checked: it arrives
   empty), so this needs a repo-level secret in the consumer.

What each workflow does with the token:

- **`ci.yml`** sets git credentials for `github.com/ekd-akd/` through job-scoped `GIT_CONFIG_*` variables before
  `uv sync` runs. Nothing is written to `~/.gitconfig`, so it cannot outlive the job on the self-hosted runner.
  Private repos must call it with `runs-on: '["self-hosted", "akd"]'` to see the host file.
- **`ci.yml`, input `auth-registry: true`** (opt-in, default off) additionally clones `ekd-akd/oauth` (depth 1) with those
  credentials and exports `AKD_AUTH_REGISTRY` (path of `auth-registry.yaml`) for the test run, so a service can test its auth
  defaults against the registry (`akd_auth.registry`). It fails closed: no credentials, no clone, or an empty file fails the job.
- **`nuk-deploy.yml`** passes the token to `docker build` as BuildKit secret `github_token`. The Dockerfile reads it
  with `RUN --mount=type=secret,id=github_token` in the *same* `RUN` that runs `uv sync`, and must not persist it
  (no `git config --global`, no `ARG`/`ENV`); use `GIT_CONFIG_*` variables inside that one command.

Without a token, or in repos without such a dependency, the steps are skipped and behaviour is unchanged.
Dependabot runs get no org secrets and run on GitHub-hosted runners, so Dependabot PRs on repos with a private
dependency fail `uv sync`.

## Community-health defaults

`CONTRIBUTING.md`, `CODE_OF_CONDUCT.md`, `SECURITY.md`, `SUPPORT.md`, the issue forms in
`.github/ISSUE_TEMPLATE/`, and `.github/PULL_REQUEST_TEMPLATE.md` are inherited by every
repo in the org that doesn't ship its own.
