# did-root-auth — MVP orchestration

## 1. Purpose

[`spec.md`](spec.md) says what the MVP is. [`plan.md`](plan.md) splits it into phases with tests. This document says **how the phases get done**: which agent does each step, what credentials it has, which tools and hosts it uses, what each step must pass before the next one starts, and where a person is still needed.

It replaces manual setup and deployment runbooks. Anything a runbook would tell a person to click is either turned into code in this repository, done by an agent behind an approval, or listed here as an operator step.

**Operator** means the person who owns the project and holds final authority.

## 2. Principles

1. **Repeatable steps run in code, judgment runs in agents, and authority stays with the operator.** Builds, tests, and deploys are CI jobs or host auto-deploys, not agent actions. Agents write code, review it, and investigate. The operator makes decisions, holds secrets, and approves production changes.
2. **No one approves their own change.** Two writers review each other's pull requests, and GitHub enforces that the approval comes from someone other than the author and the last pusher (§6.1). What an agent can reach is set by its token, not by which tools an MCP server happens to expose, so an agent with full shell access can do whatever its token allows (§8).
3. **State lives in git.** Phase status and evidence are recorded in `plan.md` and CI artifacts. Chat (Slack, later a did-chat room) carries notifications and conversation, never the record. Any agent can be restarted and rebuild its view from the repository.
4. **Agents never see secret values.** The operator enters secrets into each host's secret store. Configuration in the repository names secrets but never contains them.
5. **Control flows through GitHub, not chat.** Agents act on GitHub events (pull requests, checks, CI results) and on work given to them by the operator (later the orchestrator), never on instructions posted in a chat channel by anyone other than the operator. This keeps a chat channel from becoming a way to give agents orders.
6. **Automate one link at a time** (§12). Each stage runs for a while before the next is switched on.

## 3. The first slice needs no cloud host

Deterministic acceptance runs on `deploy/local`: did-login, the test integration, PostgreSQL, test clients, a pinned Keycloak for the early P2B and full P6A OIDC proofs, and an optional second did-login deployment. Full AC-3 acceptance additionally requires real OMAChain test-network evidence (plan P2A-06, P8-07), configured RPC access and fixtures supplied by an authorized owner. Local mocks do not satisfy that gate, and this plan authorizes no public-network attestation writes or funding. CI can run the local stack and a separately enabled network job; missing network evidence leaves full acceptance pending. did-chat’s Matrix environment remains separate (spec D17).

| Needed for | Hosts |
|---|---|
| First slice (spec §16) | GitHub (repository, Actions, rulesets), Slack (notifications) |
| Staging (after the slice) | Adds the homeserver VM host (§7.2), DNS (§7.4), and a container registry mirror (§7.6) |
| App-side services (wake gateway, Sygnal) | Adds Render (§7.3) |
| Client packages | Adds crates.io, npm, the Kotlin package repository, and GitHub Releases (§7.5) |
| Production | The same hosts as staging, with production settings and the operator's approval (§6) |

## 4. Roles

More agents can be started at any time. The roles below fix what each kind of agent may do; how many of each run at once is a scheduling choice (§5.4).

Each agent is one computer with one GitHub account, whatever harness runs on it.

| Role | Account and computer | Does | Cannot |
|---|---|---|---|
| **Operator** | The person, `alftom` | Decides open questions; enters secrets; does one-time host setup; approves production deploys and agent actions on hosts; runs tests only a person can run; picks and starts work until an orchestrator does | Approve a pull request authored as `alftom` (GitHub never counts an author's own approval) |
| **Writer A** | The operator's computer, as `alftom` | Writes the initial did-root-auth code, one plan phase per pull request; reviews and approves Writer B's pull requests | Approve its own pull requests |
| **Writer B (Prosper)** | Its own computer, as `alftom-mpas-writer`, with a classic write token | Reviews and approves Writer A's pull requests; later also writes phases | Approve its own pull requests |
| **Marvin** | Its own computer, as `alftom-mpas1`, with a classic read token | Optional advisory reviews | Approve in a way that counts (its account has read access), push, or merge |
| **Orchestrator** (later) | Undecided | Picks phases whose entry criteria are met, assigns them, follows each pull request through CI and review, and asks the operator when a step needs a person | Write code, approve, merge, deploy, or touch secrets |
| **Tester, Ops** | Undecided, with testing and deployment (OD8) | Tester: scenario tests against staging or the product. Ops: incidents, and host changes proposed through MPAS | Change code; change hosts without the operator's approval |
| **CI** (GitHub Actions) | GitHub-hosted runners | Builds; runs unit, conformance, and stack tests; later mirrors images, deploys, and publishes packages | Anything outside its workflow files |

Writer A and the operator share the `alftom` account. A pull request from Writer A can therefore be approved only by Writer B. A pull request from Writer B can be approved by Writer A or by the operator in a browser, and GitHub cannot tell those two apart.

Phases that touch signature verification or account operations (spec §6, §7) also get an advisory review from Marvin and a read by the operator before they merge.

## 5. How a phase runs

### 5.1 The loop

1. **Pick.** The operator (later the orchestrator) finds phases in `plan.md` whose entry criteria are met and whose dependencies have merged, and gives each to a writer. If a phase reaches an open decision (spec §17), it stops for the operator.
2. **Implement.** The writer implements the phase on its own branch and opens a pull request that includes the code, the phase's tests, and an updated status line in `plan.md`. It requests a review from the other writer.
3. **Check.** CI runs on the pull request: build, unit and conformance tests, and the `deploy/local` stack tests for that phase. A failure goes back to the author.
4. **Review.** The other writer's computer polls GitHub for review requests (V6). Once CI passes, it reviews the pull request (§5.2) and approves it or requests changes with reasons, which go back to the author.
5. **Merge.** When CI passes and the other writer has approved the latest push, the author merges, or turns on auto-merge when it opens the pull request. GitHub enforces the gate (§6.1), so who presses merge does not matter.
6. **After merge.** CI runs the full suite on `main`. Deploying and testing beyond CI are undecided (OD8).
7. **Human steps.** If the phase has tests only a person can run, the operator runs them and records the result in `plan.md` through a small pull request.
8. **Exit.** When the exit criteria hold, the phase is done; return to step 1.

For did-root-auth's first phases, Writer A writes and Prosper reviews.

### 5.2 What the reviewer checks

The reviewer works from a fresh context: the spec, the phase's section of `plan.md`, the diff, and CI's results, never the author's conversation. Ideally it runs a different model from the author's, so the two don't share blind spots.

- Every test the phase lists in `plan.md` exists, runs in CI, and passes. The reviewer reads CI's results itself and never relies on the author's account of them.
- No test listed in the plan was weakened, skipped, or deleted.
- The change matches the spec's normative text and decisions (spec §3), and adds nothing the spec leaves to later work.
- The phase's exit criteria hold.
- The pull request touches only what the phase needs.

The review's text lists each item with pass or fail, so a request for changes gives the author a concrete list.

### 5.3 Limits and escalation

- **Review rounds:** after three requests for changes on one pull request, the phase stops and goes to the operator.
- **CI rounds:** after five failed CI runs in a row on one pull request, the same.
- **Open decisions:** any phase that would decide something listed in spec §17 stops for the operator.
- **Spec changes:** a phase that finds the spec wrong or incomplete stops. The author describes the problem in the pull request, and the operator changes the spec.
- **Stopping everything:** the operator can stop either writer, or revoke Prosper's token, which removes its access at once.

### 5.4 Running phases in parallel

Phases can run in parallel when `plan.md` marks them independent: neither depends on the other, and they change different crates or directories. Each parallel phase gets its own branch. Phases that change the same files run one after another. With two writers, each can implement one phase while reviewing the other's, and each reviews in the order pull requests pass CI.

## 6. Gates

| Gate | Enforced by | Passed when |
|---|---|---|
| Merge to `main` | Repository ruleset (§6.1) | A pull request; CI checks pass; the latest push approved by a writer other than its author and its pusher |
| Deploy to staging | CI on merge to `main` | The merge itself |
| Deploy to production | GitHub Environment `production` with the operator as required reviewer (§6.3) | The operator approves the deployment job |
| Agent action on a host (deploy, environment change, VM change, DNS) | MPAS policy on the host's bridge | The operator approves in the configured approval client |
| Release of a client package | Ruleset on tags: only the operator can create release tags | The operator pushes the tag; CI publishes |

Production deploys that CI performs use GitHub's own environment approval. Actions an agent performs through a host's MCP tools use MPAS. The split follows who acts: CI or an agent.

### 6.1 Ruleset on `main`

- Pull request required; no direct pushes.
- Required checks: CI's jobs.
- One approving review required. GitHub never counts an author's approval of their own pull request.
- Approvals are dismissed when new commits are pushed, and the most recent push must be approved by someone other than whoever pushed it. A reviewer that pushes a fix into the other writer's pull request therefore cannot approve it.
- Anyone with write access can approve. Today that is `alftom` and `alftom-mpas-writer`; giving another account write access adds another possible approver.
- **No bypass for anyone, including `alftom`,** even though it is an admin. Bypassing means editing the ruleset in GitHub's settings, which the operator does in a browser and the audit log records. Writer A pushes over SSH, which cannot change settings.

### 6.2 Protecting CI and test fixtures

- **CI:** Prosper's classic token should not have the `workflow` scope. Without it, GitHub refuses any push that adds or changes files under `.github/workflows`, even on a branch, so Prosper cannot weaken checks or add a workflow that reads secrets (V3).
- **Spec, CI, and fixtures:** a pull request that changes the spec, `.github/`, `conformance/` (signature fixtures and test vectors, which define correct behavior), or production configuration in `deploy/` says so in its description, and the operator reads it before it is approved. A `CODEOWNERS` rule can't enforce this while the operator's account is also a writer, because GitHub never lets an author approve their own pull request.

### 6.3 Deploy environments

Undecided with deployment (OD8). If deploys run from CI:

- **`staging`:** usable only by workflows on `main`. Deploys automatically after each merge.
- **`production`:** usable only by workflows on `main` or release tags, with the operator as required reviewer.

Secrets a deploy needs (§9) belong to the environment, not to the repository, so a workflow running on a pull request branch cannot read them.

## 7. Hosts and their MCP servers

Researched on 2026-11-11. Apart from GitHub, the hosts used for testing and deployment are undecided (OD8). This section records what each candidate's MCP server can do, so the decision can be made on facts. "Agent use" says how agents would touch each host. Wherever a host's MCP server can change things, agents reach it only through an MPAS bridge with operator approval, or not at all.

### 7.1 GitHub

**Used for:** the repository, pull requests, Actions CI, rulesets, releases, and possibly the container mirror (§7.6).

**Official MCP server** (`github/github-mcp-server`; hosted at `https://api.githubcopilot.com/mcp/` or run locally):
- Default toolsets: `context`, `repos`, `issues`, `pull_requests`, `users`. Optional toolsets include `actions` (`actions_list`, `actions_get`, `actions_run_trigger` for running a workflow, `get_job_logs`) and `governance` (`create_repository_ruleset`, `repository_ruleset_read`).
- Read-only mode (`--read-only`) drops every write tool.
- **Cannot:** create check runs or commit statuses (it only reads them through `pull_request_read`), create releases, or manage Actions secrets or environments.
- The MPAS GitHub bridge (in production) covers the 44 default-toolset tools and gates `merge_pull_request` and other mutations. It does not include the `actions` or `governance` toolsets.

**Agent use:**
- The writers use `git` and the MCP server with their own credentials. Approving or requesting changes is `pull_request_review_write`. The `actions` toolset reads CI results and logs.
- Marvin reads through the MCP server. With read access, its reviews are advisory.
- The writers use their tokens directly, not through the MPAS bridge, so MPAS does not gate their GitHub actions (§8).
- Rulesets and environments are set by the operator, once.

### 7.2 Homeserver VMs: Google Cloud Compute Engine (candidate, OD1)

**Would be used for:** the homeserver bundle (did-chat spec §10.4) for staging, then production. Compute Engine matches the decision already made for MPAS deployments to standardize on VMs on Google Cloud. did-chat spec §10.4 allows any Linux VM; this is the leading candidate.

**Official MCP server:** Google's managed remote server at `https://compute.googleapis.com/mcp`. Its 29 tools (from its `tools/list`, 2026-11-11):
- Change: `create_instance`, `delete_instance`, `start_instance`, `stop_instance`, `reset_instance`, `set_instance_machine_type`.
- Read: instances, disks, images, machine types, instance templates, managed instance groups, snapshots, reservations, commitments, and zone operations.
- **Cannot:** run commands on a VM (no SSH or exec), manage firewall rules, networks, DNS, IAM, or secrets. It therefore **cannot deploy containers**.

**Other Google servers that may matter:** managed remote servers for Cloud SQL for PostgreSQL (if PostgreSQL is managed rather than a container), Cloud Storage (backups), and Cloud Resource Manager. Open-source servers run locally: the gcloud CLI server (runs `gcloud` commands) and the Observability server (logs and metrics).

**How deploys work instead:** a CI job in the `staging` or `production` environment authenticates to Google Cloud with **Workload Identity Federation**. GitHub's short-lived OIDC token is exchanged for Google credentials, so **no Google key is stored in GitHub**. The federation trusts only this repository's `main` branch and its environments. The job reaches the VM through Identity-Aware Proxy and runs `docker compose pull && docker compose up -d` with the pinned image digests from `deploy/`.

A pull-based alternative, where a job on the VM watches for new release tags, also needs no credential outside the VM (OD2).

**Agent use:**
- Ops and Tester read instance state through the managed server, and logs through the Observability server, with a read-only service account.
- No agent changes Compute Engine in the MVP. MPAS has no Compute Engine bridge yet. Resizing or restarting a VM is an operator step until one exists.

### 7.3 Render (app-side services, after the slice)

**Used for:** Sygnal and the wake gateway (did-chat spec §10.4), which are stateless HTTP services.

**Official MCP server** (hosted by Render; OAuth or API key):
- Can create web services, static sites, cron jobs, Render Postgres, and Key Value; list and inspect services; **trigger deploys**; **update environment variables**; read logs and metrics; run read-only SQL.
- **Cannot:** delete resources, scale services, or create image-backed services. Sygnal ships as a container image, so its service is created once by hand or from a Blueprint.
- Render warns that it cannot guarantee sensitive values, such as connection strings, stay out of the agent's context.
- The MPAS Render bridge is **Implemented** (end-to-end execution not yet validated). It gates resource creation, deploys, environment updates, workspace changes, and SQL.

**Agent use:**
- Deploys happen through Render's auto-deploy from `main`. A `render.yaml` Blueprint in `deploy/` describes the services; secrets are declared with `sync: false` and entered by the operator in Render.
- Ops reads logs and metrics. A manual redeploy or environment change by an agent goes through the MPAS bridge.
- Agents never set secret values through `update_environment_variables`.
- did-chat would be the bridge's first real end-to-end use.

### 7.4 DNS

**Used for:** the homeserver's server name and `/.well-known/matrix/server` delegation (did-chat spec §10.4). The domain is did-chat's open decision O8.

The participating operator records the authoritative DNS provider for its chosen domain in its deployment inventory.

- **GoDaddy's official MCP server** is read-only domain search. It cannot change DNS records. Only community servers can.
- **Cloudflare's official MCP server** (`https://mcp.cloudflare.com/mcp`) covers the whole Cloudflare API, DNS included. By default it exposes two tools, `search` and `execute`, where `execute` runs code against the API. An approval policy can't tell a read from a deletion by tool name, so for gated agent use the per-endpoint mode (reported as `?codemode=false`) is needed.

**Proposed (OD5):** put the O8 domain on Cloudflare DNS. DNS changes are rare and high-impact, so they stay operator steps. If an agent ever makes them, it does so through MPAS with a token limited to that one zone.

### 7.5 Package registries (client packages, after the slice)

**Used for:** `did-sig` and other crates on crates.io, the agent binary on npm, the Kotlin bindings (Gradle publishing; the repository is still to be chosen), and the Swift XCFramework attached to GitHub Releases (spec §14.1; did-chat spec §10.1).

**MCP:** none needed. CI publishes when the operator pushes a release tag (§6). For crates.io and npm, CI uses trusted publishing, where the registry accepts GitHub's OIDC token in place of a stored API token. Registries without it get a token stored in the `production` environment.

### 7.6 Container registry mirror

**Used for:** copies of the pinned Synapse, MAS, Sygnal, and PostgreSQL images (spec §14.2; did-chat spec §10.2). Either the GitHub Container Registry or Google Artifact Registry, next to the VMs (OD6).

**MCP:** none needed. A CI job copies each newly pinned digest when `deploy/` changes.

### 7.7 Slack

**Used for:** a private channel that shows pull requests, reviews, and CI results; where the orchestrator, once there is one, posts assignments and checklists for human steps; and where the operator follows along.

- **Slack's official MCP server** (`https://mcp.slack.com/mcp`) can search, read and send messages, and manage canvases, lists, and files. It authenticates as a **user**, through OAuth with user-token scopes, and only internal or directory-published apps may use it, with workspace admin approval. An agent using it would act as a Slack user, normally the operator, so messages would not show which agent sent them.
- **The archived reference Slack server** uses a bot token and has 8 tools. MPAS's Slack bridge is built on it and is **Implemented**.
- **Claude in Slack** starts Claude Code sessions from @mentions in channels where it was invited.

**Proposed (OD7):** subscribe the channel to the repository with GitHub's own Slack app, so pull requests, reviews, and CI results appear there with no agent involved. Any agent that needs to post more gets its own internal Slack app with a bot token limited to posting in this channel, so each message shows which agent sent it.

Following principle 5, **no agent takes instructions from the channel**. The operator instructs the orchestrator directly, through its session, and the orchestrator reads review results from GitHub, not from Slack. Once the first slice works, the channel can move to a did-root-auth room, where each agent's identity is a verified Matrix account rather than a Slack bot.

## 8. Credentials

| Role | Account | Credential | Reaches |
|---|---|---|---|
| Operator and Writer A | `alftom` (admin) | The SSH key on the operator's computer for `git`; the person's browser session for settings | Every repository `alftom` can reach. SSH pushes cannot change settings, and the ruleset still applies to them |
| Writer B (Prosper) | `alftom-mpas-writer` | Classic token, write, without the `workflow` scope (V3) | Every repository the account can write to, not only did-root-auth |
| Marvin | `alftom-mpas1` | Classic token, read | Every repository the account can read |
| CI | — | `GITHUB_TOKEN` per workflow; OIDC federation to cloud hosts, if used (§7.2) | This repository |

**These tokens bypass MPAS.** The agents use their GitHub tokens directly, not through MPAS's credential adapter, so MPAS policy does not apply to what they do on GitHub. The security boundary is each token's reach. A classic token reaches every repository its account can, with the account's role in each. To keep that small:

- Give each agent account access only to the repositories it works on, and no organization-wide role.
- Where narrower reach is needed, replace a classic token with a fine-grained token limited to selected repositories, if the organization allows it (V5).
- In a repository where MPAS is meant to gate an action, such as merges, the agent must hold no direct token for that repository. The token lives in MPAS's credential adapter instead.

The two writers never share a computer or a token. If they did, one agent could approve its own work. This is the same reasoning as MPAS's one-component-per-machine rule.

## 9. Secrets

| Secret | Lives in | Who can use it |
|---|---|---|
| MAS and any required Synapse admin credential | Only for did-chat’s complete personal-session fallback; supplied to did-login alone on the homeserver VM (did-chat MVP spec §13.2) | did-login |
| Provider token-signing and subject-derivation secrets | The did-login host’s protected secret store; backed up with account-ID reservations and stored subject mappings (spec §7.12) | did-login |
| Database passwords, Synapse signing key, MAS keys | The homeserver VM, on an encrypted data disk | The homeserver bundle |
| Sygnal's Apple push credentials | Render secret environment variables | Sygnal |
| Package registry tokens (only where trusted publishing is unavailable) | GitHub `production` environment | Release workflows |
| Google Cloud access | No stored secret: OIDC federation | `staging` and `production` workflows on `main` |
| Marvin's classic read token | Marvin's computer | Marvin |
| Prosper's classic write token | Prosper's computer | Prosper |
| Slack bot tokens | Each agent's own environment | That agent |
| Local and CI test credentials | Generated per run by `deploy/local` | Tests only |

Nothing in this table is committed. Configuration in `deploy/` and `render.yaml` names these secrets and leaves their values to the host.

## 10. Test tiers

| Tier | Where | Run by | Covers |
|---|---|---|---|
| 1. Unit and conformance | CI | CI | `did-sig` fixtures (spec §16 item 2), crate unit tests |
| 2. Local stack | Development host and CI, on `deploy/local` | Writer locally; CI after push | Deterministic AC-1 to AC-12 and §16.1 coverage, including the test integration and Keycloak P2B/P6A proofs; AC-3 also requires the network gate below |
| 2N. Network admission | Network-enabled development host or CI job, local did-login and OMAChain test network | Runnable tests; authorized fixture owner provides external setup | Plan P2A-06 and P8-07, required for full AC-3 acceptance; fixtures, RPC and supported proofs cannot be replaced by local mocks |
| 3. Staging | Staging VM with real TLS, delegation, and the federation allowlist | Tester (scripts), CI (smoke tests) | Federation between two real homeservers, token lifetimes in real time, restarts and backups |
| 4. Product | Real apps and agent hosts | Tester where it can drive them (iOS simulator, agent hosts); the operator otherwise | iOS app sign-in through the shared core; agent wake-up (outside this spec, D14) |

The first slice requires tiers 1, 2 and 2N. Local tests are reproducible without operator interaction; the network gate needs separately authorized fixture setup and RPC availability. Tiers 3 and 4, and who runs them, remain undecided along with deployment (OD8).

## 11. What `plan.md` must contain for this to work

Each phase in `plan.md` has:

- **ID and dependencies:** which phases must merge first, and whether it can run in parallel (the crates or directories it changes).
- **Entry criteria.**
- **Tests:** a table with a **Runs** column set to `CI`, `Tester`, or `Operator`.
- **Exit criteria:** written so the reviewer can check each one.
- **Evidence:** where proof is recorded (a CI job name, an artifact, or a note in the status line).
- **Status line:** updated by the author in the phase's pull request.

Phase 0 is the setup this document describes (§12, stage 1).

## 12. Rollout

| Stage | What is switched on | Operator still does |
|---|---|---|
| 1. Phase 0 | The repository, CI with the `deploy/local` stack job, and the ruleset, after the checks in §13 pass on a throwaway repository | Everything else |
| 2. Cross-review | Writer A writes; Prosper reviews every pull request when asked, by polling for review requests | Picks phases and starts Writer A |
| 3. Two writers | Prosper also implements phases, and Writer A reviews them | Assigns phases to each writer |
| 4. Orchestrator | An agent picks phases, assigns them, and follows pull requests | Answers escalations and open decisions |
| 5. Testing and deployment | Whatever OD8 decides: staging, deploys, Tester and Ops | Approves production; runs operator-only tests |
| 6. Own channel | The Slack channel moves to a did-chat room | The same as stage 5 |

## 13. Assumptions to verify in Phase 0

| # | Assumption | How to check |
|---|---|---|
| V1 | Requiring approval of the most recent push by someone other than its pusher stops a writer that pushed into the other's pull request from approving it. | On a throwaway repository, push a commit to Writer A's pull request as Prosper, then approve as Prosper, and confirm the merge stays blocked. |
| V2 | With an empty bypass list, the ruleset blocks `alftom`, an admin, from pushing to `main` directly. | Push to `main` from the operator's computer and confirm it is refused. |
| V3 | Prosper's classic token lacks the `workflow` scope, so GitHub refuses its pushes that change `.github/workflows`. | Read the token's scopes from the `X-OAuth-Scopes` header of any API response, then try such a push on the throwaway repository. |
| V4 | GitHub Environment required reviewers are available for this repository's visibility and plan. Only needed if deploys run from CI (OD8). | Create the `production` environment and look for the setting. |
| V5 | Fine-grained tokens can be used on the project repositories by the agent accounts. GitHub generally limits outside collaborators to classic tokens on organization repositories, so the accounts may need to be organization members, and the organization must allow fine-grained tokens. Only needed if a classic token is replaced (§8). | Create a fine-grained token with the repository organization as resource owner. |
| V6 | Prosper's harness can poll GitHub for review requests, so it doesn't depend on Slack to be woken. | Run one review end to end. |

## 14. Why no orchestration framework

A framework such as LangChain or LangGraph is for building an agent application in your own code: you host it, and the framework holds the workflow and its state. Here the workflow is already held elsewhere:

- The **graph** is `plan.md`: phases are the nodes, and entry and exit criteria are the edges.
- The **state** is git and GitHub: pull requests, checks, and CI runs.
- The **gates** are GitHub rulesets, GitHub Environments, and MPAS.
- The **agents** run in existing harnesses: Claude Code on the operator's computer and Prosper's harness.

A framework would add a service to host and secure, and another place for state to live, without adding a gate the operator relies on. Reconsider only if orchestration becomes a product feature, or if the orchestrator outgrows a Claude Code session. Even then, start with the Claude Agent SDK before a general framework.

## 15. Open decisions

| # | Decision | Recommendation |
|---|---|---|
| OD1 | Host for the homeserver VMs. | Part of OD8. Leading candidate: Google Cloud Compute Engine, matching the MPAS VM decision. |
| OD2 | How a deploy reaches the VM. | Part of OD8. CI with OIDC federation and Identity-Aware Proxy (§7.2); pull-based if federation proves awkward. |
| OD3 | Who writes and who approves. | **Decided 2026-11-11:** the operator's computer (`alftom`) writes the initial code. Prosper (`alftom-mpas-writer`) reviews it, and later writes too. Each writer approves the other's pull requests. |
| OD4 | Marvin's role on did-root-auth. | Advisory reviews only while its account has read access. It has no part in the merge gate. |
| OD5 | DNS provider for the O8 domain. | Cloudflare. DNS changes stay operator steps. |
| OD6 | Container registry for mirrors. | Google Artifact Registry if OD1 is Google Cloud; otherwise the GitHub Container Registry. |
| OD7 | How agents use Slack. | GitHub's Slack app for events. A post-only bot token for any agent that needs to post more. Instructions never go through the channel. |
| OD8 | Who tests and deploys, and where. | **Undecided (2026-11-11).** §6.3, §7.2–7.6, and §10 tiers 3–4 record the options. |

## References

Researched 2026-11-11.

- GitHub MCP server: https://github.com/github/github-mcp-server
- Compute Engine remote MCP server: https://docs.cloud.google.com/compute/docs/reference/mcp (tool list taken from its `tools/list` endpoint)
- Google's MCP servers: https://github.com/google/mcp
- Render MCP server: https://render.com/docs/mcp-server
- Slack MCP server: https://docs.slack.dev/ai/slack-mcp-server/
- Cloudflare MCP server (Code Mode): https://blog.cloudflare.com/code-mode-mcp/
- GoDaddy MCP server: https://developer.godaddy.com/docs/api-users/mcp
- Claude Code in Slack: https://code.claude.com/docs/en/slack
- MPAS application bridges and their status: `mpas-applications/ROADMAP.md`
