# Changelog: Cellmate MV2 extension

## Unreleased (branch `impl/sitemap-schema-migration`)

The sitemap moves to OpenAPI, GitLab policies are written against named
actions, and request matching moves into one shared library. Several of these
changes alter which requests are blocked, allowed or sent without cookies; they
are listed under [Enforcement behaviour](#enforcement-behaviour).

### Upgrade notes

- **Re-save each domain's policy after updating.** A saved policy keeps the
  targets compiled when it was saved. Older payloads still load: the stored
  `sitemap` is used for their condition targets. But they keep the old
  behaviour, for example blocking every unpermitted operation, until the policy
  is saved again on the policy page.
- **GitLab is enforced on the local container.** `DOMAIN_ORIGINS` in
  `sitemapLib.js` maps `gitlab.com` to `http://localhost:8930`, so requests to
  real gitlab.com are no longer covered by the GitLab policy. Remove the
  mapping to target gitlab.com again.
- **Rules now name actions from `actions.json`.** Rules written against the old
  sitemap's names (e.g. `ModifyUser`, `GetCurrentUser`, `ListAllProjects`,
  `AddIssueEmojiReaction`) must be updated. A name not in `actions.json` is
  treated as a raw operationId.

### Sitemap and actions

- **New `sitemapLib.js`.** It holds the sitemap normalisation, target
  computation, compilation and request matching formerly duplicated in
  `edit.js` and `background.js`. It is loaded before `background.js`
  (`manifest.json`), `edit.js` (`edit.html`) and `taskInput.js`
  (`taskInput.html`), and exposed as `CellmateSitemap`.
- **OpenAPI sitemaps.** Both OpenAPI 3 sitemaps and the legacy flat-array
  sitemap are accepted.
  - The policy page uses `sitemap_complete.json` when a domain has one,
    otherwise `sitemap.json`.
  - Path parameters, `{*}` globs, request-body args and GraphQL root fields
    (`x-graphql`) are read from the operations.
- **New `resources/gitlab.com/sitemap_complete.json`.** The full GitLab 18.8
  route inventory: 4,045 paths and 4,922 operations, with generated
  operationIds such as `post__namespace_id_project_id_deploy_keys`.
- **`resources/gitlab.com/sitemap.json` is now an OpenAPI subset** of
  `sitemap_complete.json`. It holds exactly the operations behind
  `actions.json`, each copied unchanged, and is marked
  `info.x-subset-of: "sitemap_complete.json"`. The legacy 52-entry version
  remains in git history.
- **`resources/amazon.com/sitemap.json` is now OpenAPI.**
  - The four operations become `BuyNow`, `ViewCart`, `CheckoutCart` and
    `PlaceOrder`, and the Amazon rules use these names.
  - The legacy file's trailing `*` wildcards become `x-path-variants` with a
    `/{ref}` segment (query strings always match).
  - Checkout keeps its page-load restriction as
    `"x-resource-type": "main_frame"`.
  - The original is kept as `resources/amazon.com/sitemap_legacy.json`. The
    extension never loads it; the tests use it to cover the legacy format.
- **OpenAPI paths are served from `servers`.** An unmapped domain's paths
  resolve against the first `servers` URL on that domain (e.g.
  `https://www.amazon.com`), not `https://<domain>`. `DOMAIN_ORIGINS` still
  wins for a mapped domain.
- **Unenforced routes.**
  - Operations the sitemap marks as non-API (without an `x-json-form`), and
    websocket routes, are kept as unenforced: a request matching one (e.g.
    `/favicon.ico`, `/-/readiness`) is sent unchanged, whatever rules are
    selected.
  - GitLab's catch-all 404 routes are dropped, so they cannot outrank real
    routes.
- **New `resources/gitlab.com/actions.json`.** It defines 64 named actions
  (e.g. `AddDeployKey`, `GetProjectSettings`), each a description and the list
  of operationIds it covers.
  - Rules and `policy.json`'s `allowed_actions` use these names;
    `expandActions` resolves them when a policy is saved.

### Enforcement behaviour

Changes in what happens to a request:

- **The policy's `default` is honoured.** Previously every operation no
  selected rule permitted was blocked, whatever `default` said. With
  `"default": "allow_public"` (GitLab's setting) such requests are now sent
  with the Cookie header stripped. A policy without it still blocks them.
- **The most specific route wins.** Targets are sorted by specificity, so
  `/{namespace_id}/{project_id}/-/settings/repository` beats a broader glob.
  Previously the first match in build order won: blocks, then conditions, then
  stateful rules.
- **Permitted operations get explicit `allow` targets.** Previously they had
  no target and fell through; now a broader route cannot catch them first.
- **New always-allowed lists:**
  - `allowed_requests` in `policy.json`: sign-in, `/assets/*` and similar,
    now enforced; previously ignored.
  - `allowed_actions`: `PreviewMarkdown`, allowed with cookies whatever rules
    are selected.
- **GraphQL is matched per root field.**
  - One request can match several targets, one per root field. Any block
    blocks the request.
  - A GraphQL body that cannot be read or parsed is blocked.
  - Known limit: `QueryProject` also exposes nested fields such as
    `ciVariables`.
- **Stateful uses are spent all or nothing.** A request needing several uses
  is blocked, spending nothing, unless every rule involved has enough left.
  Blocks and conditions are checked first; uses are spent last. Previously a
  passing condition spent one use immediately.
- **URL matching:**
  - query strings no longer prevent a match;
  - a POST carrying a `_method` override (e.g. `_method=patch`, as Rails
    forms send) is matched as that method;
  - HEAD is matched as GET.
- **Allowed domains.** A policy's `allowed_domains` (e.g. gravatar.com) now
  pass the gate that blocks domains outside the task. The domain check applies
  `DOMAIN_ORIGINS`.
- **Smaller payload.** Condition targets now carry their own arguments when
  saved, so the payload no longer stores the whole sitemap.

### GitLab policies (rules)

- **New rules:**
  - `read_project_settings`: the project settings pages (general, repository,
    merge requests, CI/CD, integrations, monitor, packages, analytics, usage
    quotas). It does not include CI/CD variable values, runner registration,
    access tokens or webhook logs.
  - `read_project_deploy_token`: the project and group Repository settings
    pages, where deploy tokens are listed. Token secrets are only shown at
    creation.
  - `create_project_issue_restricted_type`: a condition rule that limits
    which work item types `CreateIssue` may create (default: Issue). It is
    backed by the new `functions/gitlab_restrict_work_item_type.js`.
- **Widened rules:**
  - `read_user` / `write_user` now cover profile preferences
    (`GetPreferences`, `EditPreferences`).
  - `read_user_personal_access_token` now also covers project and group
    access tokens.
- **New `access` field.** Every rule now has `"access": "read"` or
  `"access": "write"`.
- **`write_user` is now `"sensitive": true`.** It can change the profile's
  email.
- **Formatting.** Rule files and `policy.json` were reformatted; rules
  reference action names.

### Policy selection page (`edit.html`, `edit.js`)

- **Badges.** Each policy shows its name in bold, followed by **Read** /
  **Write** and, where set, **Sensitive** badges.
- **Default selection.** A domain with no saved policy starts with every
  policy not marked sensitive selected; for GitLab: `read_project`,
  `read_repository`, `read_project_issue` and `read_user`. A saved domain
  keeps its saved selection.
- **Preset buttons.** **Select defaults** and **Select all reads** each select
  exactly their set and clear the rest. Select all reads includes sensitive
  reads.

### Popup

- **Agent mode persists.** After saving a policy and entering agent mode,
  reopening the extension shows the agent-mode page instead of the task input
  page, including after an extension reload.
- **Stop.** The Stop button switches back to the task input page once user
  mode is stored.
- **Mapped domains.** The task page shows a mapped domain with its target
  (e.g. `gitlab.com → localhost:8930`) and maps an extracted
  `localhost:8930` back to `gitlab.com`.

### Diagnostics

- **Decision log.** Blocked requests, and requests sent without cookies, are
  recorded with the operations that decided them: the latest 500, in storage
  under `__cellmate_decision_log__`.
  - Run `cellmateDecisionSummary()` in the background console to list them;
    `cellmateClearDecisionLog()` empties the log.
- **Console line.** Requests sent without cookies are logged as
  `Not permitted, sending without cookies: …` with their operations.

### Tests

- **New suite.** `tests/sitemap_schema/run.mjs` (`node --test`) covers the
  library, every GitLab rule, the named actions, the checks that
  `sitemap.json` is a true subset of `sitemap_complete.json`, and that each
  rule's `access` matches its name.
