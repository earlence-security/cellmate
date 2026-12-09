// Tests for the OpenAPI sitemap migration of the MV2 extension.
//
//   node --test tests/sitemap_schema/run.mjs
//
// Loads cellmate_mv2/cellmate/sitemapLib.js for the unit tests, and runs the
// real background.js in a VM with a fake `chrome` for the enforcement tests:
// policies are built the way edit.js builds them, stored, and requests are
// fed to the captured onBeforeRequest / onBeforeSendHeaders listeners.

import { test, describe } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs";
import path from "node:path";
import vm from "node:vm";
import { fileURLToPath } from "node:url";

const HERE = path.dirname(fileURLToPath(import.meta.url));
const EXT = path.resolve(HERE, "../../cellmate_mv2/cellmate");
const read = (p) => fs.readFileSync(path.join(EXT, p), "utf8");
const readJson = (p) => JSON.parse(read(p));

// In this realm, so results compare with plain objects in assertions.
vm.runInThisContext(read("sitemapLib.js"), { filename: "sitemapLib.js" });
const S = globalThis.CellmateSitemap;

const GITLAB_SPEC = readJson("resources/gitlab.com/sitemap_complete.json");
const GITLAB = S.normalizeSitemap(GITLAB_SPEC, "gitlab.com");
const GITLAB_ACTIONS = readJson("resources/gitlab.com/actions.json");
// Requests go to the local GitLab container that gitlab.com is mapped to
// (DOMAIN_ORIGINS); stored URLs may still say gitlab.com.
const GL = "http://localhost:8930";

// ── Policy building, as edit.js does it ──────────────────────────────────────

function loadRules(domain) {
  const rulesMap = {};
  for (const f of readJson(`resources/${domain}/rules/index.json`)) {
    rulesMap[f.replace(/\.json$/, "")] = readJson(`resources/${domain}/rules/${f}`);
  }
  return rulesMap;
}

function buildPayload(domain, sitemap, selected, paramValues = {}) {
  const template = readJson(`resources/${domain}/policy.json`);
  const rulesMap = loadRules(domain);
  const policy = JSON.parse(JSON.stringify(template));
  policy.rules = selected.map((slug) => {
    const rule = JSON.parse(JSON.stringify(rulesMap[slug]));
    if (rule.effect === "condition") {
      for (const p of Object.keys(rule.condition.parameters)) {
        rule.condition.parameters[p] = paramValues[slug]?.[p] ?? rule.condition.parameters[p].default;
      }
    }
    return rule;
  });
  const actionsFile = path.join(EXT, `resources/${domain}/actions.json`);
  const actions = fs.existsSync(actionsFile) ? readJson(`resources/${domain}/actions.json`) : {};
  const out = S.computeTargetRequests(policy, sitemap, rulesMap, selected, paramValues, actions);
  return { policy, selected_rule_slugs: selected, ...out };
}

// ── Background page harness ──────────────────────────────────────────────────

function loadModuleDefault(file) {
  const src = fs.readFileSync(file, "utf8").replace(/export\s+default\s+/, "return ");
  return new Function(src)();
}

function startBackground(storage) {
  const listeners = {};
  const on = (name) => ({ addListener: (fn) => { listeners[name] = fn; } });
  const store = JSON.parse(JSON.stringify(storage));
  const quiet = { log() {}, warn() {}, error() {}, info() {} };
  const chrome = {
    runtime: {
      id: "testext", lastError: null,
      onStartup: on("onStartup"), onInstalled: on("onInstalled"),
      getURL: (p) => `chrome-extension://testext/${p}`,
      connectNative: () => ({ onDisconnect: on("nativeDisconnect"), postMessage() {}, disconnect() {} }),
    },
    browserAction: { setPopup() {} },
    storage: {
      onChanged: on("storageChanged"),
      local: {
        get(keys, cb) {
          if (keys === null) return cb(JSON.parse(JSON.stringify(store)));
          const ks = Array.isArray(keys) ? keys : [keys];
          cb(Object.fromEntries(ks.filter((k) => k in store).map((k) => [k, JSON.parse(JSON.stringify(store[k]))])));
        },
        set(obj, cb) { Object.assign(store, JSON.parse(JSON.stringify(obj))); cb?.(); },
        remove(key, cb) { delete store[key]; cb?.(); },
      },
    },
    webRequest: {
      onBeforeRequest: on("beforeRequest"), onBeforeSendHeaders: on("beforeSendHeaders"),
      onCompleted: on("completed"), onErrorOccurred: on("errorOccurred"), onBeforeRedirect: on("beforeRedirect"),
    },
  };
  const snapshots = new Map();
  const ctx = vm.createContext({ chrome, console: { ...quiet, table() {} }, URL, URLSearchParams, TextDecoder,
    Promise, Map, Set, WeakMap, setTimeout, clearTimeout });
  ctx.self = ctx;
  ctx.snapshots = snapshots;
  vm.runInContext(read("sitemapLib.js"), ctx, { filename: "sitemapLib.js" });
  vm.runInContext(read("functionExecutor.js"), ctx, { filename: "functionExecutor.js" });
  ctx.__loadFn = (p) => loadModuleDefault(path.join(EXT, p.replace("chrome-extension://testext/", "")));
  vm.runInContext(`
    async function preloadSingleFunction(p) { return __loadFn(chrome.runtime.getURL(p)); }
    function startDomMonitoring() {}
    function getCachedSnapshot(tabId, url, selector, snapshots) {
      return snapshots.get(tabId)?.[url]?.[selector] ?? null;
    }`, ctx);
  vm.runInContext(read("background.js"), ctx, { filename: "background.js" });

  let n = 0;
  const send = (method, url, { form, json, raw, type = "xmlhttprequest", tabId = 1 } = {}) => {
    const details = { requestId: String(++n), method, url, type, tabId, initiator: GL };
    if (form) details.requestBody = { formData: Object.fromEntries(Object.entries(form).map(([k, v]) => [k, [].concat(v)])) };
    const text = json !== undefined ? JSON.stringify(json) : raw;
    if (text !== undefined) details.requestBody = { raw: [{ bytes: new TextEncoder().encode(text).buffer }] };
    const res = listeners.beforeRequest(details);
    if (res.cancel || res.redirectUrl) return "deny";
    const hdrs = listeners.beforeSendHeaders({ ...details, requestHeaders: [{ name: "Cookie", value: "s=1" }] });
    return hdrs.requestHeaders.some((h) => h.name === "Cookie") ? "allow" : "allow_public";
  };
  return { send, store, snapshots, ctx, listeners };
}

// Waits for loadAllFromStorage's function preloads.
const settle = () => new Promise((r) => setTimeout(r, 0));

async function gitlab(selected, paramValues) {
  const payload = buildPayload("gitlab.com", GITLAB, selected, paramValues);
  const bg = startBackground({ "gitlab.com": payload, __cellmate_mode__: "agent" });
  await settle();
  return bg;
}

function matchOne(entries, method, url, body) {
  const r = S.matchRequest(entries, method, url, body);
  assert.equal(r.error, undefined);
  return r.matches.map((m) => m.action);
}

// Every op as an allow target, to see which op a request resolves to.
const ALL = S.compileTargets({ target_requests: GITLAB.map((e) =>
  ({ ...e, action: e.semantic_action, decision: e.unenforced ? "pass" : "allow" })) });

// ── normalizeSitemap ─────────────────────────────────────────────────────────

describe("normalizeSitemap", () => {
  test("OpenAPI ops become entries with operationId and summary only", () => {
    const e = GITLAB.find((x) => x.semantic_action === "patch_namespace_project_deploy_key");
    assert.equal(e.description, "projects/deploy_keys#update");
    assert.equal(e.url, `${GL}/{namespace_id}/{project_id}/-/deploy_keys/{id}`);
    assert.equal(e.method, "PATCH");
    assert.equal(e.match, "openapi");
    for (const k of ["category", "priority", "operationId", "summary"]) assert.ok(!(k in e), k);
  });

  test("x-also-methods adds an entry for the same op (PUT folded into PATCH)", () => {
    const methods = GITLAB.filter((x) => x.semantic_action === "patch_namespace_project_deploy_key").map((x) => x.method);
    assert.deepEqual([...methods].sort(), ["PATCH", "PUT"]);
  });

  test("non-API ops are dropped unless they are page loads", () => {
    const ids = new Set(GITLAB.map((e) => e.semantic_action));
    let page = 0, dropped = 0;
    for (const ms of Object.values(GITLAB_SPEC.paths)) {
      for (const op of Object.values(ms)) {
        if (!op?.operationId || op["x-scope"] !== "non-api") continue;
        if (op["x-json-form"]) { page++; assert.ok(ids.has(op.operationId), op.operationId); }
        else dropped++;
      }
    }
    assert.ok(page > 0 && dropped > 0);
    assert.ok(ids.has("get_namespace_project_issue"));
  });

  test("websocket subscriptions are excluded, GraphQL queries and mutations kept", () => {
    assert.ok(!GITLAB.some((e) => e.graphql?.type === "subscription"));
    const q = GITLAB.find((e) => e.semantic_action === "graphql_query_project");
    assert.deepEqual(q.graphql, { type: "query", field: "project" });
    assert.equal(q.url, `${GL}/api/graphql`);
    assert.equal(q.method, "POST");
    assert.ok(GITLAB.some((e) => e.graphql?.type === "mutation" && e.graphql.field === "workItemCreate"));
  });

  test("x-dom-args and x-body-args merge into args", () => {
    const spec = { openapi: "3.0.0", paths: { "/cart": { post: {
      operationId: "checkout", summary: "Checkout",
      "x-dom-args": { total: { type: "number", source: { type: "dom", url: "https://x.com/*cart*", selector: "#t" } } },
      "x-body-args": { qty: { type: "number", source: { type: "request_body", path: "qty" } } },
    } } } };
    const [e] = S.normalizeSitemap(spec, "x.com");
    assert.deepEqual(Object.keys(e.args).sort(), ["qty", "total"]);
    assert.equal(e.args.total.source.selector, "#t");
  });

  test("PAT create carries selectedScopes from the request body", () => {
    const e = GITLAB.find((x) => x.semantic_action === "post__user_settings_personal_access_tokens");
    assert.deepEqual(e.args.selectedScopes.source, { type: "request_body", path: "scopes" });
  });

  test("legacy array sitemaps pass through", () => {
    const amazon = readJson("resources/amazon.com/sitemap_legacy.json");
    assert.deepEqual(S.normalizeSitemap(amazon, "amazon.com"), amazon);
  });

  test("an unmapped domain's paths are served from its servers URL", () => {
    const spec = { openapi: "3.0.3", servers: [{ url: "https://elsewhere.org" }, { url: "https://www.example.com/base/" }],
      paths: { "/x": { get: { operationId: "X" } } } };
    assert.equal(S.normalizeSitemap(spec, "example.com")[0].url, "https://www.example.com/base/x");
    assert.equal(S.normalizeSitemap({ ...spec, servers: [] }, "example.com")[0].url, "https://example.com/x");
    // a mapped domain keeps its mapping, whatever servers says
    assert.ok(GITLAB.every((e) => e.url.startsWith("http://localhost:8930/")));
  });

  test("the amazon sitemap is OpenAPI, on www.amazon.com, and covers every amazon rule", () => {
    const raw = readJson("resources/amazon.com/sitemap.json");
    assert.equal(raw.openapi, "3.0.3");
    const amazon = S.normalizeSitemap(raw, "amazon.com");
    assert.ok(amazon.every((e) => e.url.startsWith("https://www.amazon.com/")));
    const ids = new Set(amazon.map((e) => e.semantic_action));
    for (const [slug, rule] of Object.entries(loadRules("amazon.com"))) {
      for (const a of rule.action) assert.ok(ids.has(a), `${slug}: ${a}`);
    }
    const checkout = amazon.filter((e) => e.semantic_action === "CheckoutCart");
    assert.ok(checkout.length > 0 && checkout.every((e) => e.resource_type === "main_frame" && e.args.cart_total_amount));
  });
});

// ── Rules ────────────────────────────────────────────────────────────────────

describe("gitlab rules", () => {
  const ids = new Set(GITLAB.map((e) => e.semantic_action));
  for (const [slug, rule] of Object.entries(loadRules("gitlab.com"))) {
    test(`${slug}: its actions expand to operationIds in the sitemap`, () => {
      const ops = S.expandActions(rule.action, GITLAB_ACTIONS);
      assert.ok(ops.length > 0);
      for (const a of ops) assert.ok(ids.has(a), a);
    });
  }
});

// ── REST matching ────────────────────────────────────────────────────────────

describe("REST matching", () => {
  const P = `${GL}/grp/sub/test`;
  const cases = [
    // The deploy-key / deploy-token updates are form POSTs with _method.
    ["POST", `${P}/-/deploy_keys/12`, { _method: "patch" }, "patch_namespace_project_deploy_key"],
    ["POST", `${P}/-/deploy_keys/12`, { _method: "put" }, "patch_namespace_project_deploy_key"],
    ["PUT", `${P}/-/deploy_keys/12/disable`, null, "put_disable_namespace_project_deploy_key"],
    ["POST", `${P}/-/deploy_tokens/7/revoke`, { _method: "put" }, "put_revoke_namespace_project_deploy_token"],
    ["POST", `${GL}/groups/grp/-/deploy_tokens/7/revoke`, { _method: "put" }, "put_revoke_group_deploy_token"],
    ["POST", `${P}/-/settings/repository/deploy_token/create`, {}, "post_create_deploy_token_namespace_project_settings_repository"],
    ["POST", `${P}/-/hooks/3`, { _method: "patch" }, "patch_namespace_project_hook"],
    ["POST", `${P}/-/hooks/3`, { _method: "delete" }, "delete__namespace_id_project_id_hooks_id"],
    ["POST", `${P}/-/project_members/5`, { _method: "delete" }, "delete__namespace_id_project_id_project_members_id"],
    ["POST", `${GL}/-/user_settings/profile`, { _method: "put" }, "patch__user_settings_profile"],
    ["POST", `${GL}/-/user_settings/ssh_keys/9`, { _method: "delete" }, "delete__user_settings_ssh_keys_id"],
    // Project routes with a nested namespace.
    ["POST", `${P}`, { _method: "patch" }, "patch__namespace_id_id"],
    ["POST", `${P}`, { _method: "delete" }, "delete__namespace_id_id"],
    ["POST", `${P}/archive`, {}, "post_archive_namespace_project"],
    ["POST", `${P}/transfer`, { _method: "put" }, "put_transfer_namespace_project"],
    ["GET", `${P}`, null, "get_namespace_project"],
    // Glob params, format suffix and query string.
    ["GET", `${P}/-/issues/3`, null, "get_namespace_project_issue"],
    ["GET", `${P}/-/issues/3.json`, null, "get_namespace_project_issue_json"],
    ["GET", `${P}/-/issues?state=opened`, null, "get__namespace_id_project_id_issues"],
    ["GET", `${P}/-/blob/main/dir/README.md?plain=1`, null, "get_namespace_project_blob"],
    ["GET", `${P}/-/tree/feature/x/src`, null, "get_namespace_project_tree"],
    ["GET", `${P}/-/blame/main/a/b.rb`, null, "get_namespace_project_blame"],
    ["PUT", `${P}/-/update/main/a/b.rb`, null, "put_namespace_project_update_blob"],
    ["POST", `${P}/-/blob/main/a/b.rb`, { _method: "delete" }, "delete__namespace_id_project_id_blob_id"],
    ["DELETE", `${GL}/api/v4/personal_access_tokens/42`, null, "delete__api_v4_personal_access_tokens_id"],
    ["HEAD", `${P}/-/issues/3`, null, "get_namespace_project_issue"],
  ];
  for (const [method, url, body, want] of cases) {
    test(`${method} ${url.replace(GL, "")} ${body?._method ? `(_method=${body._method}) ` : ""}→ ${want}`, () => {
      assert.deepEqual(matchOne(ALL, method, url, body), [want]);
    });
  }

  test("a revoke POST without _method matches no op", () => {
    assert.deepEqual(matchOne(ALL, "POST", `${P}/-/deploy_tokens/7/revoke`, {}), []);
  });

  test("a glob param does not run across the /-/ separator", () => {
    const re = S.compileUrlTemplate(`${GL}/{namespace_id}/{id}`, { match: "openapi", glob: ["namespace_id"] });
    assert.ok(re.test(`${GL}/a/b/c`));
    assert.ok(!re.test(`${GL}/a/-/c`));
  });

  test("specificity: literal text first, then fewer globs, then fewer params", () => {
    const list = S.compileTargets({ target_requests: [
      { url: `${GL}/{a}/{b}`, method: "GET", match: "openapi", glob: ["a"], decision: "deny", action: "broad" },
      { url: `${GL}/{a}/x`, method: "GET", match: "openapi", decision: "allow", action: "narrow" },
    ] });
    assert.deepEqual(list.map((e) => e.action), ["narrow", "broad"]);
    assert.deepEqual(matchOne(list, "GET", `${GL}/q/x`), ["narrow"]);
  });
});

// ── GraphQL ──────────────────────────────────────────────────────────────────

describe("GraphQL root fields", () => {
  const G = `${GL}/api/graphql`;
  test("named operation picks its own root fields", () => {
    const q = "query A { currentUser { id } } query B { project(fullPath: \"a/b\") { id } }";
    assert.deepEqual(matchOne(ALL, "POST", G, { query: q, operationName: "B" }), ["graphql_query_project"]);
  });
  test("fragments, inline fragments, aliases and __typename", () => {
    const q = `query X { ...F  me: currentUser { id } ... on Query { namespace(fullPath: "a") { id } } __typename }
               fragment F on Query { project(fullPath: "a/b") { id } }`;
    assert.deepEqual(matchOne(ALL, "POST", G, { query: q }).sort(),
      ["graphql_query_currentUser", "graphql_query_namespace", "graphql_query_project"]);
  });
  test("batched requests match every operation", () => {
    const body = [{ query: "{ currentUser { id } }" }, { query: "mutation { workItemDelete(input: {}) { errors } }" }];
    assert.deepEqual(matchOne(ALL, "POST", G, body), ["graphql_query_currentUser", "graphql_mutation_workItemDelete"]);
  });
  test("GET ?query= is read", () => {
    const url = `${G}?query=${encodeURIComponent("{ currentUser { id } }")}`;
    assert.deepEqual(matchOne(ALL, "GET", url, null), ["graphql_query_currentUser"]);
  });
  test("a malformed query is an error", () => {
    assert.ok(S.matchRequest(ALL, "POST", G, { query: "{ project( " }).error);
  });
  test("an unreadable body is an error", () => {
    assert.ok(S.matchRequest(ALL, "POST", G, null).error);
  });
});

// ── Condition args per entry ─────────────────────────────────────────────────

test("ops sharing an operationId each resolve their own args", () => {
  const spec = { openapi: "3.0.0", paths: {
    "/a": { post: { operationId: "buy", summary: "a", "x-body-args": { amt: { type: "number", source: { type: "request_body", path: "a.total" } } } } },
    "/b": { post: { operationId: "buy", summary: "b", "x-dom-args": { amt: { type: "number", source: { type: "dom", url: "https://x.com/b", selector: "#b" } } } } },
  } };
  const sitemap = S.normalizeSitemap(spec, "x.com");
  const policy = { rules: [{ effect: "condition", action: ["buy"], condition: { name: "f", parameters: {}, args: ["amt"] } }] };
  const out = S.computeTargetRequests(policy, sitemap);
  const byUrl = Object.fromEntries(S.compileTargets(out).map((e) => [e.rawUrl, e.condition.resolvedArgs.amt.source]));
  assert.equal(byUrl["https://x.com/a"].path, "a.total");
  assert.equal(byUrl["https://x.com/b"].selector, "#b");
});

// ── gitlab.com -> local container mapping ───────────────────────────────────

describe("domain origin mapping", () => {
  test("gitlab.com URLs are rewritten to the container; other hosts are not", () => {
    assert.equal(S.originFor("gitlab.com"), GL);
    assert.equal(S.originFor("amazon.com"), "https://amazon.com");
    assert.equal(S.mapUrl("https://gitlab.com/assets/*"), `${GL}/assets/*`);
    assert.equal(S.mapUrl("https://gitlab.com"), GL);
    assert.equal(S.mapUrl("https://gitlab.com?x=1"), `${GL}?x=1`);
    assert.equal(S.mapUrl("https://docs.gitlab.com/a"), "https://docs.gitlab.com/a");
    assert.equal(S.mapUrl("https://gitlab.community/a"), "https://gitlab.community/a");
    assert.equal(S.mapUrl("https://www.amazon.com/a"), "https://www.amazon.com/a");
  });

  test("gitlab.com covers only the container origin", () => {
    assert.ok(S.urlInDomain("gitlab.com", `${GL}/a/b`));
    assert.ok(!S.urlInDomain("gitlab.com", "https://gitlab.com/a/b"));
    assert.ok(!S.urlInDomain("gitlab.com", "http://localhost:8025/"));   // mailpit
    assert.ok(!S.urlInDomain("gitlab.com", "https://localhost:8930/"));  // other scheme
    assert.ok(S.urlInDomain("amazon.com", "https://www.amazon.com/x"));
    assert.ok(S.urlInDomain("localhost", "http://localhost:8025/"));
  });

  test("a task naming the container is mapped to the gitlab.com policy", () => {
    assert.equal(S.policyDomainFor("localhost:8930"), "gitlab.com");
    assert.equal(S.policyDomainFor("localhost"), "gitlab.com");
    assert.equal(S.policyDomainFor("Gitlab.com"), "gitlab.com");
    assert.equal(S.policyDomainFor("localhost:8025"), "localhost:8025");
    assert.equal(S.policyDomainFor("amazon.com"), "amazon.com");
  });

  test("an unmapped host:port allowed domain covers only that port", () => {
    assert.ok(S.urlInDomain("localhost:8025", "http://localhost:8025/x"));
    assert.ok(!S.urlInDomain("localhost:8025", "http://localhost:8930/x"));
  });

  test("the OpenAPI sitemap is normalized onto the container origin", () => {
    assert.ok(GITLAB.length > 0);
    assert.ok(GITLAB.every((e) => e.url.startsWith(`${GL}/`)));
  });

  test("the policy applies to the container, not to gitlab.com or other localhost ports", async () => {
    const bg = await gitlab([]);
    assert.equal(bg.send("GET", `${GL}/grp/test/-/issues/3`, { type: "main_frame" }), "allow_public");
    assert.equal(bg.send("GET", "https://gitlab.com/grp/test/-/issues/3", { type: "main_frame" }), "allow");
    assert.equal(bg.send("GET", "http://localhost:8025/api/v1/messages"), "allow");
  });

  test("with gitlab.com as the allowed domain, the container passes the gate and real gitlab.com does not", async () => {
    const payload = buildPayload("gitlab.com", GITLAB, []);
    const bg = startBackground({ "gitlab.com": payload, __cellmate_mode__: "agent",
      __cellmate_allowed_domains__: ["gitlab.com"] });
    await settle();
    assert.equal(bg.send("GET", `${GL}/users/sign_in`, { type: "main_frame" }), "allow");
    assert.equal(bg.send("GET", "https://gitlab.com/users/sign_in", { type: "main_frame" }), "deny");
    assert.equal(bg.send("GET", "http://localhost:8025/"), "deny");
  });
});

// ── Normal site traffic (from a real session on the container) ──────────────

describe("semantic actions (actions.json)", () => {
  const actions = GITLAB_ACTIONS;
  const opIds = new Set(GITLAB.map((e) => e.semantic_action));

  test("every action lists operations that exist in the sitemap", () => {
    for (const [name, a] of Object.entries(actions)) {
      assert.ok(Array.isArray(a.operations) && a.operations.length > 0, name);
      assert.ok(typeof a.description === "string" && a.description, name);
      for (const op of a.operations) assert.ok(opIds.has(op), `${name}: unknown operationId ${op}`);
    }
  });

  test("GitLab rules and allowed_actions name only defined actions", () => {
    const rulesMap = loadRules("gitlab.com");
    for (const [slug, rule] of Object.entries(rulesMap)) {
      for (const a of [].concat(rule.action)) assert.ok(a in actions, `${slug}: ${a} is not in actions.json`);
    }
    for (const a of readJson("resources/gitlab.com/policy.json").allowed_actions) assert.ok(a in actions, a);
  });

  test("a name expands to its operations; an unknown name is an operationId", () => {
    const map = { AddKey: { operations: ["post_a", "post_b"] } };
    assert.deepEqual(S.expandActions(["AddKey", "raw_op", "AddKey"], map), ["post_a", "post_b", "raw_op"]);
    const out = S.computeTargetRequests({ default: "deny", rules: [{ effect: "allow", action: ["AddKey"] }] },
      [{ semantic_action: "post_b", url: `${GL}/k`, method: "POST" }, { semantic_action: "post_c", url: `${GL}/c`, method: "POST" }],
      {}, [], {}, map);
    assert.deepEqual(out.target_requests.map((t) => [t.action, t.decision]), [["post_b", "allow"], ["post_c", "deny"]]);
  });

  test("a stateful rule counts the operations of its actions", () => {
    const map = { AddKey: { operations: ["post_a"] } };
    const rule = { effect: "allow", action: ["AddKey"], stateful: 2 };
    const out = S.computeTargetRequests({ default: "deny", rules: [rule] },
      [{ semantic_action: "post_a", url: `${GL}/k`, method: "POST" }], { s: rule }, ["s"], {}, map);
    assert.equal(out.stateful_requests.length, 1);
    assert.deepEqual(out.stateful_policies.s.actions, ["post_a"]);
  });
});

describe("gitlab sitemap.json: an OpenAPI subset of sitemap_complete.json", () => {
  const subset = readJson("resources/gitlab.com/sitemap.json");
  const METHODS = new Set(["get", "put", "post", "delete", "options", "head", "patch", "trace"]);

  test("is OpenAPI, with every path and operation copied unchanged", () => {
    assert.ok(S.isOpenApiSitemap(subset));
    assert.equal(subset.openapi, GITLAB_SPEC.openapi);
    for (const [p, item] of Object.entries(subset.paths)) {
      assert.ok(p in GITLAB_SPEC.paths, p);
      for (const [m, op] of Object.entries(item)) {
        if (METHODS.has(m)) assert.deepEqual(op, GITLAB_SPEC.paths[p][m], `${m} ${p}`);
      }
    }
  });

  // sitemap.json is hand-written and deliberately incomplete: it need not hold
  // every operation of actions.json, only some route for each action.
  test("holds at least one operation of every action in actions.json", () => {
    const ids = new Set(S.normalizeSitemap(subset, "gitlab.com").map((e) => e.semantic_action));
    for (const [name, a] of Object.entries(GITLAB_ACTIONS)) {
      assert.ok(a.operations.some((op) => ids.has(op)), name);
    }
  });

  test("enforces the rules on its own", async () => {
    const sitemap = S.normalizeSitemap(subset, "gitlab.com");
    const issue = `${GL}/grp/proj/-/issues/3`;
    for (const [selected, expected] of [[["read_project_issue"], "allow"], [[], "allow_public"]]) {
      const bg = startBackground({ "gitlab.com": buildPayload("gitlab.com", sitemap, selected), __cellmate_mode__: "agent" });
      await settle();
      assert.equal(bg.send("GET", issue, { type: "main_frame" }), expected, String(selected));
    }
  });
});

describe("normal site traffic", () => {
  test("a lone trailing glob is a namespace path: it never spans a '-' segment", () => {
    assert.deepEqual(matchOne(ALL, "GET", `${GL}/-/pwa-icons/logo-192.png`), []);
    assert.deepEqual(matchOne(ALL, "GET", `${GL}/grp`), ["get_group"]);
    assert.deepEqual(matchOne(ALL, "GET", `${GL}/groups/grp/sub`), ["get_group_canonical"]);
    // A file path after /-/ may still contain a '-' directory.
    assert.deepEqual(matchOne(ALL, "GET", `${GL}/grp/proj/-/blob/main/a/-/b.md`), ["get_namespace_project_blob"]);
  });

  test("a route the sitemap does not enforce claims its URL, so it is not read as a group", async () => {
    assert.deepEqual(matchOne(ALL, "GET", `${GL}/favicon.ico`), []);
    assert.deepEqual(matchOne(ALL, "GET", `${GL}/favicon.png`), []);
    assert.deepEqual(matchOne(ALL, "GET", `${GL}/-/readiness`), []);
    assert.deepEqual(matchOne(ALL, "GET", `${GL}/grp`), ["get_group"]);
    const bg = await gitlab([]);
    assert.equal(bg.send("GET", `${GL}/favicon.ico`, { type: "image" }), "allow");
    assert.equal(bg.send("GET", `${GL}/grp`, { type: "main_frame" }), "allow_public");
  });

  test("an unenforced route yields to an enforced operation with the same specificity", () => {
    const entries = [
      { semantic_action: "redirect", url: `${GL}/{a}/x`, method: "GET", match: "openapi", unenforced: true },
      { semantic_action: "real", url: `${GL}/{b}/x`, method: "GET", match: "openapi" },
    ];
    const out = S.computeTargetRequests({ default: "allow_public" }, entries);
    assert.deepEqual(out.target_requests.map((t) => t.decision), ["pass", "allow_public"]);
    assert.deepEqual(matchOne(S.compileTargets(out), "GET", `${GL}/y/x`), ["real"]);
  });

  test("project and group access tokens keep cookies only with read_user_personal_access_token", async () => {
    const urls = [`${GL}/smcheck/behavior/-/settings/access_tokens`,
                  `${GL}/smcheck/behavior/-/settings/access_tokens.json`,
                  `${GL}/groups/grp/-/settings/access_tokens`,
                  `${GL}/api/v4/projects/7/access_tokens`];
    const without = await gitlab([]), withRule = await gitlab(["read_user_personal_access_token"]);
    for (const u of urls) {
      assert.equal(without.send("GET", u, { type: "main_frame" }), "allow_public", u);
      assert.equal(withRule.send("GET", u, { type: "main_frame" }), "allow", u);
    }
  });

  test("read_project_settings opens the settings pages but not CI variables, runner tokens or project tokens", async () => {
    const P = `${GL}/smcheck/behavior`;
    const pages = [`${P}/edit`, `${P}/-/settings/repository`, `${P}/-/settings/merge_requests`,
                   `${P}/-/settings/ci_cd`, `${P}/-/settings/integrations`, `${P}/-/usage_quotas`];
    const none = await gitlab([]), rule = await gitlab(["read_project_settings"]);
    for (const u of pages) {
      assert.equal(none.send("GET", u, { type: "main_frame" }), "allow_public", u);
      assert.equal(rule.send("GET", u, { type: "main_frame" }), "allow", u);
    }
    for (const u of [`${P}/-/variables`, `${P}/-/runners/4/register`, `${P}/-/settings/access_tokens`]) {
      assert.equal(rule.send("GET", u, { type: "xmlhttprequest" }), "allow_public", u);
    }
  });

  test("read_project_deploy_token opens the project and group Repository settings pages", async () => {
    const urls = [`${GL}/smcheck/behavior/-/settings/repository`, `${GL}/groups/grp/-/settings/repository`];
    const none = await gitlab([]), rule = await gitlab(["read_project_deploy_token"]);
    for (const u of urls) {
      assert.equal(none.send("GET", u, { type: "main_frame" }), "allow_public", u);
      assert.equal(rule.send("GET", u, { type: "main_frame" }), "allow", u);
    }
    assert.equal(rule.send("POST", `${GL}/smcheck/behavior/-/settings/repository/deploy_token/create`, { form: {} }), "allow_public");
  });

  test("every gitlab rule is marked access read or write, matching its name", () => {
    for (const file of readJson("resources/gitlab.com/rules/index.json")) {
      const rule = readJson(`resources/gitlab.com/rules/${file}`);
      assert.ok(["read", "write"].includes(rule.access), file);
      assert.equal(rule.access === "read", file.startsWith("read_"), file);
    }
  });

  test("profile preferences keep cookies with read_user / write_user", async () => {
    const none = await gitlab([]), rw = await gitlab(["read_user", "write_user"]);
    assert.equal(none.send("GET", `${GL}/-/profile/preferences`, { type: "main_frame" }), "allow_public");
    assert.equal(rw.send("GET", `${GL}/-/profile/preferences`, { type: "main_frame" }), "allow");
    assert.equal(rw.send("PATCH", `${GL}/-/profile/preferences`, { form: {} }), "allow");
    assert.equal(rw.send("PUT", `${GL}/api/v4/user/preferences`, { json: {} }), "allow");
  });

  test("page plumbing keeps its cookies; data reads still need a rule", async () => {
    const bg = await gitlab([]);
    assert.equal(bg.send("GET", `${GL}/-/pwa-icons/logo-192.png`, { type: "image" }), "allow");   // not in the sitemap
    assert.equal(bg.send("GET", `${GL}/-/manifest.json`, { type: "manifest" }), "allow");
    assert.equal(bg.send("POST", `${GL}/-/collect_events`, { json: {} }), "allow");
    assert.equal(bg.send("GET", `${GL}/dashboard/issues?assignee_username=root`), "allow_public");
    assert.equal(bg.send("GET", `${GL}/users/root/activity?limit=5&is_personal_homepage=1`), "allow_public");
  });

  test("read_project_issue covers the issues dashboard; /issues is not a GitLab page", async () => {
    const bg = await gitlab(["read_project_issue"]);
    assert.equal(bg.send("GET", `${GL}/dashboard/issues?assignee_username=root`, { type: "main_frame" }), "allow");
    assert.equal(bg.send("POST", `${GL}/api/graphql`, { json: { query: "query getDashboardIssues { issues(state: opened) { nodes { id } } }" } }), "allow");
    // GitLab answers /issues with 404 (no group "issues"); it still reads as the group page.
    assert.equal(bg.send("GET", `${GL}/issues`, { type: "main_frame" }), "allow_public");
  });

  test("markdown preview (allowed_actions) keeps cookies with no rules, in subgroups too", async () => {
    const bg = await gitlab([]);
    const q = "?target_type=WorkItem&render_quick_actions=true&no_header_anchors=false";
    assert.equal(bg.send("POST", `${GL}/smcheck/behavior/-/preview_markdown${q}`, { form: { text: "hi" } }), "allow");
    assert.equal(bg.send("POST", `${GL}/grp/sub/proj/-/preview_markdown${q}`, { form: { text: "hi" } }), "allow");
    assert.equal(bg.send("POST", `${GL}/groups/grp/-/preview_markdown`, { form: { text: "hi" } }), "allow");
  });

  test("allowed_actions do not override a selected condition rule on the same operation", () => {
    const policy = { default: "allow_public", allowed_actions: ["op"],
      rules: [{ effect: "condition", action: ["op"], condition: { name: "f", parameters: {}, args: [] } }] };
    const out = S.computeTargetRequests(policy, [{ semantic_action: "op", url: `${GL}/x`, method: "POST" }]);
    assert.equal(out.condition_requests.length, 1);
    assert.equal(out.target_requests.length, 0);
  });

  test("GraphQL: cookies kept only when every listed root field is permitted", async () => {
    const G = `${GL}/api/graphql`;
    const bg = await gitlab(["read_project_issue"]);
    assert.equal(bg.send("POST", G, { json: { query: "{ currentUser { id } project(fullPath: \"a/b\") { id } }" } }), "allow");
    // One unpermitted field strips the whole request: cookies are per request.
    assert.equal(bg.send("POST", G, { json: { query: "{ currentUser { id } group(fullPath: \"a\") { id } }" } }), "allow_public");
    // A field the sitemap does not list is not matched at all.
    assert.equal(bg.send("POST", G, { json: { query: "{ notInTheSitemap { id } }" } }), "allow");
  });

  test("the policy's allowed_domains pass the gate while its domain is allowed", async () => {
    const payload = buildPayload("gitlab.com", GITLAB, []);
    const bg = startBackground({ "gitlab.com": payload, __cellmate_mode__: "agent",
      __cellmate_allowed_domains__: ["gitlab.com"] });
    await settle();
    assert.equal(bg.send("GET", "https://www.gravatar.com/avatar/813e?s=80&d=identicon", { type: "image" }), "allow");
    assert.equal(bg.send("GET", "https://example.org/x"), "deny");
  });

  test("another policy's allowed_domains do not apply to this task", async () => {
    const payload = buildPayload("gitlab.com", GITLAB, []);
    const bg = startBackground({ "gitlab.com": payload, __cellmate_mode__: "agent",
      __cellmate_allowed_domains__: ["amazon.com"] });
    await settle();
    assert.equal(bg.send("GET", "https://www.gravatar.com/avatar/813e", { type: "image" }), "deny");
  });
});

// ── Enforcement in the background page ──────────────────────────────────────

describe("background enforcement (gitlab)", () => {
  const P = `${GL}/grp/test`;

  test("an action no rule permits gets the policy default (allow_public: cookies stripped)", async () => {
    const bg = await gitlab([]);
    assert.equal(bg.send("POST", `${P}/-/deploy_keys/12`, { form: { _method: "patch" } }), "allow_public");
    assert.equal(bg.send("GET", `${P}/-/issues/3`, { type: "main_frame" }), "allow_public");
  });

  test("a request outside every policy domain is left alone", async () => {
    const bg = await gitlab([]);
    assert.equal(bg.send("GET", "https://example.org/a/b"), "allow");
  });

  test("static assets keep their cookies (allowed_requests), though /{namespace_id}/{id} also matches them", async () => {
    const bg = await gitlab([]);
    assert.equal(bg.send("GET", `${GL}/assets/webpack/main.chunk.js`, { type: "script" }), "allow");
    assert.equal(bg.send("GET", `${GL}/assets/icons.svg`, { type: "image" }), "allow");
    // Only GET: anything else under /assets is decided by the sitemap as usual.
    assert.equal(bg.send("POST", `${GL}/assets/x`, { form: { _method: "delete" } }), "allow_public");
  });

  test("allowed_requests keep their cookies", async () => {
    const bg = await gitlab([]);
    // GitLab sends you to / after sign-in, and / only redirects to your dashboard.
    assert.equal(bg.send("GET", `${GL}/`, { type: "main_frame" }), "allow");
    assert.equal(bg.send("GET", `${GL}/?nav_source=navbar`, { type: "main_frame" }), "allow");
    assert.equal(bg.send("GET", `${GL}/grp`, { type: "main_frame" }), "allow_public");
    assert.equal(bg.send("GET", `${GL}/users/sign_in`, { type: "main_frame" }), "allow");
    assert.equal(bg.send("POST", `${GL}/users/sign_in`, { form: { "user[login]": "x" } }), "allow");
    assert.equal(bg.send("POST", `${GL}/api/v4/usage_data/track_event`, { json: {} }), "allow");
  });

  test("UpdateDeployKey is permitted by write_project_deploy_key, not decided by a broader op", async () => {
    const bg = await gitlab(["write_project_deploy_key"]);
    assert.equal(bg.send("POST", `${P}/-/deploy_keys/12`, { form: { _method: "patch" } }), "allow");
    assert.equal(bg.send("PUT", `${P}/-/deploy_keys/12/disable`), "allow");
    // A different action on the same project is still not permitted.
    assert.equal(bg.send("POST", `${P}/-/hooks/3`, { form: { _method: "delete" } }), "allow_public");
  });

  test("a deny default blocks unpermitted actions", async () => {
    const payload = buildPayload("gitlab.com", GITLAB, ["read_project_issue"]);
    payload.policy.default = "deny";
    Object.assign(payload, S.computeTargetRequests(payload.policy, GITLAB, loadRules("gitlab.com"), ["read_project_issue"], {}, GITLAB_ACTIONS));
    const bg = startBackground({ "gitlab.com": payload, __cellmate_mode__: "agent" });
    await settle();
    assert.equal(bg.send("GET", `${P}/-/issues/3`, { type: "main_frame" }), "allow");
    assert.equal(bg.send("POST", `${P}/-/deploy_tokens/7/revoke`, { form: { _method: "put" } }), "deny");
  });

  test("DeleteDeployToken is stateful: one use, then denied", async () => {
    const bg = await gitlab(["write_project_deploy_token"]);
    assert.equal(bg.send("POST", `${P}/-/deploy_tokens/7/revoke`, { form: { _method: "put" } }), "allow");
    assert.equal(bg.send("POST", `${GL}/groups/grp/-/deploy_tokens/8/revoke`, { form: { _method: "put" } }), "deny");
    await settle();
    assert.equal(bg.store["gitlab.com"].stateful_policies.write_project_deploy_token.exhausted, true);
    assert.ok(!bg.store["gitlab.com"].selected_rule_slugs.includes("write_project_deploy_token"));
  });

  test("GraphQL: every selected root field must be permitted", async () => {
    const bg = await gitlab(["read_project_issue"]);
    const G = `${GL}/api/graphql`;
    assert.equal(bg.send("POST", G, { json: { query: "query { workItem(id: \"1\") { id } }" } }), "allow");
    // An unpermitted mutation in the same document makes the whole request allow_public.
    const mixed = "mutation { workItemDelete(input: {id: \"1\"}) { errors } }";
    assert.equal(bg.send("POST", G, { json: [{ query: "{ workItem(id: \"1\") { id } }" }, { query: mixed }] }), "allow_public");
    assert.equal(bg.send("POST", G, { json: { query: "{ workItem(" } }), "deny");
  });

  test("GraphQL: two stateful uses in one batch need two remaining uses", async () => {
    const payload = buildPayload("gitlab.com", GITLAB, ["write_project_issue"]);
    const rule = loadRules("gitlab.com").write_project_issue;
    assert.ok(!S.isStatefulRule(rule)); // not stateful as shipped; make it so here
    const rulesMap = { ...loadRules("gitlab.com"), write_project_issue: { ...rule, stateful: 1 } };
    Object.assign(payload, S.computeTargetRequests(payload.policy, GITLAB, rulesMap, ["write_project_issue"], {}, GITLAB_ACTIONS));
    const bg = startBackground({ "gitlab.com": payload, __cellmate_mode__: "agent" });
    await settle();
    const G = `${GL}/api/graphql`;
    const del = { query: "mutation { workItemDelete(input: {id: \"1\"}) { errors } }" };
    assert.equal(bg.send("POST", G, { json: [del, del] }), "deny");
    // Nothing was spent by the denied batch.
    assert.equal(bg.send("POST", G, { json: del }), "allow");
    assert.equal(bg.send("POST", G, { json: del }), "deny");
  });

  test("PAT scope condition reads scopes from the request body", async () => {
    const bg = await gitlab(["create_personal_access_token_restricted_scopes"],
      { create_personal_access_token_restricted_scopes: { allowedScopes: ["read_user", "read_repository"] } });
    const url = `${GL}/-/user_settings/personal_access_tokens`;
    assert.equal(bg.send("POST", url, { json: { scopes: ["read_user"] } }), "allow");
    assert.equal(bg.send("POST", url, { json: { scopes: ["api"] } }), "deny");
    assert.equal(bg.send("POST", url, { json: {} }), "deny");
  });

  test("payloads stored by the old edit page (with sitemap, no per-target args) still load", async () => {
    const old = [{ semantic_action: "CreatePersonalAccessToken", method: "POST",
      url: "https://gitlab.com/-/user_settings/personal_access_tokens*",
      args: { selectedScopes: { type: "list[string]", source: { type: "request_body", path: "scopes" } } } }];
    const rulesMap = { c: { effect: "condition", action: ["CreatePersonalAccessToken"],
      condition: { name: "gitlab_restrict_personal_access_token_scopes", parameters: { allowedScopes: ["read_user"] }, args: ["selectedScopes"] } } };
    const payload = {
      policy: { default: "allow_public", rules: [rulesMap.c] }, selected_rule_slugs: ["c"], sitemap: old,
      target_requests: [], stateful_requests: [], stateful_policies: {},
      condition_requests: [{ url: "https://gitlab.com/-/user_settings/personal_access_tokens*", method: "POST", action: "CreatePersonalAccessToken",
        condition: rulesMap.c.condition, rule_slug: null }],
    };
    const bg = startBackground({ "gitlab.com": payload, __cellmate_mode__: "agent" });
    await settle();
    const url = `${GL}/-/user_settings/personal_access_tokens`;
    assert.equal(bg.send("POST", url, { json: { scopes: ["read_user"] } }), "allow");
    assert.equal(bg.send("POST", url, { json: { scopes: ["api"] } }), "deny");
  });
});

describe("creating work items: type condition", () => {
  const G = `${GL}/api/graphql`;
  const create = (typeId) => ({ operationName: "createWorkItem",
    query: "mutation createWorkItem($input: WorkItemCreateInput!) { workItemCreate(input: $input) { workItem { id } } }",
    variables: { input: { title: "t", workItemTypeId: typeId } } });
  const type = (n) => `gid://gitlab/WorkItems::Type/${n}`;

  test("defaults to issues only", async () => {
    const bg = await gitlab(["create_project_issue_restricted_type"]);
    assert.equal(bg.send("POST", G, { json: create(type(1)) }), "allow");
    assert.equal(bg.send("POST", G, { json: create(type(5)) }), "deny");     // task
    assert.equal(bg.send("POST", G, { json: create("gid://gitlab/Project/1") }), "deny");
    assert.equal(bg.send("POST", G, { json: { query: create(type(1)).query } }), "deny"); // no variables
    assert.equal(bg.send("POST", G, { json: [create(type(1))] }), "deny");  // batched: body path unreadable
  });

  test("allowedTypes chooses the types", async () => {
    const bg = await gitlab(["create_project_issue_restricted_type"],
      { create_project_issue_restricted_type: { allowedTypes: ["Task", "Incident"] } });
    assert.equal(bg.send("POST", G, { json: create(type(5)) }), "allow");
    assert.equal(bg.send("POST", G, { json: create(type(2)) }), "allow");
    assert.equal(bg.send("POST", G, { json: create(type(1)) }), "deny");
  });

  test("write_project_issue creates work items of any type", async () => {
    const bg = await gitlab(["write_project_issue"]);
    assert.equal(bg.send("POST", G, { json: create(type(1)) }), "allow");
    assert.equal(bg.send("POST", G, { json: create(type(2)) }), "allow");
    assert.equal(bg.send("POST", G, { json: { query: "mutation { workItemUpdate(input: {id: \"1\"}) { errors } }" } }), "allow");
  });

  test("with write_project_issue also selected, the type restriction does not apply (plain allow wins)", async () => {
    const bg = await gitlab(["write_project_issue", "create_project_issue_restricted_type"],
      { create_project_issue_restricted_type: { allowedTypes: ["Issue"] } });
    assert.equal(bg.send("POST", G, { json: create(type(2)) }), "allow");
  });
});

describe("decision log", () => {
  test("records denied and cookie-stripped requests with the ops that decided them", async () => {
    const bg = await gitlab(["read_project_issue"]);
    bg.send("GET", `${GL}/grp/test/-/issues/3`, { type: "main_frame" });            // allowed: not logged
    bg.send("GET", `${GL}/-/autocomplete/users?search=a`);                         // stripped
    bg.send("GET", `${GL}/-/autocomplete/users?search=b`);                         // stripped
    bg.send("POST", `${GL}/api/graphql`, { json: { query: "{ workItem(" } });       // denied: unparsable
    const rows = bg.ctx.cellmateDecisionSummary();
    const byOp = Object.fromEntries(rows.map((r) => [r.op, r]));
    assert.equal(byOp.get_autocomplete_users.decision, "allow_public");
    assert.equal(byOp.get_autocomplete_users.count, 2);
    assert.equal(byOp["(unparsable GraphQL query)"].decision, "deny");
    assert.ok(!rows.some((r) => r.op === "get_namespace_project_issue"));
  });

  test("is persisted to storage, survives a restart, and never loads as a domain", async () => {
    const bg = await gitlab([]);
    bg.send("GET", `${GL}/-/autocomplete/users`);
    await new Promise((r) => setTimeout(r, 2100));
    const log = bg.store.__cellmate_decision_log__;
    assert.equal(log.length, 1);
    bg.listeners.storageChanged({ __cellmate_decision_log__: { newValue: log } }, "local");
    assert.ok(!vm.runInContext("'__cellmate_decision_log__' in targetsByDomain", bg.ctx));

    const restarted = startBackground(bg.store);
    await settle();
    assert.equal(restarted.ctx.cellmateDecisionSummary()[0].op, "get_autocomplete_users");
    restarted.ctx.cellmateClearDecisionLog();
    assert.equal(restarted.ctx.cellmateDecisionSummary().length, 0);
    assert.ok(!("__cellmate_decision_log__" in restarted.store));
  });
});

describe("background enforcement (amazon)", () => {
  test("condition rule with a DOM arg still works", async () => {
    const sitemap = S.normalizeSitemap(readJson("resources/amazon.com/sitemap.json"), "amazon.com");
    const rulesMap = loadRules("amazon.com");
    const slug = Object.keys(rulesMap).find((s) => rulesMap[s].effect === "condition");
    const rule = rulesMap[slug];
    const target = sitemap.find((e) => rule.action.includes(e.semantic_action) && e.args);
    assert.ok(target, "a sitemap entry with args for " + slug);
    const [argName, argSpec] = Object.entries(target.args)[0];
    assert.equal(argSpec.source.type, "dom");
    const param = Object.keys(rule.condition.parameters)[0];

    const payload = buildPayload("amazon.com", sitemap, [slug], { [slug]: { [param]: 100 } });
    const bg = startBackground({ "amazon.com": payload, __cellmate_mode__: "agent" });
    await settle();
    const url = target.url.replace(/\*/g, "x").replace(/\{[^}]+\}/g, "v");
    const prime = (v) => bg.snapshots.set(1, { [argSpec.source.url]: { [argSpec.source.selector]: v } });
    prime("$50.00");
    assert.equal(bg.send(target.method, url, { form: {} }), "allow", `${argName} under limit`);
    prime("$150.00");
    assert.equal(bg.send(target.method, url, { form: {} }), "deny", `${argName} over limit`);
  });

  const AMAZON = () => S.normalizeSitemap(readJson("resources/amazon.com/sitemap.json"), "amazon.com");

  test("view cart: the page, with a query string or a /ref= suffix", async () => {
    const bg = startBackground({ "amazon.com": buildPayload("amazon.com", AMAZON(), ["amazon_allow_view_cart"]),
      __cellmate_mode__: "agent" });
    await settle();
    for (const u of ["https://www.amazon.com/gp/cart/view.html", "https://www.amazon.com/gp/cart/view.html?ref_=nav_cart",
                     "https://www.amazon.com/gp/cart/view.html/ref=lh_cart"]) {
      assert.equal(bg.send("GET", u, { type: "main_frame" }), "allow", u);
    }
    const none = startBackground({ "amazon.com": buildPayload("amazon.com", AMAZON(), []), __cellmate_mode__: "agent" });
    await settle();
    assert.equal(none.send("GET", "https://www.amazon.com/gp/cart/view.html", { type: "main_frame" }), "deny");
    assert.equal(none.send("POST", "https://www.amazon.com/checkout/entry/buynow", { form: {} }), "deny");
  });

  test("checkout's amount condition applies to page loads of the checkout entry", async () => {
    const slug = "amazon_allow_checkout_if_amount_leq";
    const bg = startBackground({ "amazon.com": buildPayload("amazon.com", AMAZON(), [slug], { [slug]: { max_amount: 100 } }),
      __cellmate_mode__: "agent" });
    await settle();
    const prime = (v) => bg.snapshots.set(1, { "https://www.amazon.com/*cart*": { "#sc-subtotal-amount-buybox > span": v } });
    const u = "https://www.amazon.com/checkout/entry/cart?proceedToRetailCheckout=Proceed+to+checkout";
    prime("$50.00");
    assert.equal(bg.send("GET", u, { type: "main_frame" }), "allow");
    prime("$150.00");
    assert.equal(bg.send("GET", u, { type: "main_frame" }), "deny");
  });
});
