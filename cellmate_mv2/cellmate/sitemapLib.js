// sitemapLib.js — sitemap loading, policy compilation and request matching.
//
// Shared by the edit page (normalizeSitemap, computeTargetRequests), the
// background page (compileTargets, matchRequest) and the Node tests. It is a
// classic script, not a module, so the MV2 background page can load it: it
// defines globalThis.CellmateSitemap and touches no extension API.
//
// Two sitemap formats are read:
//   - legacy: a JSON array of { semantic_action, url, method, body?, args? }
//   - OpenAPI 3 (sitemap_complete.json): one entry per operation, where
//       operationId           -> semantic_action
//       summary               -> description
//       x-dom-args/x-body-args -> args
//       x-resource-type       -> resource_type (e.g. "main_frame": page loads only)
//     Paths are relative to the first `servers` URL on the domain (e.g.
//     https://www.amazon.com for amazon.com), unless DOMAIN_ORIGINS maps it.
//     x-path-variants and x-also-methods add further entries for the same
//     operation, x-glob-params / x-path-greedy mark params that may contain "/",
//     and /api/graphql#<type>.<field> keys become GraphQL root-field entries.
//     The same operationId may appear on several operations.
//
// DOMAIN_ORIGINS points a policy domain at the site actually tested (e.g.
// gitlab.com -> the local GitLab container): that origin is then governed by
// the domain's policy, and the domain's URLs are rewritten to it.
(function (root) {
  "use strict";

  const HTTP_METHODS = new Set(["get", "put", "post", "delete", "options", "head", "patch", "trace"]);
  // Methods Rack::MethodOverride accepts in a POST's `_method` field.
  const OVERRIDE_METHODS = new Set(["GET", "HEAD", "PUT", "POST", "DELETE", "OPTIONS", "PATCH", "LINK", "UNLINK"]);
  const GRAPHQL_TYPES = new Set(["query", "mutation", "subscription"]);

  const uniq = (arr) => [...new Set(arr)];
  const isObject = (v) => typeof v === "object" && v !== null && !Array.isArray(v);

  // ── Domain origins ─────────────────────────────────────────────────────────

  // Policy domains served somewhere other than https://<domain>. A mapped
  // domain covers only its mapped origin (scheme, host and port), so the real
  // site is no longer under the policy and is not let through by it.
  const DOMAIN_ORIGINS = {
    "gitlab.com": "http://localhost:8930", // local GitLab EE 18.8 container (gitlab-ee-18.8)
  };

  function originFor(domain) {
    return DOMAIN_ORIGINS[domain] || `https://${domain}`;
  }

  // Rewrites an absolute URL (or URL template) whose host is exactly a mapped
  // domain to that domain's origin; any other URL is returned unchanged.
  function mapUrl(url) {
    if (typeof url !== "string") return url;
    const m = /^https?:\/\/([^/?#:]+)(?=[/?#]|$)/i.exec(url);
    const origin = m && DOMAIN_ORIGINS[m[1].toLowerCase()];
    return origin ? origin + url.slice(m[0].length) : url;
  }

  // Whether a request URL belongs to policy `domain`: its mapped origin if it
  // has one; else, for a "host:port" domain, that host and port; else the
  // domain itself or a subdomain.
  function urlInDomain(domain, url) {
    if (!domain) return false;
    let u;
    try { u = new URL(url); } catch { return false; }
    const mapped = DOMAIN_ORIGINS[domain];
    if (mapped) return u.origin === new URL(mapped).origin;
    if (domain.includes(":")) return u.host === domain;
    return u.hostname === domain || u.hostname.endsWith("." + domain);
  }

  // Maps a site named in a task back to its policy domain: "localhost:8930"
  // (or bare "localhost", when only one mapped origin is on that host) gives
  // "gitlab.com". Any other name is returned lowercased.
  function policyDomainFor(name) {
    const n = String(name || "").trim().toLowerCase();
    const origins = Object.entries(DOMAIN_ORIGINS).map(([d, o]) => [d, new URL(o)]);
    const exact = origins.filter(([, u]) => u.host === n);
    if (exact.length === 1) return exact[0][0];
    const byHost = origins.filter(([, u]) => u.hostname === n);
    return byHost.length === 1 ? byHost[0][0] : n;
  }

  // ── Sitemap loading ────────────────────────────────────────────────────────

  function isOpenApiSitemap(raw) {
    return isObject(raw) && typeof raw.openapi === "string" && isObject(raw.paths);
  }

  // Returns a flat array of sitemap entries for `domain`.
  function normalizeSitemap(raw, domain) {
    if (Array.isArray(raw)) return raw.filter(isObject);
    if (isObject(raw) && Array.isArray(raw.entries)) return raw.entries.filter(isObject);
    if (isOpenApiSitemap(raw)) return normalizeOpenApi(raw, domain);
    throw new Error("Unrecognized sitemap format");
  }

  // Non-API operations are not enforced except HTML page loads (they carry
  // x-json-form); WebSocket operations (GraphQL subscriptions over ActionCable)
  // are not enforced because webRequest never sees their messages. An
  // operation left unenforced still claims its route (see normalizeOpenApi).
  function includeOperation(op) {
    if (typeof op["x-http"] === "string" && op["x-http"].startsWith("websocket")) return false;
    if (op["x-scope"] === "non-api") return typeof op["x-json-form"] === "string";
    return true;
  }

  function pathParams(path) {
    return [...path.matchAll(/\{([A-Za-z_][A-Za-z0-9_]*)\}/g)].map((m) => m[1]);
  }

  function operationArgs(op) {
    const args = { ...(isObject(op["x-dom-args"]) ? op["x-dom-args"] : {}),
                   ...(isObject(op["x-body-args"]) ? op["x-body-args"] : {}) };
    return Object.keys(args).length > 0 ? args : null;
  }

  // "mutation.workItemCreate" -> { type: "mutation", field: "workItemCreate" }
  function parseGraphqlKey(key) {
    const m = /^([A-Za-z]+)\.([_A-Za-z][_0-9A-Za-z]*)$/.exec(key);
    if (!m || !GRAPHQL_TYPES.has(m[1].toLowerCase())) return null;
    return { type: m[1].toLowerCase(), field: m[2] };
  }

  // Where an OpenAPI sitemap's paths are served: the domain's mapped origin if
  // it has one, else the first `servers` URL on the domain (with any base
  // path), else https://<domain>.
  function specOrigin(spec, domain) {
    if (DOMAIN_ORIGINS[domain]) return DOMAIN_ORIGINS[domain];
    for (const server of Array.isArray(spec.servers) ? spec.servers : []) {
      if (!isObject(server) || typeof server.url !== "string") continue;
      let u;
      try { u = new URL(server.url); } catch { continue; }
      if (urlInDomain(domain, u.href)) return u.origin + u.pathname.replace(/\/+$/, "");
    }
    return originFor(domain);
  }

  function normalizeOpenApi(spec, domain) {
    if (!domain) throw new Error("normalizeSitemap: domain is required for an OpenAPI sitemap");
    const origin = specOrigin(spec, domain);
    const entries = [];
    for (const [path, item] of Object.entries(spec.paths)) {
      if (!isObject(item)) continue;
      for (const [method, op] of Object.entries(item)) {
        if (!HTTP_METHODS.has(method) || !isObject(op) || typeof op.operationId !== "string") continue;
        // Unenforced routes (redirects such as /favicon.ico, health probes) are
        // kept so that they, not a broader template like /{id}, match their URLs.
        // Catch-all 404 routes are dropped: the router tries them last, so they
        // must not outrank the operations they back.
        const unenforced = !includeOperation(op);
        if (unenforced && /^catch-all\b/.test(op["x-non-api-reason"] || "")) continue;

        const base = { semantic_action: op.operationId, description: op.summary || "" };
        if (unenforced) base.unenforced = true;
        const args = operationArgs(op);
        if (args) base.args = args;
        if (typeof op["x-resource-type"] === "string" && op["x-resource-type"]) base.resource_type = op["x-resource-type"];

        const hash = path.indexOf("#");
        if (hash >= 0) {
          if (unenforced) continue;
          const graphql = parseGraphqlKey(path.slice(hash + 1));
          if (!graphql) continue;
          entries.push({ ...base, url: origin + path.slice(0, hash), method: "POST", graphql });
          continue;
        }

        const greedy = op["x-path-greedy"] === true;
        const globs = Array.isArray(op["x-glob-params"]) ? op["x-glob-params"] : [];
        const paths = uniq([path, ...(Array.isArray(op["x-path-variants"]) ? op["x-path-variants"] : [])]);
        const methods = uniq([method, ...(Array.isArray(op["x-also-methods"]) ? op["x-also-methods"] : [])]
          .map((m) => String(m).toUpperCase()));
        for (const p of paths) {
          const params = pathParams(p);
          const glob = greedy ? params : globs.filter((g) => params.includes(g));
          for (const m of methods) {
            const entry = { ...base, url: origin + p, method: m, match: "openapi" };
            if (glob.length > 0) entry.glob = glob;
            entries.push(entry);
          }
        }
      }
    }
    return entries;
  }

  // ── Policy -> target requests ──────────────────────────────────────────────

  function isStatefulRule(rule) {
    return rule?.stateful === true || (typeof rule?.stateful === "number" && rule.stateful > 0);
  }
  function getDefaultStatefulCount(rule) {
    return typeof rule?.stateful === "number" && Number.isFinite(rule.stateful)
      ? Math.max(0, Math.floor(rule.stateful)) : 1;
  }
  function getStatefulCount(rule, rawValue) {
    if (rawValue === null || rawValue === undefined || rawValue === "") return getDefaultStatefulCount(rule);
    const parsed = parseInt(rawValue, 10);
    return Number.isFinite(parsed) ? Math.max(0, parsed) : getDefaultStatefulCount(rule);
  }
  function ruleActions(rule) {
    const a = Array.isArray(rule?.action) ? rule.action : (rule?.action ? [rule.action] : []);
    return a.filter((x) => typeof x === "string" && x);
  }

  // Rules name semantic actions (e.g. "AddDeployKey"); a domain's actions.json
  // maps each to the sitemap operationIds that perform it:
  //   { "AddDeployKey": { "description": "...", "operations": ["post__namespace_id_project_id_deploy_keys"] } }
  // A name not in the map is taken as an operationId.
  function expandActions(names, actions) {
    const out = [];
    for (const name of names) {
      const ops = isObject(actions) && isObject(actions[name]) && Array.isArray(actions[name].operations)
        ? actions[name].operations.filter((o) => typeof o === "string" && o) : [name];
      for (const o of ops) if (!out.includes(o)) out.push(o);
    }
    return out;
  }

  // Fields of a sitemap entry that the background needs to match a request.
  function matchFields(entry) {
    const t = { url: entry.url, method: String(entry.method || "").toUpperCase() };
    if (entry.match) t.match = entry.match;
    if (Array.isArray(entry.glob) && entry.glob.length > 0) t.glob = entry.glob;
    if (entry.graphql) t.graphql = entry.graphql;
    if (entry.resource_type) t.resource_type = entry.resource_type;
    if (isObject(entry.body) && Object.keys(entry.body).length > 0) t.body = entry.body;
    return t;
  }

  // Every sitemap entry becomes a target, permitted ones included: matching is
  // first-match by specificity, so a permitted operation left out would let a
  // broader template (e.g. /{namespace_id}/{id}) decide its requests.
  function computeTargetRequests(policyObj, sitemapEntries, rulesMap = {}, selectedSlugs = [], paramValues = {}, actions = {}) {
    if (!Array.isArray(sitemapEntries)) throw new Error("Invalid sitemap entries");
    const rules = Array.isArray(policyObj?.rules) ? policyObj.rules : [];
    // Decision for actions no selected rule permits: "deny" (default) or
    // "allow_public" (request sent with its Cookie header stripped).
    const defaultDecision = policyObj?.default === "allow_public" ? "allow_public" : "deny";

    const allowedActions = new Set();
    // Operations the site needs to work at all (e.g. the markdown preview behind
    // every editor), allowed with cookies whatever rules are selected. A
    // selected condition or stateful rule on the same operation still applies.
    const baselineActions = new Set(expandActions(
      (Array.isArray(policyObj?.allowed_actions) ? policyObj.allowed_actions : []).filter((a) => typeof a === "string"), actions));
    const conditionRulesByAction = new Map();
    const statefulRulesByAction = new Map();
    const stateful_policies = {};

    for (const slug of selectedSlugs) {
      const rawRule = rulesMap[slug];
      if (!isStatefulRule(rawRule)) continue;
      const ops = expandActions(ruleActions(rawRule), actions);
      const count = getStatefulCount(rawRule, paramValues[slug]?.STATEFUL_TIMES);
      stateful_policies[slug] = { slug, initial: count, remaining: count, actions: ops, exhausted: count <= 0 };
      for (const a of ops) statefulRulesByAction.set(a, slug);
    }

    for (const rule of rules) {
      if (!isObject(rule)) continue;
      const effect = String(rule.effect || "").toLowerCase();
      const ops = expandActions(ruleActions(rule), actions);
      if (effect === "allow") for (const a of ops) allowedActions.add(a);
      else if (effect === "condition") for (const a of ops) conditionRulesByAction.set(a, rule);
    }

    const target_requests = [], condition_requests = [], stateful_requests = [];

    // The policy's allowed_requests (e.g. the sign-in page) are always allowed
    // with cookies. They come first so they win ties with the operation that
    // covers the same URL. A URL without "*" also matches with a query string.
    for (const r of Array.isArray(policyObj?.allowed_requests) ? policyObj.allowed_requests : []) {
      if (!isObject(r) || typeof r.url !== "string" || !r.url) continue;
      const t = { url: r.url, method: String(r.method || "").toUpperCase(), decision: "allow" };
      if (!r.url.includes("*")) t.match = "openapi";
      target_requests.push(t);
    }

    for (const entry of sitemapEntries) {
      if (!isObject(entry) || !entry.method || !entry.url) continue;
      const action = typeof entry.semantic_action === "string" ? entry.semantic_action : null;
      const base = matchFields(entry);

      // A route the sitemap does not enforce: matched only so its requests are
      // treated as unmatched (sent with cookies), whatever rules are selected.
      if (entry.unenforced === true) {
        target_requests.push({ ...base, ...(action ? { action } : {}), decision: "pass" });
        continue;
      }

      if (action && allowedActions.has(action)) {
        const statefulSlug = statefulRulesByAction.get(action);
        if (statefulSlug) stateful_requests.push({ ...base, action, rule_slug: statefulSlug, decision: "stateful_allow" });
        else target_requests.push({ ...base, action, decision: "allow" });
        continue;
      }

      if (action && conditionRulesByAction.has(action)) {
        const cond = conditionRulesByAction.get(action).condition;
        if (!cond || typeof cond.name !== "string" || !cond.name ||
            !Array.isArray(cond.args) || !isObject(cond.parameters)) {
          console.warn("[sitemap] Invalid condition for action:", action);
          continue;
        }
        // Args come from this entry, not from the first entry with this action:
        // operations sharing an operationId may read their args differently.
        const args = {};
        for (const name of cond.args) if (entry.args?.[name]) args[name] = entry.args[name];
        condition_requests.push({ ...base, action, condition: cond, args,
          rule_slug: statefulRulesByAction.get(action) || null });
        continue;
      }

      if (action && baselineActions.has(action) && !statefulRulesByAction.has(action)) {
        target_requests.push({ ...base, action, decision: "allow" });
        continue;
      }

      target_requests.push({ ...base, ...(action ? { action } : {}), decision: defaultDecision });
    }

    return { target_requests, condition_requests, stateful_requests, stateful_policies };
  }

  // ── Compilation ────────────────────────────────────────────────────────────

  const escapeRegex = (s) => s.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
  // One path segment that is not "-" (GitLab's scope separator, never a
  // namespace segment), so a slash-spanning param stops before "/-/".
  const GLOB_SEGMENT = "(?!-(?:/|$))[^/?]+";

  // Splits a URL template into literal text and {param} parts.
  function templateParts(template) {
    const parts = [];
    const re = /\{([A-Za-z_][A-Za-z0-9_]*)\}/g;
    let last = 0, m;
    while ((m = re.exec(template)) !== null) {
      parts.push({ lit: template.slice(last, m.index) }, { param: m[1] });
      last = re.lastIndex;
    }
    parts.push({ lit: template.slice(last) });
    return parts;
  }

  // Legacy templates: {param} is one segment, * is anything, anchored as is.
  // OpenAPI templates: {param} is one segment, or several if it is a glob param
  // (anything at all when it ends the path); an optional format suffix
  // (Rails' (.:format)), trailing slash and query string are allowed.
  // A glob param never spans a "-" segment, except when it ends a path that
  // has other params or a "/-/" before it (a file path, say). So a template's
  // lone trailing glob, like the group page /{id}, is read as a namespace path,
  // which GitLab never lets contain "-": /-/pwa-icons/x.png is not a group page.
  function compileUrlTemplate(template, opts = {}) {
    const openapi = opts.match === "openapi";
    const glob = new Set(opts.glob || []);
    const parts = templateParts(template);
    const paramCount = parts.filter((p) => "param" in p).length;
    let pattern = "";
    parts.forEach((part, i) => {
      if ("lit" in part) {
        pattern += openapi ? escapeRegex(part.lit) : escapeRegex(part.lit).replace(/\\\*/g, ".*");
        return;
      }
      if (!openapi) { pattern += "([^/]+)"; return; }
      const trailing = i === parts.length - 2 && parts[parts.length - 1].lit === "";
      const freeForm = trailing && (paramCount > 1 || parts[i - 1].lit.includes("/-/"));
      if (!glob.has(part.param)) pattern += "([^/?]+)";
      else if (freeForm) pattern += "([^?]+)";
      else pattern += `(${GLOB_SEGMENT}(?:/${GLOB_SEGMENT})*)`;
    });
    if (openapi) pattern += "(?:\\.[A-Za-z0-9]+)?/?(?:\\?.*)?";
    return new RegExp(`^${pattern}$`);
  }

  // More literal text first, then fewer slash-spanning params, then fewer params.
  function specificity(template, opts = {}) {
    const parts = templateParts(template);
    const glob = new Set(opts.glob || []);
    let literal = 0, params = 0, globs = 0;
    for (const p of parts) {
      if ("lit" in p) {
        const wild = opts.match === "openapi" ? 0 : (p.lit.match(/\*/g) || []).length;
        literal += p.lit.length - wild;
        globs += wild;
      } else {
        params += 1;
        if (glob.has(p.param)) globs += 1;
      }
    }
    return [literal, globs, params];
  }
  function compareSpecificity(a, b) {
    return (b.specificity[0] - a.specificity[0]) || (a.specificity[1] - b.specificity[1]) ||
           (a.specificity[2] - b.specificity[2]);
  }

  function compileTarget(t, extra) {
    const graphql = isObject(t.graphql) ? t.graphql : null;
    const url = mapUrl(t.url);
    return {
      method:       String(t.method || "").toUpperCase(),
      rawUrl:       url,
      action:       t.action || null,
      regex:        graphql ? null : compileUrlTemplate(url, t),
      specificity:  graphql ? [0, 0, 0] : specificity(url, t),
      graphql,
      decision:     t.decision,
      rule_slug:    t.rule_slug || null,
      bodyPattern:  t.body || null,
      resourceType: t.resource_type || null,
      ...extra,
    };
  }

  // legacySitemap: only for payloads stored before condition targets carried
  // their own args.
  function compileConditionTarget(c, legacySitemap) {
    const cond = c.condition;
    if (!cond || typeof cond.name !== "string" || !cond.name ||
        !Array.isArray(cond.args) || !isObject(cond.parameters)) {
      console.error("[sitemap] condition_request has invalid condition, skipping:", c);
      return null;
    }
    let args = isObject(c.args) ? c.args : null;
    if (!args) {
      const entry = (legacySitemap || []).find((s) => s.semantic_action === c.action);
      args = entry?.args || {};
    }
    const resolvedArgs = {};
    for (const name of cond.args) if (args[name]) resolvedArgs[name] = args[name];
    return compileTarget({ ...c, decision: "condition" }, {
      condition: { name: cond.name, parameters: cond.parameters, resolvedArgs },
    });
  }

  // Compiles one domain's stored targets into the list matchRequest reads,
  // most specific first.
  function compileTargets({ target_requests = [], condition_requests = [], stateful_requests = [] } = {}, legacySitemap = []) {
    const compiled = [
      ...target_requests.map((t) => compileTarget(t)),
      ...condition_requests.map((c) => compileConditionTarget(c, legacySitemap)).filter(Boolean),
      ...stateful_requests.map((t) => compileTarget({ ...t, decision: "stateful_allow" })),
    ];
    // Array.prototype.sort is stable; on a tie an unenforced route yields.
    return compiled.sort((a, b) => compareSpecificity(a, b) ||
      ((a.decision === "pass") - (b.decision === "pass")));
  }

  // ── Matching ───────────────────────────────────────────────────────────────

  // The methods a request is routed as, most authoritative first: a POST with a
  // `_method` field is routed by Rails as that method; HEAD is routed as GET.
  function candidateMethods(method, body) {
    const m = String(method || "").toUpperCase();
    const out = [];
    if (m === "POST" && isObject(body) && typeof body._method === "string") {
      const o = body._method.toUpperCase();
      if (OVERRIDE_METHODS.has(o)) out.push(o);
    }
    out.push(m);
    if (m === "HEAD") out.push("GET");
    return uniq(out);
  }

  function deepContains(pattern, target) {
    if (pattern === null || pattern === undefined) return true;
    if (target === null || target === undefined) return false;
    const isObj = (v) => typeof v === "object" && v !== null;
    if (!isObj(pattern)) return Object.is(pattern, target);
    if (Array.isArray(pattern)) {
      if (!Array.isArray(target)) return false;
      return pattern.every((p) => target.some((t) =>
        (isObj(p) || isObj(t)) ? JSON.stringify(p) === JSON.stringify(t) : Object.is(p, t)));
    }
    if (!isObj(target)) return false;
    for (const [k, v] of Object.entries(pattern)) {
      if (!(k in target)) return false;
      if (!deepContains(v, target[k])) return false;
    }
    return true;
  }

  function stripQuery(url) {
    const i = url.search(/[?#]/);
    return i >= 0 ? url.slice(0, i) : url;
  }

  // GraphQL payloads of a request: [{ query, operationName }], or null if the
  // request carries none that can be read.
  function graphqlPayloads(method, url, body) {
    if (String(method).toUpperCase() === "GET") {
      let params;
      try { params = new URL(url).searchParams; } catch { return null; }
      return params.has("query") ? [{ query: params.get("query"), operationName: params.get("operationName") }] : null;
    }
    let payload = body;
    // multipart upload (graphql-multipart-request-spec): JSON in `operations`
    if (isObject(payload) && typeof payload.operations === "string") {
      try { payload = JSON.parse(payload.operations); } catch { return null; }
    }
    const list = Array.isArray(payload) ? payload : [payload];
    if (list.length === 0 || !list.every((p) => isObject(p) && typeof p.query === "string")) return null;
    return list.map((p) => ({ query: p.query, operationName: p.operationName ?? null }));
  }

  // Returns { matches: [compiled entry...], error?: string }.
  //   - REST: the first (most specific) entry matching the URL, under the
  //     first candidate method that matches anything; none if that entry is
  //     an unenforced route.
  //   - GraphQL endpoint: one entry per root field the request selects; a body
  //     that cannot be read or parsed is an error, which callers deny.
  function matchRequest(entries, method, url, body, requestType) {
    const graphql = graphqlIndex(entries);
    if (graphql.endpoints.has(stripQuery(url).replace(/\/$/, ""))) {
      return matchGraphql(graphql.byKey, method, url, body);
    }
    for (const m of candidateMethods(method, body)) {
      for (const entry of entries) {
        if (entry.graphql) continue;
        if (entry.method && entry.method !== m) continue;
        if (!entry.regex.test(url)) continue;
        if (entry.bodyPattern && !deepContains(entry.bodyPattern, body || {})) continue;
        if (entry.resourceType && entry.resourceType !== requestType) continue;
        // An unenforced route: the request is treated as unmatched.
        return { matches: entry.decision === "pass" ? [] : [entry] };
      }
    }
    return { matches: [] };
  }

  // Per compiled list: the GraphQL endpoint URLs and "<type>.<field>" -> entry.
  const graphqlIndexCache = new WeakMap();
  function graphqlIndex(entries) {
    let idx = graphqlIndexCache.get(entries);
    if (!idx) {
      idx = { endpoints: new Set(), byKey: new Map() };
      for (const e of entries) {
        if (!e.graphql) continue;
        idx.endpoints.add(e.rawUrl);
        const key = `${e.graphql.type}.${e.graphql.field}`;
        if (!idx.byKey.has(key)) idx.byKey.set(key, e);
      }
      graphqlIndexCache.set(entries, idx);
    }
    return idx;
  }

  function matchGraphql(byKey, method, url, body) {
    const payloads = graphqlPayloads(method, url, body);
    if (!payloads) return { matches: [], error: "unreadable GraphQL request" };
    const matches = [];
    for (const { query, operationName } of payloads) {
      const fields = graphqlRootFields(query, operationName);
      if (!fields) return { matches: [], error: "unparsable GraphQL query" };
      for (const { type, field } of fields) {
        if (field.startsWith("__")) continue; // __typename, __schema, __type
        const e = byKey.get(`${type}.${field}`);
        if (e) matches.push(e);
      }
    }
    return { matches };
  }

  // ── GraphQL ────────────────────────────────────────────────────────────────

  // Lexer for GraphQL executable documents (spec §2.1). Returns tokens
  // { k: "name"|"punct"|"value", v } or throws on malformed input.
  function lexGraphql(src) {
    const tokens = [];
    let i = 0;
    const n = src.length;
    while (i < n) {
      const c = src[i];
      if (c === " " || c === "\t" || c === "\n" || c === "\r" || c === "," || c === "﻿") { i++; continue; }
      if (c === "#") { while (i < n && src[i] !== "\n" && src[i] !== "\r") i++; continue; }
      if (c === "." ) {
        if (src.startsWith("...", i)) { tokens.push({ k: "punct", v: "..." }); i += 3; continue; }
        throw new Error("unexpected '.'");
      }
      if ("!$&()=:@[]{}|".includes(c)) { tokens.push({ k: "punct", v: c }); i++; continue; }
      if (/[_A-Za-z]/.test(c)) {
        let j = i + 1;
        while (j < n && /[_0-9A-Za-z]/.test(src[j])) j++;
        tokens.push({ k: "name", v: src.slice(i, j) }); i = j; continue;
      }
      if (c === "-" || /[0-9]/.test(c)) {
        const m = /^-?(0|[1-9][0-9]*)(\.[0-9]+)?([eE][+-]?[0-9]+)?/.exec(src.slice(i, i + 64));
        if (!m || m[0] === "-") throw new Error("bad number");
        tokens.push({ k: "value", v: m[0] }); i += m[0].length; continue;
      }
      if (c === '"') {
        if (src.startsWith('"""', i)) {
          let j = i + 3;
          for (;;) {
            if (j >= n) throw new Error("unterminated block string");
            if (src.startsWith('\\"""', j)) { j += 4; continue; }
            if (src.startsWith('"""', j)) { j += 3; break; }
            j++;
          }
          tokens.push({ k: "value", v: "\"\"\"" }); i = j; continue;
        }
        let j = i + 1;
        for (;;) {
          if (j >= n || src[j] === "\n" || src[j] === "\r") throw new Error("unterminated string");
          if (src[j] === "\\") { j += 2; continue; }
          if (src[j] === '"') { j++; break; }
          j++;
        }
        tokens.push({ k: "value", v: "\"\"" }); i = j; continue;
      }
      throw new Error(`unexpected character ${JSON.stringify(c)}`);
    }
    return tokens;
  }

  // Root fields an executable document's chosen operation selects:
  // [{ type: "query"|"mutation"|"subscription", field }], or null if the
  // document is malformed or the operation cannot be chosen. Fragment spreads
  // and inline fragments at the root are followed; aliases are resolved to
  // field names; @skip/@include are ignored (fields count as selected).
  function graphqlRootFields(source, operationName) {
    let tokens;
    try { tokens = lexGraphql(String(source)); } catch { return null; }
    let pos = 0;
    const peek = (o = 0) => tokens[pos + o];
    const isPunct = (v, o = 0) => peek(o)?.k === "punct" && peek(o).v === v;
    const isName = (v, o = 0) => peek(o)?.k === "name" && (v === undefined || peek(o).v === v);
    const fail = (msg) => { throw new Error(msg); };
    const expectPunct = (v) => { if (!isPunct(v)) fail(`expected ${v}`); pos++; };
    const expectName = () => { if (!isName()) fail("expected name"); return tokens[pos++].v; };

    // Skips a balanced (...) or [...] group.
    function skipGroup(open, close) {
      expectPunct(open);
      let depth = 1;
      while (depth > 0) {
        const t = tokens[pos++];
        if (!t) fail("unbalanced group");
        if (t.k === "punct" && t.v === open) depth++;
        else if (t.k === "punct" && t.v === close) depth--;
      }
    }
    function skipDirectives() {
      while (isPunct("@")) {
        pos++; expectName();
        if (isPunct("(")) skipGroup("(", ")");
      }
    }
    // Parses a selection set; returns its items when `collect`, else skips it.
    function selectionSet(collect) {
      expectPunct("{");
      const items = [];
      while (!isPunct("}")) {
        if (!peek()) fail("unterminated selection set");
        if (isPunct("...")) {
          pos++;
          if (isName("on")) {
            pos++; expectName(); skipDirectives();
            items.push({ inline: selectionSet(collect) });
          } else if (isPunct("@") || isPunct("{")) {
            skipDirectives();
            items.push({ inline: selectionSet(collect) });
          } else {
            items.push({ spread: expectName() });
            skipDirectives();
          }
          continue;
        }
        let name = expectName();
        if (isPunct(":")) { pos++; name = expectName(); }
        if (isPunct("(")) skipGroup("(", ")");
        skipDirectives();
        if (isPunct("{")) selectionSet(false);
        items.push({ field: name });
      }
      pos++;
      return collect ? items : [];
    }

    const operations = [];
    const fragments = new Map();
    try {
      while (pos < tokens.length) {
        if (isPunct("{")) {
          operations.push({ type: "query", name: null, items: selectionSet(true) });
        } else if (isName() && GRAPHQL_TYPES.has(peek().v)) {
          const type = tokens[pos++].v;
          const name = isName() ? tokens[pos++].v : null;
          if (isPunct("(")) skipGroup("(", ")");
          skipDirectives();
          operations.push({ type, name, items: selectionSet(true) });
        } else if (isName("fragment")) {
          pos++;
          const name = expectName();
          if (!isName("on")) fail("expected on");
          pos++; expectName(); skipDirectives();
          fragments.set(name, selectionSet(true));
        } else {
          fail("not an executable definition");
        }
      }
    } catch {
      return null;
    }

    let chosen;
    if (operationName) chosen = operations.filter((o) => o.name === operationName);
    else chosen = operations.length === 1 ? operations : [];
    if (chosen.length !== 1) return null;
    const op = chosen[0];

    const fields = [];
    let ok = true;
    (function walk(items, seen) {
      for (const it of items) {
        if (it.field) fields.push({ type: op.type, field: it.field });
        else if (it.inline) walk(it.inline, seen);
        else if (it.spread) {
          if (seen.has(it.spread) || !fragments.has(it.spread)) { ok = false; continue; }
          walk(fragments.get(it.spread), new Set([...seen, it.spread]));
        }
      }
    })(op.items, new Set());
    return ok ? fields : null;
  }

  root.CellmateSitemap = {
    DOMAIN_ORIGINS,
    originFor,
    mapUrl,
    urlInDomain,
    policyDomainFor,
    normalizeSitemap,
    isOpenApiSitemap,
    isStatefulRule,
    getDefaultStatefulCount,
    getStatefulCount,
    computeTargetRequests,
    expandActions,
    compileUrlTemplate,
    compileTargets,
    candidateMethods,
    matchRequest,
    graphqlRootFields,
    deepContains,
  };
})(typeof globalThis !== "undefined" ? globalThis : this);
