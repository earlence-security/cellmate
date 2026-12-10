// ====== CONFIG / HELPERS =====================================================

const EXT_ORIGIN = `chrome-extension://${chrome.runtime.id}`;

// Sitemap compilation and request matching live in sitemapLib.js (loaded first).
// urlInDomain applies the DOMAIN_ORIGINS mapping (e.g. gitlab.com -> the local
// GitLab container) to both the policy lookup and the allowed-domains gate.
const { compileTargets, matchRequest, urlInDomain } = self.CellmateSitemap;

function isFromExtension(details) {
  return (
    details.initiator === EXT_ORIGIN ||
    details.originUrl === EXT_ORIGIN ||
    (details.tabId === -1 && details.initiator?.startsWith("chrome-extension://"))
  );
}

// ====== MODE & PROXY =========================================================

let currentMode = "user";
let nativePort = null;
let allowedDomains = []; // set from __cellmate_allowed_domains__ on mode change / load
// Each stored policy's own allowed_domains (e.g. gravatar.com for GitLab avatars),
// let through while that policy's domain is one of allowedDomains.
const policyAllowedDomains = Object.create(null);

function isAllowedDestination(url) {
  for (const d of allowedDomains) {
    if (urlInDomain(d, url)) return true;
    if ((policyAllowedDomains[d] || []).some((extra) => urlInDomain(extra, url))) return true;
  }
  return false;
}

function launchProxy() {
  if (nativePort) {
    console.log("[bg] Relaunching proxy — disconnecting existing connection");
    try { nativePort.disconnect(); } catch {}
    nativePort = null;
  }
  try {
    nativePort = chrome.runtime.connectNative("com.cellmate.cdp_proxy");
    console.log("[bg] Native proxy connected");
  } catch (err) {
    console.warn("[bg] Failed to connect to native proxy:", err);
    return;
  }
  nativePort.onDisconnect.addListener(() => {
    console.warn("[bg] Native proxy disconnected:", chrome.runtime.lastError?.message);
    nativePort = null;
  });
  chrome.storage.local.get(["__cellmate_proxy_port__", "__cellmate_mode__"], (stored) => {
    const port = stored.__cellmate_proxy_port__ || 9223;
    const mode = stored.__cellmate_mode__ || "user";
    try {
      nativePort?.postMessage({ type: "init", port, mode });
      console.log(`[bg] Sent init to proxy — port: ${port}, mode: ${mode}`);
    } catch (err) {
      console.warn("[bg] Failed to send init to proxy:", err);
    }
  });
}

chrome.runtime.onStartup.addListener(() => {
  console.log("[bg] Browser startup — resetting mode to user");
  allowedDomains = [];
  chrome.storage.local.set({ __cellmate_mode__: "user" });
  chrome.browserAction.setPopup({ popup: "taskInput.html" });
  launchProxy();
});

chrome.runtime.onInstalled.addListener(() => {
  chrome.storage.local.get("__cellmate_proxy_port__", (stored) => {
    if (!stored.__cellmate_proxy_port__) {
      chrome.storage.local.set({ __cellmate_proxy_port__: 9223 });
      console.log("[bg] Extension installed — default proxy port set to 9223");
    } else {
      console.log("[bg] Extension updated — proxy port already configured:", stored.__cellmate_proxy_port__);
    }
  });
});

// ====== TARGET STORE =========================================================
//
// targetsByDomain holds each domain's compiled targets (sitemapLib.compileTargets),
// most specific first:
//   { method, rawUrl, action, regex, specificity, graphql, decision, rule_slug,
//     bodyPattern, resourceType, condition? }
// decision is "allow" | "deny" | "allow_public" | "condition" | "stateful_allow".
// A condition target carries condition: { name, parameters, resolvedArgs }, its
// arg sources resolved when the policy was saved.
// A GraphQL target (graphql: { type, field }) matches a request to its endpoint
// that selects that root field.
const targetsByDomain = Object.create(null);

// In-memory remaining counts for stateful policies: { domain -> { slug -> { initial, remaining, exhausted } } }
const statefulStateByDomain = Object.create(null);

// Global caches for function execution and DOM snapshot storage.
self.funcCache = self.funcCache || new Map();
self.snapshots = self.snapshots || new Map();

// Build/replace one domain's compiled target list from its stored payload.
// `sitemap` is only present in payloads saved before condition targets carried
// their own args. Returns a Promise that resolves when JS condition functions
// are preloaded.
function setDomainTargets(domain, value) {
  const statefulPolicies = value.stateful_policies || {};
  targetsByDomain[domain] = compileTargets(value, value.sitemap || []);
  const extra = value.policy?.allowed_domains;
  policyAllowedDomains[domain] = Array.isArray(extra) ? extra.filter((d) => typeof d === "string") : [];
  const compiledConditions = targetsByDomain[domain].filter((e) => e.decision === "condition");

  // Sync in-memory stateful state from storage values.
  if (!statefulStateByDomain[domain]) statefulStateByDomain[domain] = {};
  const domainState = statefulStateByDomain[domain];
  // Remove slugs no longer present in stateful_policies.
  for (const slug of Object.keys(domainState)) {
    if (!(slug in statefulPolicies)) delete domainState[slug];
  }
  // Add or update remaining slugs.
  for (const [slug, policy] of Object.entries(statefulPolicies)) {
    domainState[slug] = {
      initial:   policy.initial ?? 1,
      remaining: policy.remaining ?? policy.initial ?? 1,
      exhausted: policy.exhausted ?? false,
    };
  }

  // Preload JS condition functions (async).
  const functionPaths = [...new Set(
    compiledConditions
      .filter((e) => e.condition?.name)
      .map((e) => constructFunctionPath(domain, e.condition.name))
  )];

  console.log("[bg] setDomainTargets:", domain, targetsByDomain[domain].length, "entries");

  return functionPaths.length > 0
    ? preloadFunctions(functionPaths, self.funcCache)
    : Promise.resolve();
}

function removeDomainTargets(domain) {
  delete targetsByDomain[domain];
  delete statefulStateByDomain[domain];
  delete policyAllowedDomains[domain];
  console.log("[bg] removeDomainTargets:", domain);
}

// ====== CONDITION ENFORCEMENT ================================================

// Returns true if the condition function allows the request. No side effects.
function evaluateCondition(details, domain, match, bodyObj) {
  const { name, parameters, resolvedArgs } = match.condition;

  // Build function input from pre-resolved arg sources (DOM or request body).
  const input = {};
  for (const [argName, spec] of Object.entries(resolvedArgs || {})) {
    const source = spec.source || {};
    let raw;
    if (source.type === "dom") {
      raw = getCachedSnapshot(details.tabId, source.url, source.selector, self.snapshots);
      if (raw === null) {
        console.error("[bg] No DOM snapshot for", argName, "selector:", source.selector);
        return false;
      }
    } else if (source.type === "request_body") {
      raw = getNestedValue(bodyObj, source.path);
      if (raw === undefined || raw === null) {
        console.error("[bg] No request body value for", argName, "path:", source.path);
        return false;
      }
    } else {
      console.warn("[bg] Unsupported arg source type:", source.type, "for", argName);
      continue;
    }
    if (spec.type === "number") {
      const parsed = parseFloat(String(raw).replace(/[^0-9.-]+/g, ""));
      if (isNaN(parsed)) {
        console.error("[bg] Cannot parse number for", argName, ":", raw);
        return false;
      }
      input[argName] = parsed;
    } else {
      input[argName] = raw;
    }
  }

  const allowed = executeFunction(domain, { name, parameters }, input, self.funcCache);
  console.log(`[bg] Condition ${name}: ${allowed ? "ALLOW" : "DENY"}`);
  return allowed;
}

// ====== STATEFUL ENFORCEMENT =================================================

// Spends `count` uses of each slug in `uses` (Map slug -> count), all or none:
// returns false, spending nothing, if any slug has too few left.
function consumeStateful(details, domain, uses) {
  const domainState = statefulStateByDomain[domain] || {};
  for (const [slug, count] of uses) {
    const state = domainState[slug];
    if (!state || state.exhausted || state.remaining < count) {
      console.log("[bg] DENY (stateful exhausted):", slug, details.method, details.url);
      return false;
    }
  }
  for (const [slug, count] of uses) {
    const state = domainState[slug];
    state.remaining -= count;
    if (state.remaining <= 0) {
      state.remaining = 0;
      state.exhausted = true;
      console.log("[bg] Stateful policy exhausted:", slug, "domain:", domain);
    }
    console.log("[bg] ALLOW (stateful", slug, "remaining:", state.remaining, "):", details.method, details.url);
  }
  persistStatefulState(domain);
  return true;
}

// ====== DECISION =============================================================

// Decides a request from the targets it matched: one for a REST request, one
// per selected root field for a GraphQL request. Any deny or failed condition
// denies it; stateful uses are spent only once everything else has passed; any
// allow_public sends it without cookies.
function enforceMatches(details, domain, matches, bodyObj) {
  const denied = matches.filter((m) => m.decision === "deny");
  if (denied.length > 0) {
    console.log("[bg] DENY:", details.method, details.url, "matched", denied[0].action || denied[0].rawUrl);
    logDecision(details, domain, "deny", "not permitted", denied);
    return { cancel: true };
  }
  for (const m of matches) {
    if (m.decision === "condition" && !evaluateCondition(details, domain, m, bodyObj)) {
      logDecision(details, domain, "deny", "condition failed", [m]);
      return { cancel: true };
    }
  }
  const uses = new Map();
  for (const m of matches) {
    if ((m.decision === "stateful_allow" || m.decision === "condition") && m.rule_slug) {
      uses.set(m.rule_slug, (uses.get(m.rule_slug) || 0) + 1);
    }
  }
  if (uses.size > 0 && !consumeStateful(details, domain, uses)) {
    logDecision(details, domain, "deny", "uses exhausted", matches.filter((m) => uses.has(m.rule_slug)));
    return { cancel: true };
  }
  const unpermitted = matches.filter((m) => m.decision === "allow_public");
  if (unpermitted.length > 0) {
    console.log("[bg] Not permitted, sending without cookies:", details.method, details.url,
      "ops:", [...new Set(unpermitted.map((m) => m.action || m.rawUrl))].join(", "));
    pendingActionsByRequestId.set(details.requestId, "allow_public");
    logDecision(details, domain, "allow_public", "not permitted", unpermitted);
  }
  return {};
}

// ====== DECISION LOG =========================================================
//
// Requests that were denied or sent without cookies, with the operations that
// decided them, so the rules a task is missing can be found: run the task, then
// call cellmateDecisionSummary() in this console. The log is kept in storage
// under __cellmate_decision_log__ (most recent DECISION_LOG_MAX entries);
// cellmateClearDecisionLog() empties it.
const DECISION_LOG_KEY = "__cellmate_decision_log__";
const DECISION_LOG_MAX = 500;
let decisionLog = [];
let decisionLogTimer = null;

function logDecision(details, domain, decision, reason, matches = []) {
  decisionLog.push({
    time: Date.now(), domain, decision, reason,
    method: details.method, url: details.url, type: details.type,
    ops: [...new Set(matches.map((m) => m.action || m.rawUrl))],
  });
  if (decisionLog.length > DECISION_LOG_MAX) decisionLog = decisionLog.slice(-DECISION_LOG_MAX);
  if (!decisionLogTimer) {
    decisionLogTimer = setTimeout(() => {
      decisionLogTimer = null;
      chrome.storage.local.set({ [DECISION_LOG_KEY]: decisionLog });
    }, 2000);
  }
}

// One row per (decision, operation), most frequent first, with an example request.
self.cellmateDecisionSummary = function () {
  const rows = new Map();
  for (const e of decisionLog) {
    for (const op of e.ops.length > 0 ? e.ops : [`(${e.reason})`]) {
      const key = `${e.decision} ${op}`;
      const row = rows.get(key) || { decision: e.decision, op, reason: e.reason, count: 0, example: "" };
      row.count += 1;
      row.example = `${e.method} ${e.url}`;
      rows.set(key, row);
    }
  }
  const out = [...rows.values()].sort((a, b) => b.count - a.count);
  console.table(out);
  return out;
};

self.cellmateClearDecisionLog = function () {
  decisionLog = [];
  chrome.storage.local.remove(DECISION_LOG_KEY);
};

// Persist current in-memory stateful state back to chrome.storage.local.
// Reads the stored entry, overlays the latest in-memory remaining/exhausted values,
// and removes exhausted slugs from selected_rule_slugs so the edit page reflects the change.
function persistStatefulState(domain) {
  chrome.storage.local.get(domain, (stored) => {
    if (chrome.runtime.lastError) {
      console.warn("[bg] persistStatefulState get error:", chrome.runtime.lastError);
      return;
    }
    const entry = stored[domain];
    if (!entry) return;

    // Snapshot current in-memory state at the time of the write (handles rapid requests correctly).
    const currentState = statefulStateByDomain[domain] || {};

    const updatedPolicies = { ...(entry.stateful_policies || {}) };
    for (const [slug, s] of Object.entries(currentState)) {
      if (updatedPolicies[slug]) {
        updatedPolicies[slug] = { ...updatedPolicies[slug], remaining: s.remaining, exhausted: s.exhausted };
      }
    }

    const exhaustedSlugs = new Set(
      Object.entries(currentState).filter(([, s]) => s.exhausted).map(([slug]) => slug)
    );
    const updatedSlugs = (entry.selected_rule_slugs || []).filter(slug => !exhaustedSlugs.has(slug));

    chrome.storage.local.set(
      { [domain]: { ...entry, stateful_policies: updatedPolicies, selected_rule_slugs: updatedSlugs } },
      () => { if (chrome.runtime.lastError) console.warn("[bg] persistStatefulState set error:", chrome.runtime.lastError); }
    );
  });
}

// ====== STORAGE LOAD / SYNC ==================================================

function popupForMode(mode) {
  return mode === "agent" ? "agentMode.html" : "taskInput.html";
}

function loadAllFromStorage() {
  chrome.storage.local.get(null, (all) => {
    if (chrome.runtime.lastError) {
      console.warn("[bg] storage load error:", chrome.runtime.lastError);
      return;
    }

    const loads = [];
    for (const [key, value] of Object.entries(all || {})) {
      if (key.startsWith("__cellmate_")) {
        if (key === "__cellmate_mode__") {
          currentMode = value || "user";
          // The popup set by setPopup does not survive an extension reload, and
          // re-entering a mode already stored fires no storage change.
          chrome.browserAction.setPopup({ popup: popupForMode(currentMode) });
          console.log("[bg] Restored mode from storage:", currentMode);
        } else if (key === DECISION_LOG_KEY) {
          if (Array.isArray(value)) decisionLog = value.slice(-DECISION_LOG_MAX);
        } else if (key === "__cellmate_allowed_domains__") {
          allowedDomains = Array.isArray(value) ? value : [];
          console.log("[bg] Restored allowed domains:", allowedDomains);
        }
        continue;
      }
      if (!value || typeof value !== "object") continue;
      loads.push(
        setDomainTargets(key, value)
          .catch((err) => console.error("[bg] function preload failed:", key, err))
      );
    }

    Promise.all(loads).then(() => {
      startDomMonitoring(self.snapshots);
      console.log("[bg] loaded policies for", Object.keys(targetsByDomain).length, "domain(s)");
      launchProxy();
    });
  });
}

chrome.storage.onChanged.addListener((changes, area) => {
  if (area !== "local") return;

  for (const [k, delta] of Object.entries(changes)) {
    if (k === "__cellmate_proxy_port__") continue;

    if (k === "__cellmate_allowed_domains__") {
      allowedDomains = Array.isArray(delta.newValue) ? delta.newValue : [];
      console.log("[bg] Allowed domains updated:", allowedDomains);
      continue;
    }

    if (k === "__cellmate_mode__") {
      const prevMode = currentMode;
      currentMode = delta.newValue || "user";
      const popup = popupForMode(currentMode);
      chrome.browserAction.setPopup({ popup });
      console.log(`[bg] Mode change: ${prevMode} → ${currentMode} | popup → ${popup}`);
      if (nativePort) {
        try {
          nativePort.postMessage({ type: "mode", mode: currentMode });
          console.log("[bg] Proxy notified of mode change:", currentMode);
        } catch (err) {
          console.warn("[bg] Failed to notify proxy of mode change:", err);
        }
      } else {
        console.warn("[bg] Mode changed but proxy is not connected");
      }
      continue;
    }

    if (k.startsWith("__cellmate_")) continue; // internal keys, e.g. the decision log

    const val = delta.newValue;
    if (val === undefined || val === null) {
      removeDomainTargets(k);
      continue;
    }
    if (typeof val !== "object") continue;
    setDomainTargets(k, val)
      .catch((err) => console.error("[bg] function preload failed:", k, err));
  }
});

// ====== MATCHING =============================================================

// Returns { domain, matches, error? } for the first policy domain covering
// `url`, or null if none does. A REST request matches at most one target;
// a GraphQL request matches one per selected root field. `error` means the
// request could not be read (e.g. a malformed GraphQL query) and must be denied.
function findTargetForRequest(method, url, parsedBody, requestType) {
  for (const [policyDomain, entries] of Object.entries(targetsByDomain)) {
    if (!urlInDomain(policyDomain, url)) continue;
    const result = matchRequest(entries, method, url, parsedBody, requestType);
    if (result.error || result.matches.length > 0) return { domain: policyDomain, ...result };
  }
  return null;
}

function parseRequestBody(details) {
  const rb = details.requestBody;
  if (!rb) return null;

  if (rb.formData) {
    const obj = {};
    for (const [k, arr] of Object.entries(rb.formData)) {
      obj[k] = arr.length === 1 ? arr[0] : arr.slice();
    }
    return obj;
  }

  if (rb.raw && rb.raw.length > 0 && rb.raw[0].bytes) {
    try {
      const dec = new TextDecoder("utf-8");
      const str = dec.decode(new Uint8Array(rb.raw[0].bytes));
      try {
        return JSON.parse(str);
      } catch {
        if (str.includes("=")) {
          const params = new URLSearchParams(str);
          const obj = {};
          for (const [k, v] of params.entries()) {
            if (k in obj) {
              obj[k] = Array.isArray(obj[k]) ? [...obj[k], v] : [obj[k], v];
            } else {
              obj[k] = v;
            }
          }
          return obj;
        }
        return { _raw: str };
      }
    } catch {
      return null;
    }
  }
  return null;
}

function getNestedValue(obj, path) {
  if (!obj || !path) return undefined;
  return path.split(".").reduce((cur, key) => (cur != null ? cur[key] : undefined), obj);
}

// ====== ENFORCEMENT ==========================================================

const pendingActionsByRequestId = new Map();

chrome.webRequest.onBeforeRequest.addListener(
  function onBeforeRequest(details) {
    if (isFromExtension(details)) return {};
    if (currentMode !== "agent") return {};

    // Only enforce policy on web requests — never block extension-internal or chrome:// URLs.
    if (!details.url.startsWith("http://") && !details.url.startsWith("https://")) return {};

    const method = details.method;

    // Deny requests to domains not in the extracted allowed list (or their policies' allowed_domains).
    if (allowedDomains.length > 0) {
      if (!isAllowedDestination(details.url)) {
        console.log("[bg] DENY (not in allowed domains):", details.method, details.url);
        logDecision(details, null, "deny", "domain not allowed");
        // For main-frame navigations redirect to a friendly blocked page so the tab
        // is never left in Chrome's ERR_BLOCKED_BY_CLIENT error state (which causes
        // a crash on refresh after mode change).
        if (details.type === "main_frame") {
          return { redirectUrl: chrome.runtime.getURL("blocked.html") + `?url=${encodeURIComponent(details.url)}` };
        }
        return { cancel: true };
      }
    }
    const bodyObj = parseRequestBody(details);

    const result = findTargetForRequest(method, details.url, bodyObj, details.type);
    if (!result) return {};
    if (result.error) {
      console.log("[bg] DENY (" + result.error + "):", method, details.url);
      logDecision(details, result.domain, "deny", result.error);
      return { cancel: true };
    }
    return enforceMatches(details, result.domain, result.matches, bodyObj);
  },
  { urls: ["<all_urls>"] },
  ["blocking", "requestBody"]
);

// Rack/Grape route a POST as another verb when it carries a method-override
// HEADER, exactly as they do for the `_method` body field that candidateMethods
// normalizes. onBeforeRequest cannot read headers, so the header form is caught
// here: re-match the policy as the overridden method and cancel if that method
// would be denied. Without this a denied PUT/PATCH/DELETE can be smuggled as a
// POST plus one of these headers.
const METHOD_OVERRIDE_HEADERS = new Set([
  "x-http-method-override", "x-http-method", "x-method-override",
]);
const OVERRIDABLE_METHODS = new Set([
  "GET", "HEAD", "PUT", "POST", "DELETE", "OPTIONS", "PATCH",
]);

function overrideMethodFromHeaders(headers) {
  for (const h of headers || []) {
    if (METHOD_OVERRIDE_HEADERS.has(String(h.name).toLowerCase())) {
      const v = String(h.value || "").trim().toUpperCase();
      if (OVERRIDABLE_METHODS.has(v)) return v;
    }
  }
  return null;
}

chrome.webRequest.onBeforeSendHeaders.addListener(
  function onBeforeSendHeaders(details) {
    if (currentMode === "agent" && !isFromExtension(details)
        && (details.url.startsWith("http://") || details.url.startsWith("https://"))
        && String(details.method).toUpperCase() === "POST") {
      const override = overrideMethodFromHeaders(details.requestHeaders);
      if (override && override !== "POST") {
        const result = findTargetForRequest(override, details.url, null, details.type);
        if (result && (result.error || result.matches.some((m) => m.decision === "deny"))) {
          console.log("[bg] DENY (method-override header " + override + "):", details.method, details.url);
          logDecision(details, result.domain || null, "deny", "method-override header " + override);
          return { cancel: true };
        }
      }
    }
    if (isFromExtension(details) || pendingActionsByRequestId.get(details.requestId) !== "allow_public") {
      return { requestHeaders: details.requestHeaders };
    }
    const filtered = (details.requestHeaders || []).filter(
      (h) => h.name.toLowerCase() !== "cookie"
    );
    console.log("[bg] Stripped Cookie for", details.method, details.url);
    return { requestHeaders: filtered };
  },
  { urls: ["<all_urls>"] },
  ["blocking", "requestHeaders", "extraHeaders"]
);

const clearPending = (details) => pendingActionsByRequestId.delete(details.requestId);
chrome.webRequest.onCompleted.addListener(clearPending, { urls: ["<all_urls>"] });
chrome.webRequest.onErrorOccurred.addListener(clearPending, { urls: ["<all_urls>"] });
chrome.webRequest.onBeforeRedirect.addListener(clearPending, { urls: ["<all_urls>"] });

// ====== BOOTSTRAP ============================================================

loadAllFromStorage();