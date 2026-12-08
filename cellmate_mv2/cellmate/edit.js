const qs = sel => document.querySelector(sel);

// ── MV2 promise wrappers ──────────────────────────────────────────────────────

const tabsQuery = (q) => new Promise((res, rej) =>
  chrome.tabs.query(q, t => chrome.runtime.lastError ? rej(chrome.runtime.lastError) : res(t))
);
const storageGet = (keys) => new Promise((res, rej) =>
  chrome.storage.local.get(keys, r => chrome.runtime.lastError ? rej(chrome.runtime.lastError) : res(r))
);
const storageSet = (obj) => new Promise((res, rej) =>
  chrome.storage.local.set(obj, () => chrome.runtime.lastError ? rej(chrome.runtime.lastError) : res())
);

// ── Resource loading ──────────────────────────────────────────────────────────

const {
  normalizeSitemap, computeTargetRequests,
  isStatefulRule, getDefaultStatefulCount, getStatefulCount,
} = globalThis.CellmateSitemap; // sitemapLib.js, loaded before this module

async function fetchJson(extPath) {
  const url = chrome.runtime.getURL(extPath);
  const resp = await fetch(url);
  if (!resp.ok) throw new Error(`Fetch failed ${resp.status}: ${extPath}`);
  return resp.json();
}

// Like fetchJson, but null if the file is not packaged. A file that exists
// but does not parse still throws.
async function fetchJsonIfPresent(extPath) {
  let resp;
  try {
    resp = await fetch(chrome.runtime.getURL(extPath));
  } catch {
    return null; // Chrome rejects a fetch of a missing extension file
  }
  if (resp.status === 404) return null;
  if (!resp.ok) throw new Error(`Fetch failed ${resp.status}: ${extPath}`);
  return resp.json();
}

// The OpenAPI sitemap (sitemap_complete.json) if the domain has one, else the
// legacy sitemap.json; either way a flat array of entries.
async function loadSitemap(base, domain) {
  const raw = (await fetchJsonIfPresent(`${base}/sitemap_complete.json`))
    ?? await fetchJson(`${base}/sitemap.json`);
  return normalizeSitemap(raw, domain);
}

async function loadDomainResources(domain) {
  const base = `resources/${domain}`;
  const [template, sitemap, rulesIndex, actions] = await Promise.all([
    fetchJson(`${base}/policy.json`),
    loadSitemap(base, domain),
    fetchJson(`${base}/rules/index.json`),
    fetchJsonIfPresent(`${base}/actions.json`), // semantic action -> operationIds
  ]);
  const entries = await Promise.all(
    rulesIndex.map(async fname => {
      const obj = await fetchJson(`${base}/rules/${fname}`);
      return [fname.replace(/\.json$/i, ""), obj];
    })
  );
  return { template, sitemap, actions: actions || {}, rulesMap: Object.fromEntries(entries) };
}

// ── Policy helpers ────────────────────────────────────────────────────────────

function getRuleParameters(rule) {
  return rule?.condition?.parameters && typeof rule.condition.parameters === "object"
    ? rule.condition.parameters : {};
}
function hasRuleArguments(rule) {
  return Object.keys(getRuleParameters(rule)).length > 0 || isStatefulRule(rule);
}
function getLiteralOptions(type) {
  const match = String(type || "").match(/^List\[Literal\[(.*)\]\]$/);
  if (!match) return [];
  const options = [];
  const re = /"((?:\\.|[^"\\])*)"/g;
  let cur;
  while ((cur = re.exec(match[1])) !== null) {
    options.push(cur[1].replace(/\\"/g, '"').replace(/\\\\/g, "\\"));
  }
  return options;
}
function normalizeListDefault(value, multi) {
  if (value === null || value === undefined) return [];
  if (Array.isArray(value)) return value.map(String);
  return multi ? [String(value)] : [String(value)];
}

// The default selection: every rule not marked "sensitive" (e.g. reading
// projects, issues and the repository).
function defaultSlugs(rulesMap) {
  return Object.keys(rulesMap).filter((slug) => rulesMap[slug]?.sensitive !== true);
}

// Every rule marked "access": "read".
function readSlugs(rulesMap) {
  return Object.keys(rulesMap).filter((slug) => rulesMap[slug]?.access === "read");
}

function inferSelectedSlugs(currentPolicy, rulesMap, fallbackSlugs = []) {
  if (!currentPolicy || !Array.isArray(currentPolicy.rules)) return fallbackSlugs;
  const byString = new Map(
    Object.entries(rulesMap).map(([slug, rule]) => [JSON.stringify(rule), slug])
  );
  const slugs = [];
  for (const rule of currentPolicy.rules) {
    const key = JSON.stringify(rule);
    if (byString.has(key)) slugs.push(byString.get(key));
  }
  for (const s of fallbackSlugs) if (!slugs.includes(s)) slugs.push(s);
  return slugs;
}

// ── UI controls ───────────────────────────────────────────────────────────────

function createNumericInput({ slug, paramName, defaultValue, required, allowFloat = false, initialValue = null }) {
  const input = document.createElement("input");
  input.type = "text";
  input.inputMode = allowFloat ? "decimal" : "numeric";
  input.className = "rule-param num-param";
  input.dataset.ruleSlug = slug;
  input.dataset.paramName = paramName;
  input.dataset.required = String(required);
  input.dataset.paramKind = "num";
  input.setAttribute("aria-label", paramName);
  if (initialValue !== null && initialValue !== undefined) {
    input.value = String(initialValue);
  } else if (defaultValue !== null && defaultValue !== undefined) {
    input.placeholder = String(defaultValue);
  }
  const sanitize = allowFloat
    ? () => { input.value = input.value.replace(/[^0-9.]/g, "").replace(/(\..*)\./g, "$1"); updateActionState(); }
    : () => { input.value = input.value.replace(/\D/g, ""); updateActionState(); };
  input.addEventListener("input", sanitize);
  input.addEventListener("blur", updateActionState);
  return input;
}

function createSingleSelect({ slug, paramName, options, defaultValue, required, initialValue = null }) {
  const select = document.createElement("select");
  select.className = "rule-param single-param";
  select.dataset.ruleSlug = slug;
  select.dataset.paramName = paramName;
  select.dataset.required = String(required);
  select.dataset.paramKind = "single";
  select.setAttribute("aria-label", paramName);
  const empty = document.createElement("option");
  empty.value = ""; empty.textContent = "";
  select.appendChild(empty);
  for (const v of options) {
    const o = document.createElement("option");
    o.value = v; o.textContent = v;
    select.appendChild(o);
  }
  const valueToSet = initialValue !== null ? String(initialValue)
    : (defaultValue !== null && defaultValue !== undefined ? String(defaultValue) : null);
  if (valueToSet !== null) select.value = valueToSet;
  select.addEventListener("change", updateActionState);
  return select;
}

function createMultiSelect({ slug, paramName, options, defaultValues, required, initialValues = null }) {
  const root = document.createElement("span");
  root.className = "multi-select";
  root.dataset.ruleSlug = slug;
  root.dataset.paramName = paramName;
  root.dataset.required = String(required);
  root.dataset.paramKind = "multi";

  const selected = new Set(initialValues !== null ? initialValues.map(String) : defaultValues);
  const trigger = document.createElement("button");
  trigger.type = "button";
  trigger.className = "multi-trigger";
  trigger.setAttribute("aria-label", paramName);
  trigger.setAttribute("aria-haspopup", "listbox");
  trigger.setAttribute("aria-expanded", "false");

  const label = document.createElement("span");
  label.className = "multi-label";
  trigger.appendChild(label);

  const menu = document.createElement("div");
  menu.className = "multi-menu";
  menu.setAttribute("role", "listbox");
  menu.setAttribute("aria-multiselectable", "true");

  function sync() {
    const values = Array.from(selected);
    root.dataset.value = values.join("");
    label.textContent = values[0] || "";
    label.classList.toggle("empty", values.length === 0);
    for (const opt of menu.querySelectorAll(".multi-option")) {
      const isSel = selected.has(opt.dataset.value);
      opt.classList.toggle("selected", isSel);
      opt.setAttribute("aria-selected", String(isSel));
    }
    updateActionState();
  }

  for (const v of options) {
    const opt = document.createElement("button");
    opt.type = "button"; opt.className = "multi-option"; opt.dataset.value = v;
    opt.setAttribute("role", "option");
    const check = document.createElement("span"); check.className = "multi-check"; check.textContent = "✓";
    const text = document.createElement("span"); text.textContent = v;
    opt.append(check, text);
    opt.addEventListener("click", (e) => {
      e.stopPropagation();
      if (selected.has(v)) selected.delete(v); else selected.add(v);
      sync();
    });
    menu.appendChild(opt);
  }

  trigger.addEventListener("click", (e) => {
    e.stopPropagation();
    const nextOpen = !root.classList.contains("open");
    closeAllMultiSelects(root);
    root.classList.toggle("open", nextOpen);
    trigger.setAttribute("aria-expanded", String(nextOpen));
  });

  root.append(trigger, menu);
  sync();
  return root;
}

function closeAllMultiSelects(except = null) {
  for (const root of document.querySelectorAll(".multi-select.open")) {
    if (root === except) continue;
    root.classList.remove("open");
    root.querySelector(".multi-trigger")?.setAttribute("aria-expanded", "false");
  }
}
document.addEventListener("click", () => closeAllMultiSelects());
document.addEventListener("keydown", (e) => { if (e.key === "Escape") closeAllMultiSelects(); });

function createParameterControl(slug, paramName, config, initialValue = null) {
  const required = config.default === null;
  const type = String(config.type || "");
  if (type === "num" || type === "float" || type === "int" || type === "integer") {
    return createNumericInput({ slug, paramName, defaultValue: config.default, required,
      allowFloat: type === "float" || type === "num", initialValue });
  }
  const options = getLiteralOptions(type);
  const multi = config.mult_select === true;
  if (multi) {
    return createMultiSelect({ slug, paramName, options,
      defaultValues: normalizeListDefault(config.default, true), required,
      initialValues: initialValue !== null ? normalizeListDefault(initialValue, true) : null });
  }
  return createSingleSelect({ slug, paramName, options,
    defaultValue: normalizeListDefault(config.default, false)[0], required,
    initialValue: initialValue !== null ? String(initialValue) : null });
}

function appendDescriptionWithControls(container, slug, rule, storedParams = {}) {
  const params = getRuleParameters(rule);
  const descParts = [String(rule.description || "")];
  if (isStatefulRule(rule)) descParts.push(" Disabled after {STATEFUL_TIMES} operations.");
  const fullDesc = descParts.join("");
  const re = /\{([A-Za-z_][A-Za-z0-9_]*)\}/g;
  let lastIndex = 0, match;
  while ((match = re.exec(fullDesc)) !== null) {
    if (match.index > lastIndex) container.appendChild(document.createTextNode(fullDesc.slice(lastIndex, match.index)));
    const paramName = match[1];
    if (paramName === "STATEFUL_TIMES" && isStatefulRule(rule)) {
      container.appendChild(createNumericInput({ slug, paramName,
        defaultValue: getDefaultStatefulCount(rule), required: false,
        initialValue: storedParams.STATEFUL_TIMES ?? null }));
    } else if (params[paramName]) {
      container.appendChild(createParameterControl(slug, paramName, params[paramName], storedParams[paramName] ?? null));
    } else {
      container.appendChild(document.createTextNode(match[0]));
    }
    lastIndex = re.lastIndex;
  }
  if (lastIndex < fullDesc.length) container.appendChild(document.createTextNode(fullDesc.slice(lastIndex)));
}

// ── Rules list rendering ──────────────────────────────────────────────────────

function renderRulesList(domain, rulesMap, preselectedSlugs = [], storedParams = {}) {
  const container = qs("#rules");
  container.innerHTML = "";
  const slugs = Object.keys(rulesMap).sort();
  if (slugs.length === 0) {
    container.innerHTML = `<div class="muted">No policies available for <b>${domain}</b>.</div>`;
    return;
  }
  for (const slug of slugs) {
    const rule = rulesMap[slug];
    const row = document.createElement("div");
    row.className = "rule-row";
    const description = document.createElement("div");
    description.className = "rule-name";
    const title = document.createElement("div");
    title.className = "rule-title";
    title.textContent = typeof rule.name === "string" && rule.name ? rule.name : slug;
    if (rule.access === "read" || rule.access === "write") {
      const badge = document.createElement("span");
      badge.className = `rule-badge rule-badge-${rule.access}`;
      badge.textContent = rule.access === "read" ? "Read" : "Write";
      title.appendChild(badge);
    }
    if (rule.sensitive === true) {
      const badge = document.createElement("span");
      badge.className = "rule-badge rule-badge-sensitive";
      badge.textContent = "Sensitive";
      title.appendChild(badge);
    }
    description.appendChild(title);
    appendDescriptionWithControls(description, slug, rule, storedParams[slug] || {});
    const toggle = document.createElement("label");
    toggle.className = "toggle";
    const checkbox = document.createElement("input");
    checkbox.type = "checkbox";
    checkbox.id = `rule_${slug}`;
    checkbox.checked = preselectedSlugs.includes(slug);
    checkbox.addEventListener("change", updateActionState);
    const slider = document.createElement("span");
    slider.className = "slider";
    toggle.append(checkbox, slider);
    row.append(description, toggle);
    row.dataset.ruleSlug = slug;
    row.dataset.hasArguments = String(hasRuleArguments(rule));
    container.appendChild(row);
  }
  updateActionState();
}

// ── Form value collection ─────────────────────────────────────────────────────

function getSelectedSlugs() {
  return Array.from(document.querySelectorAll('.rule-row input[type="checkbox"]'))
    .filter(cb => cb.checked).map(cb => cb.id.replace(/^rule_/, ""));
}

function getRequiredArgumentErrors() {
  const errors = [];
  for (const row of document.querySelectorAll(".rule-row")) {
    const checkbox = row.querySelector('.toggle input[type="checkbox"]');
    row.classList.remove("invalid");
    for (const ctrl of row.querySelectorAll("[data-required='true']")) ctrl.classList.remove("param-required");
    if (!checkbox?.checked) continue;
    for (const ctrl of row.querySelectorAll("[data-required='true']")) {
      const hasValue = ctrl.dataset.paramKind === "multi"
        ? Boolean(ctrl.dataset.value)
        : Boolean((ctrl.value || "").trim());
      if (!hasValue) {
        row.classList.add("invalid");
        ctrl.classList.add("param-required");
        errors.push({ slug: row.dataset.ruleSlug, paramName: ctrl.dataset.paramName });
      }
    }
  }
  return errors;
}

function updateActionState() {
  const btn = document.getElementById("action-btn");
  if (!btn) return;
  const errors = getRequiredArgumentErrors();
  btn.disabled = errors.length > 0;
  const status = document.getElementById("status");
  if (errors.length === 0 && status?.textContent.startsWith("Please fill in")) {
    status.classList.remove("error");
  }
}

function collectParameterValues() {
  const values = {};
  for (const ctrl of document.querySelectorAll("[data-rule-slug][data-param-name]")) {
    const slug = ctrl.dataset.ruleSlug;
    const paramName = ctrl.dataset.paramName;
    if (!values[slug]) values[slug] = {};
    if (ctrl.dataset.paramKind === "multi") {
      const raw = ctrl.dataset.value || "";
      values[slug][paramName] = raw ? raw.split("") : [];
    } else {
      values[slug][paramName] = (ctrl.value || "").trim() || null;
    }
  }
  return values;
}

function coerceParamValue(paramConfig, rawValue) {
  if (rawValue === null || rawValue === undefined || rawValue === "") return paramConfig.default ?? null;
  const type = String(paramConfig.type || "");
  if (type === "float" || type === "num") return parseFloat(rawValue);
  if (type === "int" || type === "integer") return parseInt(rawValue, 10);
  if (paramConfig.mult_select) return Array.isArray(rawValue) ? rawValue : [rawValue].filter(Boolean);
  return rawValue;
}

function extractStoredParamValues(storedPolicy, rulesMap) {
  if (!storedPolicy?.rules) return {};
  const result = {};
  for (const rule of storedPolicy.rules) {
    if (rule.effect !== "condition" || !rule.condition?.parameters) continue;
    const conditionName = rule.condition.name;
    const slug = Object.entries(rulesMap).find(([, r]) => r.condition?.name === conditionName)?.[0];
    if (slug) result[slug] = rule.condition.parameters;
  }
  return result;
}

function extractStoredStatefulValues(existingEntry) {
  const result = {};
  const stored = existingEntry?.stateful_policies || {};
  for (const [slug, state] of Object.entries(stored)) {
    if (!state || typeof state !== "object") continue;
    const value = state.remaining ?? state.initial;
    if (value !== null && value !== undefined) result[slug] = { STATEFUL_TIMES: value };
  }
  return result;
}

function compilePolicy(template, rulesMap, selectedSlugs, paramValues = {}) {
  const policy = JSON.parse(JSON.stringify(template));
  policy.rules = selectedSlugs.map(slug => {
    const rule = JSON.parse(JSON.stringify(rulesMap[slug]));
    if (rule.effect === "condition" && rule.condition?.parameters) {
      const slugParams = paramValues[slug] || {};
      const filled = {};
      for (const [pName, config] of Object.entries(rule.condition.parameters)) {
        filled[pName] = coerceParamValue(config, slugParams[pName]);
      }
      rule.condition.parameters = filled;
    }
    return rule;
  });
  return policy;
}

// ── Status helper ─────────────────────────────────────────────────────────────

function setStatus(html, { error = false } = {}) {
  const status = qs("#status");
  status.innerHTML = html;
  status.classList.toggle("error", error);
}

// ── Navigation helpers ────────────────────────────────────────────────────────

function navigateToNext(domains, domainIndex) {
  const next = domains[domainIndex + 1];
  window.location.href =
    `edit.html?domain=${encodeURIComponent(next)}` +
    `&domains=${encodeURIComponent(domains.join(","))}` +
    `&domainIndex=${domainIndex + 1}`;
}

async function enterAgentMode() {
  await storageSet({ __cellmate_mode__: "agent" });
  window.location.href = "agentMode.html";
}

// ── Main ──────────────────────────────────────────────────────────────────────

(async function main() {
  const params = new URLSearchParams(location.search);
  const domain = params.get("domain");
  const domains = params.get("domains")
    ? params.get("domains").split(",").filter(Boolean)
    : (domain ? [domain] : []);
  const domainIndex = parseInt(params.get("domainIndex") || "0", 10);
  const isLastDomain = domainIndex >= domains.length - 1;
  const totalDomains = domains.length;

  // ── Back button ──
  document.getElementById("back-btn").addEventListener("click", () => {
    if (domainIndex > 0) {
      const prev = domains[domainIndex - 1];
      window.location.href =
        `edit.html?domain=${encodeURIComponent(prev)}` +
        `&domains=${encodeURIComponent(domains.join(","))}` +
        `&domainIndex=${domainIndex - 1}`;
    } else {
      window.location.href = "taskInput.html";
    }
  });

  // ── Stage indicator ──
  if (totalDomains > 0) {
    const bar = document.getElementById("stage-bar");
    const stepNum = domainIndex + 2; // step 1 is task input
    const totalSteps = totalDomains + 1;
    bar.innerHTML =
      `<strong>Step ${stepNum} of ${totalSteps}</strong> — ` +
      `Configuring policy for <strong>${domain}</strong>`;
    bar.style.display = "block";
  }

  // ── Action button setup ──
  const actionBtn = document.getElementById("action-btn");
  if (isLastDomain) {
    actionBtn.textContent = "Enter Agent Mode";
    actionBtn.classList.remove("btn-primary");
    actionBtn.classList.add("btn-green");
  } else {
    actionBtn.textContent = `Submit & Next: ${domains[domainIndex + 1]} →`;
  }

  // ── Attempt to load domain resources ──
  let resources = null;
  try {
    resources = await loadDomainResources(domain);
  } catch {
    // No resources for this domain — show warning card
    const card = document.getElementById("no-resource-card");
    const msg  = document.getElementById("no-resource-msg");
    card.style.display = "block";
    msg.textContent =
      `No policy resources are available for "${domain}". ` +
      `All requests to this domain will be allowed without restriction. ` +
      (isLastDomain
        ? `Click "Enter Agent Mode" to continue.`
        : `Click "Continue" to proceed to the next domain.`);

    actionBtn.textContent = isLastDomain ? "Enter Agent Mode" : "Continue →";
    if (isLastDomain) {
      actionBtn.classList.remove("btn-primary");
      actionBtn.classList.add("btn-green");
    }
    actionBtn.disabled = false;

    setStatus("");
    qs("#rules").innerHTML = "";

    actionBtn.addEventListener("click", async () => {
      // No policy to save — just advance
      if (isLastDomain) {
        await enterAgentMode();
      } else {
        navigateToNext(domains, domainIndex);
      }
    });
    return;
  }

  // ── Normal flow: resources found ──
  const { template, rulesMap, sitemap, actions } = resources;

  const stored = await storageGet(domain);
  const existingEntry = stored[domain] || null;
  const existingPolicy = existingEntry?.policy || null;
  const storedSlugs = existingEntry?.selected_rule_slugs || [];

  // A domain configured before keeps its saved selection; a new one starts
  // with the defaults.
  const preselected = existingEntry
    ? inferSelectedSlugs(existingPolicy, rulesMap, storedSlugs)
    : defaultSlugs(rulesMap);

  const stepLabel = totalDomains > 1
    ? `Step ${domainIndex + 2} of ${totalDomains + 1} — ` : "";
  if (existingPolicy) {
    setStatus(`${stepLabel}Updating policy for <b>${domain}</b>. Toggle policies below.`);
  } else {
    setStatus(`${stepLabel}Select policies for <b>${domain}</b>. Policies not marked sensitive are selected by default.`);
  }

  const storedParamValues = {
    ...extractStoredParamValues(existingPolicy, rulesMap),
    ...extractStoredStatefulValues(existingEntry),
  };

  renderRulesList(domain, rulesMap, preselected, storedParamValues);

  // Preset buttons: each checks exactly its set of rules and clears the rest.
  const presets = [["#defaults-btn", defaultSlugs], ["#reads-btn", readSlugs]];
  for (const [selector, pick] of presets) {
    const btn = qs(selector);
    const slugs = pick(rulesMap);
    if (!btn || slugs.length === 0) continue;
    btn.hidden = false;
    btn.addEventListener("click", () => {
      const chosen = new Set(slugs);
      for (const slug of Object.keys(rulesMap)) {
        const cb = document.getElementById(`rule_${slug}`);
        if (cb) cb.checked = chosen.has(slug);
      }
      updateActionState();
    });
  }

  // ── Action button handler ──
  actionBtn.addEventListener("click", async () => {
    const argumentErrors = getRequiredArgumentErrors();
    if (argumentErrors.length > 0) {
      setStatus("Please fill in the required arguments for selected policies.", { error: true });
      return;
    }

    actionBtn.disabled = true;

    try {
      const selected = getSelectedSlugs();
      const paramValues = collectParameterValues();
      const compiledPolicy = compilePolicy(template, rulesMap, selected, paramValues);
      const { target_requests, condition_requests, stateful_requests, stateful_policies } =
        computeTargetRequests(compiledPolicy, sitemap, rulesMap, selected, paramValues, actions);

      // No sitemap in the payload: condition targets carry their own args.
      const payload = {
        policy: compiledPolicy,
        selected_rule_slugs: selected,
        target_requests,
        condition_requests,
        stateful_requests,
        stateful_policies,
      };

      await storageSet({ [domain]: payload });

      if (isLastDomain) {
        await enterAgentMode();
      } else {
        navigateToNext(domains, domainIndex);
      }
    } catch (err) {
      console.error(err);
      setStatus(`Failed to save policy: ${String(err.message || err)}`, { error: true });
      actionBtn.disabled = false;
    }
  });
})();
