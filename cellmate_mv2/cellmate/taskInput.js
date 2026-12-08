import { requestDomainSuggestions } from "./llmClient.js";

// ── Storage helpers ───────────────────────────────────────────────────────────

const storageGet = (keys) => new Promise((res, rej) =>
  chrome.storage.local.get(keys, r =>
    chrome.runtime.lastError ? rej(chrome.runtime.lastError) : res(r)
  )
);
const storageSet = (obj) => new Promise((res, rej) =>
  chrome.storage.local.set(obj, () =>
    chrome.runtime.lastError ? rej(chrome.runtime.lastError) : res()
  )
);

// ── DOM refs ──────────────────────────────────────────────────────────────────

const keySavedRow      = document.getElementById("key-saved-row");
const keyInputSection  = document.getElementById("key-input-section");
const keyInput         = document.getElementById("key-input");
const saveKeyBtn       = document.getElementById("save-key-btn");
const changeKeyBtn     = document.getElementById("change-key-btn");
const keyStatus        = document.getElementById("key-status");

const taskInput        = document.getElementById("task-input");
const extractBtn       = document.getElementById("extract-btn");
const extractStatus    = document.getElementById("extract-status");

const resultsSection   = document.getElementById("results-section");
const domainChipsEl    = document.getElementById("domain-chips");
const noDomainMsg      = document.getElementById("no-domains-msg");
const proceedBtn       = document.getElementById("proceed-btn");

// ── State ─────────────────────────────────────────────────────────────────────

let savedApiKey = null;
let extractedDomains = [];

// ── API key management ────────────────────────────────────────────────────────

function showKeySaved() {
  keySavedRow.style.display = "flex";
  keyInputSection.style.display = "none";
  keyStatus.textContent = "";
}

function showKeyInput() {
  keySavedRow.style.display = "none";
  keyInputSection.style.display = "block";
  keyInput.value = "";
  keyInput.focus();
}

saveKeyBtn.addEventListener("click", async () => {
  const val = keyInput.value.trim();
  if (!val) {
    keyStatus.textContent = "Please enter a key.";
    keyStatus.className = "err";
    return;
  }
  try {
    await storageSet({ api_key: val });
    savedApiKey = val;
    keyStatus.textContent = "Key saved.";
    keyStatus.className = "ok";
    setTimeout(showKeySaved, 800);
  } catch (err) {
    keyStatus.textContent = "Failed to save key.";
    keyStatus.className = "err";
  }
});

changeKeyBtn.addEventListener("click", showKeyInput);

// ── Domain extraction ─────────────────────────────────────────────────────────

function setExtractStatus(msg, type = "info") {
  extractStatus.textContent = msg;
  extractStatus.className = type;
}

function renderDomainChips(domains) {
  domainChipsEl.innerHTML = "";
  for (const d of domains) {
    const chip = document.createElement("span");
    chip.className = "domain-chip";
    // A mapped domain (e.g. gitlab.com) is tested on another origin: show it.
    const origin = CellmateSitemap.DOMAIN_ORIGINS[d];
    chip.textContent = origin ? `${d} → ${origin.replace(/^https?:\/\//, "")}` : d;
    domainChipsEl.appendChild(chip);
  }
}

extractBtn.addEventListener("click", async () => {
  const task = taskInput.value.trim();
  if (!task) {
    setExtractStatus("Please enter a task description.", "err");
    return;
  }
  const apiKey = savedApiKey;
  if (!apiKey) {
    setExtractStatus("Please save an Anthropic API key first.", "err");
    return;
  }

  extractBtn.disabled = true;
  extractBtn.textContent = "Extracting…";
  setExtractStatus("Calling LLM for domain extraction…", "info");
  resultsSection.style.display = "none";
  proceedBtn.disabled = true;
  extractedDomains = [];

  try {
    // A task naming the local container ("localhost:8930") gets its policy
    // domain ("gitlab.com"), whose policy and allowed origin cover it.
    extractedDomains = [...new Set(
      (await requestDomainSuggestions(apiKey, task)).map(CellmateSitemap.policyDomainFor)
    )];
  } catch (err) {
    setExtractStatus(`Extraction failed: ${err.message}`, "err");
    extractBtn.disabled = false;
    extractBtn.textContent = "Extract Domains";
    return;
  }

  extractBtn.disabled = false;
  extractBtn.textContent = "Extract Domains";
  setExtractStatus("");

  // Show results section
  resultsSection.style.display = "block";

  if (extractedDomains.length === 0) {
    domainChipsEl.innerHTML = "";
    noDomainMsg.style.display = "block";
    proceedBtn.disabled = true;
  } else {
    noDomainMsg.style.display = "none";
    renderDomainChips(extractedDomains);
    proceedBtn.disabled = false;
  }
});

// ── Proceed to policy selection ───────────────────────────────────────────────

proceedBtn.addEventListener("click", async () => {
  if (extractedDomains.length === 0) return;

  const task = taskInput.value.trim();
  await storageSet({
    __cellmate_task__: task,
    __cellmate_allowed_domains__: extractedDomains,
  });

  const allDomains = extractedDomains.join(",");
  const firstDomain = extractedDomains[0];
  window.location.href =
    `edit.html?domain=${encodeURIComponent(firstDomain)}` +
    `&domains=${encodeURIComponent(allDomains)}` +
    `&domainIndex=0`;
});

// ── Init ──────────────────────────────────────────────────────────────────────

(async function init() {
  const stored = await storageGet(["api_key", "__cellmate_task__", "__cellmate_mode__"]);

  // In agent mode the popup belongs to agentMode.html; this page can still be
  // opened as the manifest's default popup (e.g. right after a reload).
  if (stored.__cellmate_mode__ === "agent") {
    window.location.href = "agentMode.html";
    return;
  }

  if (stored.api_key) {
    savedApiKey = stored.api_key;
    showKeySaved();
  } else {
    showKeyInput();
  }

  // Restore task text if the user is returning mid-flow
  if (stored.__cellmate_task__) {
    taskInput.value = stored.__cellmate_task__;
  }
})();
