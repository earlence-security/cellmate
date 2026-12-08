document.getElementById("back-btn").addEventListener("click", () => window.close());

document.getElementById("stop-btn").addEventListener("click", () => {
  // taskInput.html sends agent mode back here, so leave only once it is stored.
  chrome.storage.local.set({ __cellmate_mode__: "user" }, () => {
    window.location.href = "taskInput.html";
  });
});

const params = new URLSearchParams(location.search);
if (params.get("updated") === "1" && params.get("domain")) {
  const banner = document.getElementById("banner");
  document.getElementById("banner-text").textContent =
    `Policy for ${params.get("domain")} successfully updated`;
  banner.style.display = "block";
  document.getElementById("banner-close").addEventListener("click", () => {
    banner.style.display = "none";
    history.replaceState({}, "", "agentMode.html");
  });
}

(async function loadPolicies() {
  const container = document.getElementById("policies");

  const all = await new Promise((res, rej) =>
    chrome.storage.local.get(null, r =>
      chrome.runtime.lastError ? rej(chrome.runtime.lastError) : res(r)
    )
  );

  const domains = Object.entries(all).filter(
    ([key, val]) => !key.startsWith("__cellmate_") && val?.policy?.rules
  );

  if (domains.length === 0) {
    container.innerHTML = `<div class="no-policies">No active policies found.</div>`;
    return;
  }

  for (const [domain, entry] of domains) {
    const slugs = entry.selected_rule_slugs || [];
    const rules = entry.policy.rules || [];

    let preview;
    if (slugs.length > 0) {
      const rest = slugs.length > 1 ? `, +${slugs.length - 1} more` : "";
      preview = `{"${slugs[0]}": ...${rest}}`;
    } else if (rules.length > 0) {
      preview = `${rules.length} rule${rules.length !== 1 ? "s" : ""} enabled`;
    } else {
      preview = "No rules enabled";
    }

    const card = document.createElement("div");
    card.className = "policy-card";

    const link = document.createElement("a");
    link.className = "policy-domain";
    link.href = `https://${domain}`;
    link.target = "_blank";
    link.textContent = domain;

    const previewEl = document.createElement("div");
    previewEl.className = "policy-preview";
    previewEl.textContent = preview;

    card.append(link, previewEl);
    container.appendChild(card);
  }
})();
