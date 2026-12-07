const params = new URLSearchParams(location.search);
const url = params.get("url") || "";
try {
  document.getElementById("domain-label").textContent = new URL(url).hostname;
} catch {
  document.getElementById("domain-label").textContent = url || "unknown domain";
}
