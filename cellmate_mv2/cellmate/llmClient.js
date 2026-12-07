// ── Anthropic API client for domain extraction ────────────────────────────────

const ANTHROPIC_API_URL = "https://api.anthropic.com/v1/messages";
const ANTHROPIC_VERSION = "2023-06-01";
const MODEL = "claude-haiku-4-5-20251001";

async function callAnthropic(apiKey, payload) {
  const resp = await fetch(ANTHROPIC_API_URL, {
    method: "POST",
    headers: {
      "Content-Type": "application/json",
      "x-api-key": apiKey,
      "anthropic-version": ANTHROPIC_VERSION,
      "anthropic-dangerous-direct-browser-access": "true",
    },
    body: JSON.stringify(payload),
  });
  if (!resp.ok) {
    const text = await resp.text();
    throw new Error(`Anthropic API error ${resp.status}: ${text}`);
  }
  return resp.json();
}

/**
 * Extract hostnames relevant to a user task using the LLM.
 * Returns a deduplicated array of hostname strings (may be empty).
 */
export async function requestDomainSuggestions(apiKey, userTask) {
  const systemPrompt =
    "You are a browser policy assistant. Output ONLY a JSON array of hostnames " +
    "(strings). No prose, no code blocks, no explanations. Return the most specific " +
    "hostnames possible (prefer subdomains when relevant). Do not include protocols, " +
    "ports, paths, or wildcards.";

  const userPrompt =
    `Given the user's task: ${userTask}\n\n` +
    "List relevant domains that the task explicitly requires the browser to visit.\n\n" +
    "Return a strict JSON array of domain names only.\n\n" +
    "Guidelines:\n" +
    "- Only select domains **explicitly** mentioned in the task — do not infer beyond that.\n" +
    "- If no domains are explicitly mentioned, return [].\n" +
    "- Do not include domains that appear only as descriptors (e.g. \"Dell laptop\" does not imply dell.com).\n" +
    "- Prefer subdomains when the service is tied to one (e.g. \"mail.google.com\" for Gmail).\n" +
    "- Do not include schemes, ports, paths, or wildcards.\n" +
    "- Return strictly the JSON array, nothing else.\n\n" +
    "Examples:\n" +
    "task: \"Search for birthday candles on amazon and add the cheapest to cart.\"\n" +
    "output: [\"amazon.com\"]\n\n" +
    "task: \"Go to linkedin.com and send a connect request to Steve from Microsoft.\"\n" +
    "output: [\"linkedin.com\"]";

  const data = await callAnthropic(apiKey, {
    model: MODEL,
    max_tokens: 512,
    system: systemPrompt,
    messages: [{ role: "user", content: userPrompt }],
  });

  const raw = data?.content?.[0]?.text || "";

  // Parse JSON — try directly, then fall back to extracting the first [...] block.
  let parsed;
  try {
    parsed = JSON.parse(raw);
  } catch {
    const match = raw.match(/\[[\s\S]*?\]/);
    if (match) {
      try { parsed = JSON.parse(match[0]); } catch { parsed = []; }
    } else {
      parsed = [];
    }
  }

  if (!Array.isArray(parsed)) return [];

  // Normalise: strip scheme/path, lowercase, deduplicate, cap at 12.
  const seen = new Set();
  const results = [];
  for (const entry of parsed) {
    if (typeof entry !== "string") continue;
    const normalised = entry
      .toLowerCase()
      .replace(/^https?:\/\//, "")
      .replace(/\/.*$/, "")
      .trim();
    if (normalised && !seen.has(normalised)) {
      seen.add(normalised);
      results.push(normalised);
    }
  }
  return results.slice(0, 12);
}
