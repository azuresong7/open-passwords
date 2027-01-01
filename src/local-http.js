export function localHttpOrigin(value) {
  let url;
  try {
    url = new URL(value);
  } catch {
    return null;
  }
  if (url.protocol !== "http:") return null;

  const host = url.hostname;
  if (host.endsWith(".local") || host.endsWith(".local.")) return url.origin;
  if (/^\[f[cd][0-9a-f]{2}:/.test(host)) return url.origin; // IPv6 unique-local addresses
  if (!/^\d+\.\d+\.\d+\.\d+$/.test(host)) return null;

  const [first, second] = host.split(".").map(Number);
  const isPrivate = first === 10 || (first === 172 && second >= 16 && second <= 31) ||
    (first === 192 && second === 168);
  return isPrivate ? url.origin : null;
}

function storageKey(origin) {
  return `localHttpAutofill:${origin}`;
}

export async function localHttpAutofillEnabled(origin) {
  const key = storageKey(origin);
  const values = await chrome.storage.local.get(key);
  return values[key] === true;
}

export async function setLocalHttpAutofill(origin, enabled) {
  const key = storageKey(origin);
  if (enabled) await chrome.storage.local.set({ [key]: true });
  else await chrome.storage.local.remove(key);
}
