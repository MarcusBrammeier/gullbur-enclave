/**
 * Background Service Worker — Native Messaging Bridge.
 *
 * DUMB PIPE RULE: This script does NOT parse JSON-RPC, hold state,
 * or perform any cryptographic/routing logic. Its sole job is:
 *
 *   1. Receive raw payload from content script
 *   2. Stamp the dApp origin onto the envelope
 *   3. Forward to native host (extension-relay Rust crate)
 *   4. Return raw response to content script
 *
 * Encrypted vault IPC frames (`__encrypted__`) never reach this worker: the
 * Rust native host negotiates the vault session_key and owns all AES-GCM
 * session encryption/decryption, forwarding only plaintext JSON-RPC results.
 */

const NATIVE_HOST = "com.gullbur.wallet.relay";

/** Validate the browser-provided sender before forwarding anything. */
function validateSenderOrigin(sender) {
  // Content-script messages come from this extension only.
  if (!sender || sender.id !== chrome.runtime.id) return null;
  const rawOrigin = typeof sender.origin === "string" ? sender.origin.trim() : "";
  if (!rawOrigin) return null;
  let origin;
  try {
    origin = new URL(rawOrigin).origin;
  } catch {
    return null;
  }
  // Only real web pages may talk to the wallet relay.
  if (!origin.startsWith("http://") && !origin.startsWith("https://")) return null;
  // If the browser supplied the tab/page URL, the origin must match it.
  const pageUrl = sender.tab?.url ?? sender.url ?? "";
  if (pageUrl) {
    try {
      if (new URL(pageUrl).origin !== origin) return null;
    } catch {
      return null;
    }
  }
  return origin;
}

// ── Message handler: content script → native host ─────────────────────────

chrome.runtime.onMessage.addListener((message, sender, sendResponse) => {
  // Only handle NATIVE_REQUEST messages — ignore everything else
  if (message?.type !== "NATIVE_REQUEST") {
    return false; // not handled, don't keep channel open
  }

  const { id, method, params } = message;

  // SECURITY: validate the sender origin and stamp it onto the envelope.
  // The Rust native host also validates its browser-provided argv origin.
  const origin = validateSenderOrigin(sender);
  if (!origin) {
    sendResponse({
      id,
      result: null,
      error: {
        code: -32600,
        message: "Rejected: invalid sender origin",
      },
    });
    return true;
  }

  const envelope = {
    origin,          // stamped by service worker, verified by Rust
    method,          // raw eth_* method — NOT parsed
    params: params ?? null,  // raw params — NOT parsed
    id,              // request correlation ID
  };

  // DUMB PIPE: forward raw envelope to native host.
  // chrome.runtime.sendNativeMessage handles JSON serialization.
  chrome.runtime.sendNativeMessage(NATIVE_HOST, envelope, (response) => {
    if (chrome.runtime.lastError) {
      console.error(
        `[foss-wallet] Native host error: ${chrome.runtime.lastError.message}`,
      );
      sendResponse({
        id,
        error: {
          code: -32000,
          message: `Native host unavailable: ${chrome.runtime.lastError.message}`,
        },
      });
      return;
    }

    // DUMB PIPE: forward raw response back to content script.
    // The native host echoes our caller id (float/string); keep it so the
    // dApp's pending promise matches. Only fall back to the local id if the
    // host omitted one.
    const responseId =
      response && response.id !== undefined && response.id !== null
        ? response.id
        : id;
    sendResponse({
      id: responseId,
      result: response?.result ?? null,
      error: response?.error ?? null,
    });
  });

  // Return true to keep the message channel open for async sendResponse
  return true;
});

// ── Extension lifecycle ───────────────────────────────────────────────────

chrome.runtime.onInstalled.addListener(() => {
  console.log("[gullbur] Gullbúr Enclave extension installed");
  console.log(`[gullbur] Native host: ${NATIVE_HOST}`);
});

// ── Stable per-extension EIP-6963 UUID ────────────────────────────────────
// EIP-6963 requires a STABLE uuid per wallet (not regenerated per page). We
// generate it once and persist in chrome.storage.local so every page and every
// reload of a dApp sees the SAME provider identity.
function generateUUID() {
  const buf = new Uint8Array(16);
  crypto.getRandomValues(buf);
  buf[6] = (buf[6] & 0x0f) | 0x40; // version 4
  buf[8] = (buf[8] & 0x3f) | 0x80; // variant 10
  const hex = Array.from(buf, (b) => b.toString(16).padStart(2, "0"));
  return [
    hex.slice(0, 4).join(""),
    hex.slice(4, 6).join(""),
    hex.slice(6, 8).join(""),
    hex.slice(8, 10).join(""),
    hex.slice(10).join(""),
  ].join("-");
}

// Resolve the wallet UUID, generating + persisting it on first call.
async function getWalletUuid() {
  const stored = await chrome.storage.local.get("eip6963Uuid");
  if (stored?.eip6963Uuid) return stored.eip6963Uuid;
  const uuid = generateUUID();
  await chrome.storage.local.set({ eip6963Uuid: uuid });
  return uuid;
}

// Tell the content script what identity to announce. The content script calls
// this over port messaging instead of duplicating the uuid-random in each page
// (which would violate EIP-6963's stable-uuid requirement).
chrome.runtime.onMessage.addListener((message, _sender, sendResponse) => {
  if (message?.type === "GET_PROVIDER_UUID") {
    getWalletUuid().then((uuid) => sendResponse({ uuid }));
    return true; // async response
  }
  return false;
});

// ── Native host connection test ───────────────────────────────────────────

chrome.runtime.onStartup?.addListener(() => {
  chrome.runtime.sendNativeMessage(
    NATIVE_HOST,
    { origin: "chrome-extension://self", method: "eth_chainId", params: null, id: 0 },
    () => {
      if (chrome.runtime.lastError) {
        console.warn(
          `[foss-wallet] Native host not available on startup: ${chrome.runtime.lastError.message}`,
        );
      } else {
        console.log("[foss-wallet] Native host connected");
      }
    },
  );
});
