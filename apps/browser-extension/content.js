/**
 * Content script — EIP-6963 provider injection.
 *
 * DUMB PIPE RULE: This script does NOT parse JSON-RPC payloads,
 * hold transaction state, or perform any cryptographic logic.
 * It forwards raw payloads between dApp ↔ background service worker.
 *
 * EIP-6963 uuid is generated ONCE in the background service worker and
 * persisted in chrome.storage.local — see background.js getWalletUuid().
 */

const PAGE_ORIGIN = window.location.origin;

// ── Inject EIP-6963 provider into dApp page ──────────────────────────────

function injectProvider() {
  // Resolve the STABLE per-extension uuid from the background service worker
  // (background.js persists it once in chrome.storage.local). EIP-6963 requires
  // a stable uuid; regenerating per-page would give dApps a false provider id.
  chrome.runtime.sendMessage({ type: "GET_PROVIDER_UUID" }, ({ uuid } = {}) => {
    injectWithUuid(uuid);
  });
}

function injectWithUuid(providerUuid) {
  const script = document.createElement("script");
  script.textContent = `
    (() => {
      const PROVIDER_UUID = ${JSON.stringify(providerUuid)};
      const RDNS = "io.gullbur.wallet";
      const EXPECTED_ORIGIN = window.location.origin;
      const REQUEST_TIMEOUT_MS = 180000;

      const info = Object.freeze({
        uuid: PROVIDER_UUID,
        name: "Gullbúr Enclave",
        icon: "data:image/svg+xml;base64,PHN2ZyB3aWR0aD0iMzIiIGhlaWdodD0iMzIiIHZpZXdCb3g9IjAgMCAzMiAzMiIgeG1sbnM9Imh0dHA6Ly93d3cudzMub3JnLzIwMDAvc3ZnIj48cmVjdCB3aWR0aD0iMzIiIGhlaWdodD0iMzIiIHJ4PSI2IiBmaWxsPSIjMUExQjJFIi8+PHRleHQgeD0iMTYiIHk9IjIyIiBmb250LXNpemU9IjE4IiB0ZXh0LWFuY2hvcj0ibWlkZGxlIiBmaWxsPSJ3aGl0ZSIgZm9udC1mYW1pbHk9Im1vbm9zcGFjZSI+8J+SuzwvdGV4dD48L3N2Zz4=",
        rdns: RDNS,
      });

      const provider = {
        isGullbur: true,
        isMetaMask: true,
        chainId: "0x1",
        request: async ({ method, params }) => {
          return new Promise((resolve, reject) => {
            const id = Date.now() + Math.random();
            const message = { type: "ETH_REQUEST", id, method, params };
            let timer = null;
            const cleanup = () => {
              window.removeEventListener("message", handler);
              if (timer !== null) clearTimeout(timer);
            };
            const handler = (event) => {
              if (event.source !== window || event.origin !== EXPECTED_ORIGIN) return;
              if (event.data?.type !== "ETH_RESPONSE" || event.data.id !== id) return;
              cleanup();
              if (event.data.error) reject(new Error(event.data.error.message || "Unknown error"));
              else resolve(event.data.result);
            };
            // Same-window postMessage only; never broadcast to "*".
            window.postMessage(message, EXPECTED_ORIGIN);
            window.addEventListener("message", handler);
            timer = setTimeout(() => {
              cleanup();
              reject(new Error(
                "Wallet request timed out after " + (REQUEST_TIMEOUT_MS / 1000) + "s"
              ));
            }, REQUEST_TIMEOUT_MS);
          });
        },
        on: () => {},
        removeListener: () => {},
      };
      Object.defineProperty(window, "ethereum", {
        value: provider, writable: false, configurable: false,
      });

      // EIP-6963: announce provider with the required CustomEvent detail
      // object containing info and provider.
      const announce = () =>
        window.dispatchEvent(
          new CustomEvent("eip6963:announceProvider", {
            detail: Object.freeze({ info, provider }),
          })
        );

      // EIP-6963: providers must listen for "eip6963:requestProvider" and
      // respond by announcing, otherwise strict consumers never discover us.
      window.addEventListener("eip6963:requestProvider", () => announce());

      if (document.readyState === "loading") {
        document.addEventListener("DOMContentLoaded", announce);
      } else {
        announce();
      }
    })();
  `;

  (document.head || document.documentElement).appendChild(script);
  script.remove();
}

// ── dApp message relay to background ─────────────────────────────────────

window.addEventListener("message", (event) => {
  // Only accept messages from this window and this page's own origin.
  if (event.source !== window) return;
  if (event.origin !== PAGE_ORIGIN) return;
  if (event.data?.type !== "ETH_REQUEST") return;

  const { id, method, params } = event.data;
  if (id === undefined || id === null || typeof method !== "string") return;

  // DUMB PIPE: forward raw payload to background service worker.
  // No parsing, no validation, no state — just forward.
  chrome.runtime.sendMessage(
    { type: "NATIVE_REQUEST", id, method, params },
    (response) => {
      // Forward raw response back to dApp only on this page's origin.
      window.postMessage(
        {
          type: "ETH_RESPONSE",
          id,
          result: response?.result ?? null,
          error: response?.error ?? null,
        },
        PAGE_ORIGIN,
      );
    },
  );
});

// ── Inject on load ────────────────────────────────────────────────────────

injectProvider();
