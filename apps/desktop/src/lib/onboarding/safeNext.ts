/**
 * Safe internal redirect target for `?next=` (shared by /lock and /onboarding).
 *
 * The layout guard redirects to `/lock?next=<path>`. Only same-origin absolute
 * paths are honoured: protocol-relative URLs, backslashes, control characters
 * and loop targets (`/lock`, `/onboarding`) fall back to `/`.
 */
export function safeNextPath(raw: string | null | undefined, fallback = '/'): string {
  if (!raw) return fallback;
  const value = raw.trim();
  if (!value) return fallback;
  if (!value.startsWith('/') || value.startsWith('//')) return fallback;
  if (value.includes('\\')) return fallback;
  if (/[\u0000-\u001f\u007f]/.test(value)) return fallback;
  if (/^\/(?:lock|onboarding)(?:[/?#]|$)/.test(value)) return fallback;
  return value;
}
