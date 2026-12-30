/**
 * Lightweight DOM accessibility assertions (P3).
 *
 * Zero dependencies beyond the DOM: computes accessible names for controls,
 * buttons and links from aria-label / aria-labelledby / <label> / text, then
 * reports structural a11y violations. Used by routes/a11y.test.ts so every
 * route is guarded without adding vitest-axe.
 */

function clean(text: string | null | undefined): string {
  return (text ?? '').replace(/\s+/g, ' ').trim();
}

export function accessibleName(el: Element): string {
  const aria = clean(el.getAttribute('aria-label'));
  if (aria) return aria;

  const labelledby = el.getAttribute('aria-labelledby');
  if (labelledby) {
    const text = clean(
      labelledby
        .split(/\s+/)
        .map((id) => el.ownerDocument.getElementById(id)?.textContent ?? '')
        .join(' '),
    );
    if (text) return text;
  }

  if (el instanceof HTMLInputElement) {
    if (['button', 'submit', 'reset'].includes(el.type) && clean(el.value)) return clean(el.value);
    if (el.type === 'image' && clean(el.alt)) return clean(el.alt);
    if (el.id) {
      const label = Array.from(el.ownerDocument.querySelectorAll('label')).find(
        (candidate) => candidate.getAttribute('for') === el.id,
      );
      const text = clean(label?.textContent);
      if (text) return text;
    }
    const wrap = el.closest('label');
    const wrapped = clean(wrap?.textContent);
    if (wrapped) return wrapped;
    const title = clean(el.getAttribute('title'));
    if (title) return title;
    return '';
  }

  if (el instanceof HTMLSelectElement || el instanceof HTMLTextAreaElement) {
    if (el.id) {
      const label = Array.from(el.ownerDocument.querySelectorAll('label')).find(
        (candidate) => candidate.getAttribute('for') === el.id,
      );
      const text = clean(label?.textContent);
      if (text) return text;
    }
    const wrap = el.closest('label');
    const wrapped = clean(wrap?.textContent);
    if (wrapped) return wrapped;
    const title = clean(el.getAttribute('title'));
    if (title) return title;
    return '';
  }

  if (el instanceof HTMLButtonElement || el instanceof HTMLAnchorElement) {
    const text = clean(el.textContent);
    if (text) return text;
    const img = el.querySelector('img[alt]');
    const alt = clean(img?.getAttribute('alt'));
    if (alt) return alt;
    const title = clean(el.getAttribute('title'));
    if (title) return title;
  }

  return '';
}

function collect(root: ParentNode, selector: string): Element[] {
  const found: Element[] = [];
  if (root instanceof Element && root.matches(selector)) found.push(root);
  found.push(...Array.from(root.querySelectorAll(selector)));
  return found;
}

/**
 * Return a list of human-readable accessibility violations for `root`.
 * Empty array means the rendered subtree passes the lightweight gate.
 */
export function auditDom(root: ParentNode): string[] {
  const violations: string[] = [];
  const label = (el: Element) =>
    `${el.tagName.toLowerCase()}${el.id ? `#${el.id}` : ''}${
      el.getAttribute('data-testid') ? `[${el.getAttribute('data-testid')}]` : ''
    }`;

  // ── Headings ──────────────────────────────────────────────────────────────
  const h1s = collect(root, 'h1');
  if (h1s.length !== 1) {
    violations.push(`expected exactly 1 <h1>, found ${h1s.length}`);
  } else if (!clean(h1s[0].textContent)) {
    violations.push('the page <h1> is empty');
  }

  // ── Form controls need accessible names ───────────────────────────────────
  for (const el of collect(root, 'input:not([type="hidden"]), select, textarea')) {
    if (!accessibleName(el)) violations.push(`unlabelled form control: ${label(el)}`);
  }

  // ── Buttons and links need accessible names ───────────────────────────────
  for (const el of collect(root, 'button, a[href]')) {
    if (!accessibleName(el)) violations.push(`unnamed interactive element: ${label(el)}`);
  }

  // ── Duplicate ids break label/aria references ─────────────────────────────
  const seen = new Map<string, number>();
  for (const el of collect(root, '[id]')) {
    const id = el.id;
    if (!id) continue;
    seen.set(id, (seen.get(id) ?? 0) + 1);
  }
  for (const [id, count] of seen) {
    if (count > 1) violations.push(`duplicate id="${id}" (${count} occurrences)`);
  }

  // ── Tablists & tabs ───────────────────────────────────────────────────────
  for (const list of collect(root, '[role="tablist"]')) {
    if (!accessibleName(list)) violations.push(`tablist without an accessible name: ${label(list)}`);
    const tabs = Array.from(list.querySelectorAll('[role="tab"]'));
    if (tabs.length === 0) violations.push(`tablist with no tabs: ${label(list)}`);
    const tabbable = tabs.filter((tab) => tab.getAttribute('tabindex') !== '-1');
    if (tabbable.length > 1) {
      violations.push(`tablist has ${tabbable.length} tab stops (expected roving tabindex)`);
    }
    for (const tab of tabs) {
      if (!['true', 'false'].includes(tab.getAttribute('aria-selected') ?? '')) {
        violations.push(`tab missing aria-selected: ${label(tab)}`);
      }
      if (!accessibleName(tab)) violations.push(`tab without accessible name: ${label(tab)}`);
    }
  }

  // ── Radiogroups & radios (Segmented, fee pickers) ─────────────────────────
  for (const group of collect(root, '[role="radiogroup"]')) {
    if (!accessibleName(group)) {
      violations.push(`radiogroup without an accessible name: ${label(group)}`);
    }
    const radios = Array.from(group.querySelectorAll('[role="radio"]'));
    if (radios.length === 0) violations.push(`radiogroup with no radios: ${label(group)}`);
    const tabbable = radios.filter(
      (radio) => radio.getAttribute('tabindex') !== '-1' && !(radio as HTMLButtonElement).disabled,
    );
    if (tabbable.length > 1) {
      violations.push(`radiogroup has ${tabbable.length} tab stops (expected roving tabindex)`);
    }
    for (const radio of radios) {
      if (!['true', 'false'].includes(radio.getAttribute('aria-checked') ?? '')) {
        violations.push(`radio missing aria-checked: ${label(radio)}`);
      }
      if (!accessibleName(radio)) {
        violations.push(`radio without accessible name: ${label(radio)}`);
      }
    }
  }

  // ── Images / role=img need names ──────────────────────────────────────────
  for (const img of collect(root, 'img')) {
    if (!img.hasAttribute('alt')) violations.push(`<img> without alt: ${label(img)}`);
  }
  for (const img of collect(root, '[role="img"]')) {
    if (!accessibleName(img)) violations.push(`role="img" without a name: ${label(img)}`);
  }

  return violations;
}
