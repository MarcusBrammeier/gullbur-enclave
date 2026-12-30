/**
 * Shared Escape stack for modal dialogs (P0b). Module singleton so every
 * Dialog instance sees the same ordering; only the top dialog consumes Escape.
 */

const stack: symbol[] = [];

export function pushDialog(id: symbol): void {
  stack.push(id);
}

export function removeDialog(id: symbol): void {
  const index = stack.indexOf(id);
  if (index >= 0) stack.splice(index, 1);
}

export function isTopDialog(id: symbol): boolean {
  return stack.length > 0 && stack[stack.length - 1] === id;
}

export function dialogStackDepth(): number {
  return stack.length;
}
