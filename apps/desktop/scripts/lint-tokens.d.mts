export function declaredTokens(css: string): Set<string>;
export function scanUndefinedTokens(
  text: string,
  declared: Set<string>,
): Array<{ line: number; name: string }>;
