// Vitest stub for SvelteKit's `$app/state` — mutable page state for route tests.
export const page = {
  url: new URL('http://localhost/'),
  status: 500,
  error: null as { message?: string } | null,
  data: {} as Record<string, unknown>,
  state: {} as Record<string, unknown>,
  form: null as unknown,
};

export function __setPageState(next: {
  url?: string;
  status?: number;
  error?: { message?: string } | null;
}): void {
  if (next.url) page.url = new URL(next.url, 'http://localhost');
  if (next.status !== undefined) page.status = next.status;
  if (next.error !== undefined) page.error = next.error;
}

export function __resetPageState(): void {
  page.url = new URL('http://localhost/');
  page.status = 500;
  page.error = null;
}
