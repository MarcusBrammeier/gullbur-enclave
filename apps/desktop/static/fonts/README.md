# Bundled UI fonts

Both families ship as variable Latin WOFF2 subsets so the desktop bundle stays
CSP-clean (`font-src 'self' data:` — no CDN, no runtime download).

| File | Family | Axes / weights | Latin subset size | Source |
|---|---|---|---|---|
| `Inter-latin-var.woff2` | Inter | `wght` 400–700 (full variable axis) | 48,368 bytes | Google Fonts `Inter` v21 Latin subset (`fonts.gstatic.com`), SIL OFL 1.1 |
| `JetBrainsMono-latin-var.woff2` | JetBrains Mono | `wght` 400–500 | 31,432 bytes | Google Fonts `JetBrains Mono` v24 Latin subset (`fonts.gstatic.com`), SIL OFL 1.1 |

The Latin subset covers `U+0000-00FF`, `U+0131`, `U+0152-0153`, `U+02BB-02BC`,
`U+02C6`, `U+02DA`, `U+02DC`, `U+0304`, `U+0308`, `U+0329`, `U+2000-206F`,
`U+20AC`, `U+2122`, `U+2191`, `U+2193`, `U+2212`, `U+2215`, `U+FEFF`, `U+FFFD`
(the same range Google Fonts declares as `/* latin */`).

Upstream sources:
- Inter — https://github.com/rsms/inter/releases/tag/v4.1 — licence in `Inter-OFL.txt`
- JetBrains Mono — https://github.com/JetBrains/JetBrainsMono/releases/tag/v2.304 — licence in `JetBrainsMono-OFL.txt`

`@font-face` rules live in `src/lib/tokens/tokens.css` with `font-display: swap`
and point at `/fonts/*.woff2` (SvelteKit `static/`). The family stacks are exposed
as `--g-font-sans` and `--g-font-mono`.

SHAs (256):

```
7607354f1c7c3affaa83d5efbc70b35528d5f4a9d2976f5537c21a5ffc9caa90  Inter-latin-var.woff2
83c005d49d8a6a50474c73a5a36ac0468076e9c4a29da7bdb14995d80560a5be  JetBrainsMono-latin-var.woff2
```
