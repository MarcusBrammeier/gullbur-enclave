# Visual Assets (`v1.0.0-beta.9`)

Editable SVG sources live in [`svg/`](svg/) and are rendered to the PNGs below
with `rsvg-convert` (ImageMagick for multi-size app icons).

| File | Dimensions | Usage |
|---|---|---|
| `hero.png` (`svg/gullbur_hero_v1_0_0_beta_7.svg`) | `1280 × 360` | Top banner in `README.md` |
| `social-preview.png` (`svg/gullbur_social_preview_v1_0_0_beta_7.svg`) | `1280 × 640` | GitHub Repo Settings → General → Social preview |
| `enclave-architecture.png` (`svg/enclave_architecture_v1_0_0_beta_7.svg`) | `1920 × 1080` | Trust-boundary diagram in `docs/ARCHITECTURE.md` |
| `chain-matrix.png` (`svg/chain_matrix_v1_0_0_beta_7.svg`) | `1920 × 1040` | 4-chain capability matrix in `docs/ARCHITECTURE.md` |
| `release-1.0.0-beta.9-16x9.png` | `1920 × 1080` | Landscape release poster (X, Reddit, blog, GitHub Releases) |
| `release-1.0.0-beta.9-9x16.png` | `1080 × 1920` | Vertical release poster (mobile, Discord, Stories) |
| `gullbur-logo.{svg,png}` | `960 × 280` | Standalone Vault Seal + wordmark lockup |
| `gullbur-icon.{svg,png}` | `512 × 512` | Master square app icon (`icons/` holds 256/128/48/32/16 exports) |

Regenerate after a version/stats bump by editing the SVG sources in `svg/` and
re-rendering the PNGs; re-upload `social-preview.png` manually in **GitHub Repo
Settings → General → Social preview**.
