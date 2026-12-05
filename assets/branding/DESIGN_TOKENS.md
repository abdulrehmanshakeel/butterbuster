# ButterBuster Design Tokens

Lightweight, cross-platform design tokens shared across `desktop/` and `android/`.
Zero custom font files are bundled; both platforms use native OS system fonts.

## 1. Color Palette

| Token | Hex | Role |
|---|---|---|
| `--bb-bg-navy` | `#0B1220` | Primary window/app background (Deep Navy) |
| `--bb-surface-charcoal` | `#111827` | Cards, toolbar, tabs, panels (Charcoal Surface) |
| `--bb-surface-elevated` | `#1F2937` | Hover states, popovers, active tab highlight |
| `--bb-border-subtle` | `#273244` | 1px dividers and input outlines |
| `--bb-accent-gold` | `#F59E0B` | Primary brand accent, focus ring, active shield (Butter-Gold) |
| `--bb-accent-gold-hover` | `#D97706` | Pressed/hover brand accent |
| `--bb-status-safe` | `#10B981` | Protected / Tor / DoH / Kill-Switch armed (Safe Green) |
| `--bb-status-alert` | `#EF4444` | Blocked / Disconnected / Fail-Closed warning (Alert Red) |
| `--bb-text-primary` | `#F9FAFB` | Primary readable text on dark surfaces |
| `--bb-text-muted` | `#9CA3AF` | Secondary labels, hints, inactive tab titles |

## 2. Typography (System Font Stack Only)

**Rule:** Never bundle `.ttf`, `.otf`, or `.woff2` font files. Rely exclusively on OS system fonts:

- **Desktop UI (CSS / Windows):**
  ```css
  --bb-font-sans: system-ui, -apple-system, BlinkMacSystemFont, "Segoe UI", Roboto, sans-serif;
  --bb-font-mono: "Cascadia Mono", Consolas, ui-monospace, SFMono-Regular, monospace;
  ```
- **Android UI (Kotlin / Compose):**
  - `FontFamily.SansSerif` (maps to Android system `Roboto`)
  - `FontFamily.Monospace` (for URLs, fingerprints, hashes, diagnostics)

## 3. Scale & Shape

| Token | Value | Usage |
|---|---|---|
| `--bb-radius-sm` | `6px` / `6dp` | Buttons, inputs, badges |
| `--bb-radius-md` | `10px` / `10dp` | Cards, popups, dialogs |
| `--bb-radius-pill` | `9999px` | Status pills (Tor / DoH / Shield count) |
| `--bb-space-1` | `4px` / `4dp` | Tight inline gap |
| `--bb-space-2` | `8px` / `8dp` | Standard component padding |
| `--bb-space-3` | `12px` / `12dp` | Toolbar / card spacing |
| `--bb-space-4` | `16px` / `16dp` | Section margin |

## 4. Brand Assets

- Master vector mark: `assets/branding/butterbuster-logo.svg`
- Windows multi-size icon: `assets/branding/butterbuster.ico`
- Export generator: `scripts/export_icons.py`
