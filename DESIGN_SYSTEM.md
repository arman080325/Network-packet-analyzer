# NetScope design system

The web app's styles are in `webapp/css/app.css`. Brand colours and typefaces come from `webapp/BRAND_GUIDELINES.md`.

The logo is the N of connected nodes. `webapp/NetScope_Short_Icon_Dark_Mode.png` is the original; `logo-mark.png` (page header), the favicons, `apple-touch-icon-180.png` and `app-icon-512.png` are smaller copies of it. The name beside it is text in Chakra Petch.

## Principles

1. **Explain first, show data second.** Each finding starts with a plain sentence. Packets are one step away.
2. **The map is the one bold element.** Everything around it stays quiet.
3. **Colour never works alone.** Every status also has a shape and a word.

## Colours

Both themes use the same names, defined at the top of `app.css`. The map reads them from there, so change a colour only once.

| Token | Dark | Light | Used for |
|---|---|---|---|
| `--void` | `#060911` | `#EAF0F8` | Background behind the map |
| `--surface` | `#0F1726` | `#FFFFFF` | Panels |
| `--raised` | `#17223A` | `#EAF0F8` | Buttons and fields |
| `--line` | `#223049` | `#D3DCEA` | Borders |
| `--text` | `#EAF1FB` | `#101826` | Text |
| `--muted` | `#94A3C2` | `#536079` | Secondary text |
| `--signal` | `#31F2A0` | `#0B8A60` | Brand, main button, all clear |
| `--danger` | `#FF3E6C` | `#D6274F` | Likely attacker, serious |
| `--warn` | `#FFB13C` | `#C78400` | Suspicious, warning |
| `--affected` | `#9B7DFF` | `#6438E0` | Affected device |
| `--steel` | `#5D77A3` | `#7E93B5` | Ordinary devices and bars |

Map colours must be written as `#rrggbb`, because the map adds transparency to them.

## Status shapes

| Status | Shape |
|---|---|
| Likely attacker, serious | Triangle |
| Suspicious, warning | Diamond |
| Affected | Ring |
| All clear | Hexagon with a tick |

## Type

- **Chakra Petch** for headings and the name.
- **Inter** for text and controls, 14 px.
- **JetBrains Mono** only for values that are compared or copied, such as times, addresses and sizes.

## Writing

Use sentence case and everyday words. Name a button after what it does. An error says what happened and what to do next. Explain a technical term the first time, or leave it out.

## Screen sizes

- **Under 900 px:** one view at a time, the map starts flat, and details open as a sheet from below.
- **Wider:** findings on the left, map or table in the middle, details on the right.
- **Narrow tables** drop columns and put the second address under the first.

## Accessibility

- Everything works with the keyboard, and the focus ring is always visible.
- The Devices view holds the same information as the map, for people who can't use the map.
- With reduced motion on, packets don't fly, and a finding shows its moment standing still.

## Code rules

- Text from captures is untrusted. Put it on the page as text with `h()` from `ui.js`, never as HTML.
- Inline scripts and styles in the HTML are blocked by the security policy in `vercel.json`.
- There is no build step. Files in `webapp/js/` are plain modules.
