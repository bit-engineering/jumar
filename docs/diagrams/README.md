# jumar diagrams

Architecture diagrams as code: `diagrams.json` describes the diagrams,
`generate.py` renders them to SVG. Zero third-party dependencies (Python 3 stdlib).

## Usage

```sh
python3 docs/diagrams/generate.py docs/diagrams   # regenerate the committed *.svg in place
python3 docs/diagrams/generate.py <dir>           # or into a custom directory
```

The committed `public.svg`, `vpn.svg` and `mail.svg` in this directory are
the generator's output — edit `diagrams.json`, not the SVGs. Regeneration
is deterministic: same JSON, byte-identical SVGs.

## Model

- **Box**: `at`, `size`, `style` (palette look), `label` (list of lines;
  each line is a string or `{"text", "bold", "italic"}`), `label_pos`
  (`center` (default), `top`, `topleft`), `font_size`, `color`.
  Keep at least 50px between boxes connected by an arrow (10px virtual
  margin per side + 30px minimum arrow length).
- **Connector** (edge): everything about a connection lives here.
  - `from` / `to`: `{"box", "side": "n|s|e|w", "slot": n}` — the anchor sits
    on a *virtual* box (same center, `margin` px larger per side).
    `slot` is the 1st, 2nd, ... attachment on that side; unnumbered
    connectors fill remaining slots in file order. `"at": 0..1` overrides
    absolutely. The arrowhead tip lands exactly on the end anchor, the
    round start cap's outer edge exactly on the start anchor.
  - `kind`: arrow style from the palette (color, stroke width, `head`
    length as a multiple of the stroke width, dark-mode color). Optional
    `color` override, `no_arrow` + `dashed` for plain helper lines, and
    `stripes`: `[colorA, colorB]` renders the line as two-color 45°
    stripes rotated onto the line axis instead of a solid color (used by
    the `starttls` kind for "TLS or plain").
  - `waypoints`: bends (absolute coordinates).
  - `label`: rotated onto the arrow axis; `label_pos` / `label_t` /
    `label_offset` (orthogonal) for placement.
  - `start_label` / `end_label`: port numbers, placed automatically inside
    the start/end box next to their anchor (dumb placement: one label per
    connector end, at its anchor).
  - `flows`: inner arrows nested inside the connection (start circle on the
    connection's cap center, arrowhead on its head base). Each flow:
    `reverse`, `offset` (sideways), `label` (+ `label_offset` / `label_pos`).
- **texts**: free-standing annotations (hostnames, captions).
- **legend**: sample arrows with labels.
- Dark mode is automatic: palette entries with `dark_fill` / arrows with
  `dark_color` drive a `prefers-color-scheme: dark` CSS block.
