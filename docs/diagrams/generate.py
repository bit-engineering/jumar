#!/usr/bin/env python3
"""jumar diagram generator (v3).

Reads diagrams.json and writes one SVG per diagram. Zero dependencies
(Python 3 stdlib only). Run:  python3 generate.py [output_dir]

Model:
- Box: position, size, style (palette look), label (lines, each a string or
  {"text", "bold", "italic"}).
- Connector: attaches to boxes via {"box", "side", "slot"} (slot: 1st, 2nd...
  attachment on that side; unnumbered connectors fill the remaining slots in
  file order) or a fractional "at" override. Anchors sit on a virtual box
  (same center, `margin` px larger on every side).
  The arrowhead tip lands exactly on the end anchor, the round start cap's
  outer edge exactly on the start anchor.
  Optional: waypoints, label (rotated onto the axis; label_pos / label_t /
  label_offset to place), start_label / end_label (port numbers, placed
  inside the start/end box at the anchor), no_arrow, dashed.
- Inner arrows ("flows") nest inside a connector: start circle centered on
  the connection's cap center, arrowhead on its head base. Each flow may set
  reverse, offset (sideways shift), label (+ label_offset / label_pos).
"""
import json
import math
import os
import sys

HERE = os.path.dirname(os.path.abspath(__file__))

# Default perpendicular distance between an arrow and its label: labels sit
# beside the line (not on it), so they need no halo in either color scheme.
LABEL_GAP = 14


def esc(s):
    return (s.replace("&", "&amp;").replace("<", "&lt;").replace(">", "&gt;"))


def unit(dx, dy):
    n = math.hypot(dx, dy)
    return (dx / n, dy / n) if n else (0.0, 0.0)


def upright(angle):
    while angle > 90:
        angle -= 180
    while angle < -90:
        angle += 180
    return angle


def line_of(l):
    return l if isinstance(l, str) else l["text"]


def line_attrs(l, box_bold=False, box_italic=False):
    bold = l.get("bold", box_bold) if isinstance(l, dict) else box_bold
    italic = l.get("italic", box_italic) if isinstance(l, dict) else box_italic
    return (' font-weight="bold"' if bold else "") + (' font-style="italic"' if italic else "")


class Svg:
    def __init__(self, page, dark_css):
        self.w, self.h = page["width"], page["height"]
        self.parts = []
        self.dark_css = dark_css
        self.markers = {}
        self.patterns = {}

    def stripe_pattern(self, kind, arrow, line_angle=0.0):
        """Alternating two-color stripes at 45 degrees to the line edge.
        `line_angle` is the direction of the arrow in the current user space
        (degrees); markers and legend lines pass 0."""
        rot = round(line_angle - 45, 2)
        key = (kind, rot)
        if key in self.patterns:
            return self.patterns[key]
        pid = f"p-{kind}" if not self.patterns else f"p-{kind}-{len(self.patterns)}"
        c1, c2 = arrow["stripes"]
        self.add(
            f'<pattern id="{pid}" width="8" height="8" patternUnits="userSpaceOnUse" '
            f'patternTransform="rotate({rot})">'
            f'<rect width="8" height="8" fill="{c2}"/>'
            f'<rect width="4" height="8" fill="{c1}"/></pattern>'
        )
        self.patterns[key] = pid
        return pid

    def add(self, s):
        self.parts.append(s)

    def marker(self, kind, arrow):
        if kind in self.markers:
            return self.markers[kind]
        mid = f"m-{kind}"
        ratio = arrow.get("head", 1.4)
        color = f"url(#{self.stripe_pattern(kind, arrow)})" if arrow.get("stripes") else arrow["color"]
        self.add(
            f'<marker id="{mid}" viewBox="0 0 10 10" refX="1" refY="5" '
            f'markerWidth="{ratio}" markerHeight="{ratio}" orient="auto-start-reverse">'
            f'<path d="M 0 0 L 10 5 L 0 10 z" fill="{color}"/></marker>'
        )
        self.markers[kind] = mid
        return mid

    def render(self):
        return (
            f'<svg xmlns="http://www.w3.org/2000/svg" width="{self.w}" height="{self.h}" '
            f'font-family="Helvetica, Arial, sans-serif" font-size="13">\n'
            + (f'<style>{self.dark_css}</style>\n' if self.dark_css else '')
            + "".join(self.parts)
            + "</svg>\n"
        )


def draw_box(svg, b, palette, dark):
    x, y = b["at"]
    w, h = b["size"]
    st = palette[b["style"]]
    rx = b.get("rx", st.get("rx", 8))
    fill = b.get("color_override") or st["fill"]
    stroke = st["stroke"]
    sw = st.get("stroke_width", 1.5)
    dash = f' stroke-dasharray="{st["stroke_dash"]}"' if st.get("stroke_dash") else (
        ' stroke-dasharray="6 5"' if st.get("dashed") or b.get("dashed") else "")
    op = f' fill-opacity="{st["opacity"]}"' if st.get("opacity") else ""
    cls = f' class="b-{b["style"]}"' if dark else ""
    svg.add(f'<rect{cls} x="{x}" y="{y}" width="{w}" height="{h}" rx="{rx}" '
            f'fill="{fill}"{op} stroke="{stroke}" stroke-width="{sw}"{dash}/>')
    label = b.get("label")
    if not label:
        return
    lines = label if isinstance(label, list) else [label]
    if lines and isinstance(lines[0], dict) and "text" not in lines[0]:
        lines = lines[0].get("lines", [])  # {"lines": [...]} form
    color = b.get("color", "#333333")
    size = b.get("font_size", 13)
    pos = b.get("label_pos", "center")
    lh = size + 3
    if pos == "top":
        anchor = "middle"
        line_ys = [y + size + 4 + i * lh for i in range(len(lines))]
        cxs = [x + w / 2] * len(lines)
    elif pos == "topleft":
        anchor = "start"
        line_ys = [y + size / 2 + 5 + i * lh for i in range(len(lines))]
        cxs = [x + 8] * len(lines)
    else:
        anchor = "middle"
        cy = y + h / 2
        line_ys = [cy + (i - (len(lines) - 1) / 2) * lh for i in range(len(lines))]
        cxs = [x + w / 2] * len(lines)
    spans = "".join(
        f'<tspan x="{cx:.1f}" y="{ly:.1f}"{line_attrs(l)}>{esc(line_of(l))}</tspan>'
        for cx, ly, l in zip(cxs, line_ys, lines)
    )
    svg.add(f'<text class="t-{b["style"]}" x="{cxs[0]:.1f}" y="{line_ys[0]:.1f}" text-anchor="{anchor}" '
            f'dominant-baseline="middle" font-size="{size}" fill="{color}">{spans}</text>')


def draw_text(svg, t, dark):
    x, y = t["at"]
    lines = t["lines"] if isinstance(t["lines"], list) else [t["lines"]]
    size = t.get("size", 13)
    color = t.get("color", "#333333")
    anchor = t.get("anchor", "middle")
    cls = f' class="x-{t.get("style", "text")}"' if dark else ""
    for i, l in enumerate(lines):
        yy = y + i * (size + 3)
        svg.add(f'<text{cls} x="{x}" y="{yy}" text-anchor="{anchor}" font-size="{size}" '
                f'fill="{color}"{line_attrs(l, t.get("bold", False), t.get("italic", False))}>{esc(line_of(l))}</text>')


def side_segment(b, side, margin):
    x, y = b["at"]
    w, h = b["size"]
    vx, vy, vw, vh = x - margin, y - margin, w + 2 * margin, h + 2 * margin
    if side == "n":
        return (vx, vy), (vx + vw, vy)
    if side == "s":
        return (vx, vy + vh), (vx + vw, vy + vh)
    if side == "e":
        return (vx + vw, vy), (vx + vw, vy + vh)
    return (vx, vy), (vx, vy + vh)


def resolve_anchors(edges, boxes, margin):
    """Anchor per {box, side} endpoint. Explicit `slot` (1st, 2nd, ...) claims
    that position; `at` (0..1) is absolute; the rest fill remaining slots in
    file order. Positions are slot_index / (count + 1) along the side."""
    groups = {}
    for e in edges:
        for which in ("from", "to"):
            ep = e.get(which)
            if isinstance(ep, dict):
                groups.setdefault((ep["box"], ep["side"]), []).append((id(e), which, ep))
    slots = {}
    for (_, _), items in groups.items():
        n = len(items)
        used = set()
        for eid, which, ep in items:
            if "slot" in ep:
                idx = ep["slot"]
                used.add(idx)
                slots[(eid, which)] = idx / (n + 1)
        nxt = 1
        for eid, which, ep in items:
            if "slot" not in ep and "at" not in ep:
                while nxt in used:
                    nxt += 1
                used.add(nxt)
                slots[(eid, which)] = nxt / (n + 1)
                nxt += 1
    anchors = {}
    for e in edges:
        for which in ("from", "to"):
            ep = e.get(which)
            if isinstance(ep, dict):
                p0, p1 = side_segment(boxes[ep["box"]], ep["side"], margin)
                t = ep.get("at", slots.get((id(e), which), 0.5))
                anchors[(id(e), which)] = (p0[0] + (p1[0] - p0[0]) * t,
                                           p0[1] + (p1[1] - p0[1]) * t)
    return anchors


def connection_points(e, arrow, anchors):
    a0 = anchors[(id(e), "from")]
    a1 = anchors[(id(e), "to")]
    w = arrow["width"]
    head_px = arrow.get("head", 1.4) * w
    wps = [tuple(p) for p in e.get("waypoints", [])]
    if wps:
        ux, uy = unit(wps[0][0] - a0[0], wps[0][1] - a0[1])
        vx, vy = unit(a1[0] - wps[-1][0], a1[1] - wps[-1][1])
    else:
        ux, uy = unit(a1[0] - a0[0], a1[1] - a0[1])
        vx, vy = ux, uy
    start = (a0[0] + ux * (w / 2), a0[1] + uy * (w / 2))
    end = (a1[0] - vx * 0.9 * head_px, a1[1] - vy * 0.9 * head_px)
    return [start] + wps + [end]


def flow_points(fl, arrow, parent, parent_arrow, anchors):
    """Flow nests inside the parent connection: cap center -> head base."""
    a0 = anchors[(id(parent), "from")]
    a1 = anchors[(id(parent), "to")]
    ucx, ucy = unit(a1[0] - a0[0], a1[1] - a0[1])
    pw = parent_arrow["width"]
    phead = parent_arrow.get("head", 1.4) * pw
    cap_center = (a0[0] + ucx * (pw / 2), a0[1] + ucy * (pw / 2))
    head_base = (a1[0] - ucx * 0.9 * phead, a1[1] - ucy * 0.9 * phead)
    if fl.get("reverse"):
        start, end = head_base, cap_center
    else:
        start, end = cap_center, head_base
    head_px = arrow.get("head", 1.4) * arrow["width"]
    ux, uy = unit(end[0] - start[0], end[1] - start[1])
    off = fl.get("offset", 0)
    if off:
        px, py = -uy * off, ux * off
        start = (start[0] + px, start[1] + py)
        end = (end[0] + px, end[1] + py)
    line_end = (end[0] - ux * 0.45 * head_px, end[1] - uy * 0.45 * head_px)
    return [start, line_end]


def draw_arrow_shape(svg, e, pts, arrow, kind, dark):
    if arrow.get("stripes"):
        theta = math.degrees(math.atan2(pts[-1][1] - pts[0][1], pts[-1][0] - pts[0][0]))
        color = e.get("color", f"url(#{svg.stripe_pattern(kind, arrow, theta)})")
    else:
        color = e.get("color", arrow["color"])
    width = arrow["width"]
    path = " ".join(f"{x:.1f},{y:.1f}" for x, y in pts)
    cls = f' class="a-{kind}"' if dark else ""
    dash = ' stroke-dasharray="4 4"' if (e.get("dashed") or arrow.get("dashed")) else ""
    if e.get("no_arrow"):
        svg.add(f'<line{cls} x1="{pts[0][0]:.1f}" y1="{pts[0][1]:.1f}" x2="{pts[-1][0]:.1f}" '
                f'y2="{pts[-1][1]:.1f}" stroke="{color}" stroke-width="{width}"{dash}/>')
    else:
        mid = svg.marker(kind, arrow)
        svg.add(f'<polyline{cls} points="{path}" fill="none" stroke="{color}" '
                f'stroke-width="{width}" stroke-linejoin="round" marker-end="url(#{mid})"/>')
        if e.get("cap", True):
            r = width / 2
            svg.add(f'<circle class="c-{kind}" cx="{pts[0][0]:.1f}" cy="{pts[0][1]:.1f}" '
                    f'r="{r}" fill="{color}"/>')


def draw_rotated_label(svg, text, cx, cy, seg, size, gap, dark):
    angle = upright(math.degrees(math.atan2(seg[1][1] - seg[0][1], seg[1][0] - seg[0][0])))
    if gap:
        ux, uy = unit(seg[1][0] - seg[0][0], seg[1][1] - seg[0][1])
        cx += -uy * gap
        cy += ux * gap
    rot = f' transform="rotate({angle:.1f} {cx:.1f} {cy:.1f})"' if abs(angle) > 0.5 else ""
    svg.add(f'<text class="x-label" x="{cx:.1f}" y="{cy + size * 0.35:.1f}" text-anchor="middle" '
            f'font-size="{size}" fill="#333333"{rot}>{esc(text)}</text>')


def nearest_segment(pts, cx, cy):
    best, bd = (pts[0], pts[-1]), 1e9
    for i in range(len(pts) - 1):
        mx, my = (pts[i][0] + pts[i + 1][0]) / 2, (pts[i][1] + pts[i + 1][1]) / 2
        d = math.hypot(mx - cx, my - cy)
        if d < bd:
            best, bd = (pts[i], pts[i + 1]), d
    return best


def draw_edge_label(svg, e, pts, dark):
    label = e.get("label")
    if not label:
        return
    size = e.get("label_size", 12)
    if "label_pos" in e:
        cx, cy = e["label_pos"]
    else:
        t = e.get("label_t", 0.5)
        cx = pts[0][0] + (pts[-1][0] - pts[0][0]) * t
        cy = pts[0][1] + (pts[-1][1] - pts[0][1]) * t
    seg = nearest_segment(pts, cx, cy)
    draw_rotated_label(svg, label, cx, cy, seg, size, e.get("label_offset", LABEL_GAP), dark)


def draw_port_label(svg, text, box, side, anchor, dark):
    x, y, w, h = box["at"][0], box["at"][1], box["size"][0], box["size"][1]
    if side == "w":
        px, py, anc = x + 3, anchor[1] + 5, "start"
    elif side == "e":
        px, py, anc = x + w - 3, anchor[1] + 5, "end"
    elif side == "n":
        px, py, anc = anchor[0] + 7, y + 18, "start"
    else:
        px, py, anc = anchor[0] + 7, y + h - 8, "start"
    cls = f' class="x-port"' if dark else ""
    svg.add(f'<text{cls} x="{px:.1f}" y="{py:.1f}" text-anchor="{anc}" font-size="11" '
            f'fill="#333333">{esc(text)}</text>')


def draw_legend(svg, legend, arrows, dark):
    y = legend["at"]
    row = legend.get("row", 26)
    for ent in legend["entries"]:
        kind = ent["kind"]
        arrow = arrows[kind]
        color = f"url(#{svg.stripe_pattern(kind, arrow)})" if arrow.get("stripes") else arrow["color"]
        width = arrow["width"]
        mid = svg.marker(kind, arrow)
        cls = f' class="a-{kind}"' if dark else ""
        head_px = arrow.get("head", 1.4) * width
        end_x = 90 - 0.9 * head_px - 2
        svg.add(f'<line{cls} x1="40" y1="{y}" x2="{end_x:.1f}" y2="{y}" stroke="{color}" '
                f'stroke-width="{width}" marker-end="url(#{mid})"/>')
        r = width / 2
        svg.add(f'<circle class="c-{kind}" cx="40" cy="{y}" r="{r}" fill="{color}"/>')
        svg.add(f'<text class="x-text" x="100" y="{y + 4}" text-anchor="start" font-size="13" '
                f'fill="#333333">{esc(ent["label"])}</text>')
        y += row


def dark_css(spec):
    if not spec.get("dark", True):
        return ""
    rules = ["@media (prefers-color-scheme: dark) {"]
    rules.append("text { fill: #c9d1d9; }")
    rules.append(".x-muted { fill: #8b949e; }")
    rules.append(".x-green { fill: #3fb950; }")
    rules.append(".x-port { fill: #c9d1d9; }")
    for name, st in spec["palette"].items():
        if st.get("dark_fill"):
            rules.append(f'.b-{name} {{ fill: {st["dark_fill"]}; }}')
    for name, a in spec["arrows"].items():
        if a.get("dark_color") and not a.get("stripes"):
            rules.append(f'.a-{name} {{ stroke: {a["dark_color"]}; }}')
            rules.append(f'.c-{name} {{ fill: {a["dark_color"]}; }}')
    rules.append("}")
    return " ".join(rules)


def generate(spec):
    palette = spec["palette"]
    arrows = spec["arrows"]
    margin = spec.get("margin", 10)
    out = {}
    for d in spec["diagrams"]:
        svg = Svg(spec["page"], dark_css(spec))
        boxes = {b["id"]: b for b in d.get("boxes", [])}
        edges = d.get("edges", [])
        for b in d.get("boxes", []):
            draw_box(svg, b, palette, spec.get("dark", True))
        for t in d.get("texts", []):
            draw_text(svg, t, spec.get("dark", True))
        anchors = resolve_anchors(edges, boxes, margin)
        for e in edges:
            arrow = arrows[e["kind"]]
            pts = connection_points(e, arrow, anchors)
            draw_arrow_shape(svg, e, pts, arrow, e["kind"], spec.get("dark", True))
            draw_edge_label(svg, e, pts, spec.get("dark", True))
            # port labels inside the start/end boxes
            for which, key in (("from", "start_label"), ("to", "end_label")):
                ep = e.get(which)
                if isinstance(ep, dict) and e.get(key):
                    draw_port_label(svg, e[key], boxes[ep["box"]], ep["side"],
                                    anchors[(id(e), which)], spec.get("dark", True))
            # inner arrows
            for fl in e.get("flows", []):
                fpts = flow_points(fl, arrows["flow"], e, arrow, anchors)
                draw_arrow_shape(svg, fl, fpts, arrows["flow"], "flow", spec.get("dark", True))
                if fl.get("label"):
                    if "label_pos" in fl:
                        cx, cy = fl["label_pos"]
                    else:
                        t = fl.get("label_t", 0.5)
                        cx = fpts[0][0] + (fpts[-1][0] - fpts[0][0]) * t
                        cy = fpts[0][1] + (fpts[-1][1] - fpts[0][1]) * t
                    seg = (fpts[0], fpts[-1])
                    draw_rotated_label(svg, fl["label"], cx, cy, seg,
                                       fl.get("label_size", 12), fl.get("label_offset", LABEL_GAP),
                                       spec.get("dark", True))
        if "legend" in d:
            draw_legend(svg, d["legend"], arrows, spec.get("dark", True))
        out[d["name"]] = svg.render()
    return out


def main():
    outdir = sys.argv[1] if len(sys.argv) > 1 else os.path.join(HERE, "out")
    os.makedirs(outdir, exist_ok=True)
    with open(os.path.join(HERE, "diagrams.json")) as fh:
        spec = json.load(fh)
    for name, svg in generate(spec).items():
        path = os.path.join(outdir, f"{name}.svg")
        with open(path, "w") as fh:
            fh.write(svg)
        print(f"wrote {path} ({len(svg)} bytes)")


if __name__ == "__main__":
    main()
