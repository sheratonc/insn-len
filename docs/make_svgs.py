#!/usr/bin/env python3
"""Renders docs/banner.svg, docs/demo.svg and docs/how-it-works.svg.

    python docs/make_svgs.py <path to the built insnlen>

The demo and the banner's terminal are real output: the script runs
insnlen with --color=always in tests/fixtures and turns its ANSI colors
into SVG. The verification numbers come from ci/dumpbin_truth.py (see
VERIFIED below).
"""

import re
import subprocess
import sys
from html import escape
from pathlib import Path

DOCS = Path(__file__).resolve().parent
FIXTURES = DOCS.parent / "tests" / "fixtures"

# From `python ci/dumpbin_truth.py --max-mb 200` over System32 and SysWOW64.
VERIFIED = {"instructions": "810 million", "files": "6,973"}

FONT = ("ui-monospace, 'JetBrains Mono', 'Cascadia Code', SFMono-Regular, "
        "Consolas, 'Liberation Mono', Menlo, monospace")
BG, BAR_BG, BORDER, CARD = "#0d1117", "#161b22", "#30363d", "#010409"
FG, TEXT, MUTED, DIM = "#e6edf3", "#c9d1d9", "#8b949e", "#6e7681"
ACCENT = "#79c0ff"
# insnlen's field colors, as term.hpp prints them
SGR = {"1": ("bold", None), "2": (None, DIM), "31": (None, "#ff7b72"), "32": (None, "#7ee787"),
       "33": (None, "#e3b341"), "34": (None, "#79c0ff"), "35": (None, "#d2a8ff"), "36": (None, "#56d4dd")}
FIELD = {"prefix": "#d2a8ff", "rex": "#79c0ff", "vex": "#79c0ff", "opcode": FG, "modrm": "#56d4dd",
         "sib": "#56d4dd", "disp": "#e3b341", "imm": "#7ee787"}


def run(tool: str, args: list[str]) -> str:
    out = subprocess.run([tool, "--color=always", *args], cwd=FIXTURES, capture_output=True)
    return out.stdout.decode("utf-8").replace("\r\n", "\n").rstrip("\n")


def ansi_runs(line: str) -> list[tuple[str, str, bool]]:
    """Splits a line with SGR sequences into (text, color, bold) runs."""
    runs, color, bold, pos = [], FG, False, 0
    for m in re.finditer(r"\x1b\[(\d+)m", line):
        if m.start() > pos:
            runs.append((line[pos:m.start()], color, bold))
        code = m.group(1)
        if code == "0":
            color, bold = FG, False
        else:
            b, c = SGR.get(code, (None, None))
            bold = bold or b == "bold"
            color = c or color
        pos = m.end()
    if pos < len(line):
        runs.append((line[pos:], color, bold))
    return runs


def plain(line: str) -> str:
    return re.sub(r"\x1b\[\d+m", "", line)


BOLD = ' font-weight="700"'
DASHED = ' stroke-dasharray="4 4"'


def tspans(runs) -> str:
    return "".join(f'<tspan fill="{c}"{BOLD if b else ""}>{escape(t)}</tspan>' for t, c, b in runs)


# ---------------------------------------------------------------- demo.svg

def demo(tool: str) -> str:
    session = [
        ["--hex", "48 8B 05 10 00 00 00 E8 00 00 00 00"],
        ["--cover", "14", "sample64.dll", "sample_hook_me"],
        ["-n", "4", "sample64.dll", "sample_add16"],
    ]
    lines = []
    for args in session:
        shown = " ".join(f'"{a}"' if " " in a else a for a in args)
        lines.append(("cmd", f"insnlen {shown}"))
        lines.extend(("out", l) for l in run(tool, args).split("\n"))
    size, cw, lh = 13.2, 7.95, 19.5
    pad_x, pad_top, pad_bottom, bar = 22, 18, 20, 36
    cols = max(len(plain(t)) + (2 if k == "cmd" else 0) for k, t in lines)
    width = pad_x * 2 + cols * cw
    rows = len(lines) + 1
    height = bar + pad_top + rows * lh + pad_bottom
    css = [
        f"text {{ font-family: {FONT}; font-size: {size}px; }}",
        ".l { opacity: 0; animation: show 0.01s steps(1, end) forwards; }",
        "@keyframes show { to { opacity: 1; } }",
        "@keyframes hide { to { opacity: 0; } }",
        ".cursor { animation: blink 1.06s step-end infinite; }",
        "@keyframes blink { 50% { opacity: 0; } }",
    ]
    body, t = [], 0.6
    for i, (kind, text) in enumerate(lines):
        y = bar + pad_top + (i + 1) * lh - 5
        top = y - lh + 5
        if kind == "cmd":
            n = len(text)
            typing = min(1.8, max(0.4, n * 0.03))
            css.append(f"@keyframes type{i} {{ to {{ transform: translateX({n * cw:.1f}px); }} }}")
            css.append(f".ty{i} {{ animation: type{i} {typing:.2f}s steps({n}, end) {t:.2f}s both; }}")
            css.append(f".cu{i} {{ animation: hide 0.01s steps(1, end) {t + typing:.2f}s forwards; }}")
            x0 = pad_x + 2 * cw
            spans = f'<tspan fill="#7ee787" font-weight="700">$ </tspan><tspan fill="{FG}" font-weight="700">{escape(text)}</tspan>'
            body.append(
                f'<g class="l" style="animation-delay: {t:.2f}s"><text x="{pad_x}" y="{y:.1f}" '
                f'textLength="{(n + 2) * cw:.1f}" lengthAdjust="spacing" xml:space="preserve">{spans}</text>'
                f'<g class="ty{i}"><rect class="cover" x="{x0:.1f}" y="{top:.1f}" width="{width - x0:.1f}" height="{lh}" fill="{BG}"/>'
                f'<rect class="cu{i} cover" x="{x0:.1f}" y="{top + 3:.1f}" width="{cw:.1f}" height="{lh - 5}" fill="{FG}" opacity="0.85"/></g></g>')
            t += typing + 0.45
        else:
            n = len(plain(text))
            length = f' textLength="{n * cw:.1f}" lengthAdjust="spacing"' if n else ""
            body.append(f'<text x="{pad_x}" y="{y:.1f}"{length} class="l" style="animation-delay: {t:.2f}s" '
                        f'xml:space="preserve">{tspans(ansi_runs(text))}</text>')
            t += 0.05
            if i + 1 < len(lines) and lines[i + 1][0] == "cmd":
                t += 0.7
    y = bar + pad_top + rows * lh - 5
    body.append(f'<g class="l" style="animation-delay: {t:.2f}s"><text x="{pad_x}" y="{y:.1f}"><tspan fill="#7ee787" '
                f'font-weight="700">$</tspan></text><rect class="cursor" x="{pad_x + 2 * cw:.1f}" y="{y - lh + 8:.1f}" '
                f'width="{cw:.1f}" height="{lh - 5}" fill="{FG}" opacity="0.85"/></g>')
    css.append('@media (prefers-reduced-motion: reduce) { .l { animation: none; opacity: 1; } .cover { display: none; } '
               'g[class^="ty"], .cursor { animation: none; } }')
    dots = "".join(f'<circle cx="{20 + k * 18}" cy="{bar / 2}" r="5.5" fill="{c}"/>'
                   for k, c in enumerate(["#ff5f57", "#febc2e", "#28c840"]))
    title = "insn-len: the insnlen CLI on the test fixture"
    return f"""<svg xmlns="http://www.w3.org/2000/svg" width="{width:.0f}" height="{height:.0f}" viewBox="0 0 {width:.1f} {height:.1f}" role="img" aria-label="{title}">
  <style>
    {chr(10).join("    " + c for c in css).strip()}
  </style>
  <rect x="0.75" y="0.75" width="{width - 1.5:.1f}" height="{height - 1.5:.1f}" rx="12" fill="{BG}" stroke="{BORDER}" stroke-width="1.5"/>
  <path d="M0.75 {bar}V12.75a12 12 0 0 1 12-12h{width - 25.5:.1f}a12 12 0 0 1 12 12V{bar}z" fill="{BAR_BG}"/>
  <line x1="0.75" y1="{bar}" x2="{width - 0.75:.1f}" y2="{bar}" stroke="{BORDER}"/>
  {dots}
  <text x="{width / 2:.1f}" y="{bar / 2 + 4.5}" text-anchor="middle" fill="{MUTED}" font-size="12">{title}</text>
  {chr(10).join("  " + b for b in body).strip()}
</svg>
"""


# -------------------------------------------------------------- banner.svg

def banner(tool: str) -> str:
    # The header and the three instructions; the summary line is too wide for the card.
    out = run(tool, ["--cover", "14", "sample64.dll", "sample_hook_me"]).split("\n")[:4]
    code = [
        [("// code: 01 0D 9A 1F 00 00 at 0x180001064", DIM)],
        [("auto r = insn::", TEXT), ("decode", ACCENT), ("(code, avail, insn::mode::x64);", TEXT)],
        [("r.length", TEXT), ("                // 6", DIM)],
        [("r.rip_target(0x180001064)", TEXT), (" // 0x180003004", DIM)],
        [],
        [("$ ", "#7ee787"), ("insnlen --cover 14 sample64.dll sample_hook_me", FG)],
    ]
    rows = []
    y, lh, fs = 96.0, 15.2, 11.8
    for k, line in enumerate(code):
        if line:
            spans = "".join(f'<tspan fill="{c}">{escape(t)}</tspan>' for t, c in line)
            n = sum(len(t) for t, _ in line)
            rows.append(f'<text x="650" y="{y:.1f}" class="mono r r{k}" font-size="{fs}" textLength="{n * 7.1:.1f}" '
                        f'lengthAdjust="spacing" xml:space="preserve">{spans}</text>')
        y += lh
    for j, line in enumerate(out, start=len(code)):
        n = len(plain(line))
        rows.append(f'<text x="650" y="{y:.1f}" class="mono r r{j}" font-size="{fs}" textLength="{n * 7.1:.1f}" '
                    f'lengthAdjust="spacing" xml:space="preserve">{tspans(ansi_runs(line))}</text>')
        y += lh
    delays = " ".join(f".r{k} {{ animation-delay: {0.5 + 0.09 * k:.2f}s; }}" for k in range(len(code) + len(out)))
    width_card = 536
    return f"""<svg xmlns="http://www.w3.org/2000/svg" width="1200" height="340" viewBox="0 0 1200 340" role="img" aria-labelledby="title desc">
  <title id="title">insn-len</title>
  <desc id="desc">x86 and x64 instruction lengths from a single header, checked against {VERIFIED["instructions"]} instructions that Microsoft's dumpbin decoded.</desc>
  <style>
    .mono {{ font-family: {FONT}; }}
    .r {{ opacity: 0; animation: show 0.25s ease-out forwards; }}
    @keyframes show {{ to {{ opacity: 1; }} }}
    {delays}
    @keyframes blink {{ 0%, 49% {{ opacity: 1; }} 50%, 100% {{ opacity: 0; }} }}
    .cursor {{ animation: blink 1.1s step-end infinite; }}
    @media (prefers-reduced-motion: reduce) {{ .r {{ animation: none; opacity: 1; }} .cursor {{ animation: none; }} }}
  </style>
  <defs>
    <clipPath id="card"><rect width="1200" height="340" rx="16"/></clipPath>
    <pattern id="dots" width="22" height="22" patternUnits="userSpaceOnUse"><circle cx="2" cy="2" r="1" fill="#21262d"/></pattern>
    <radialGradient id="glow" cx="250" cy="150" r="420" gradientUnits="userSpaceOnUse">
      <stop offset="0" stop-color="{ACCENT}" stop-opacity="0.14"/><stop offset="1" stop-color="{ACCENT}" stop-opacity="0"/>
    </radialGradient>
    <linearGradient id="edge" x1="0" x2="1"><stop offset="0" stop-color="{ACCENT}"/><stop offset="0.6" stop-color="{ACCENT}" stop-opacity="0.35"/><stop offset="1" stop-color="{ACCENT}" stop-opacity="0"/></linearGradient>
  </defs>
  <g clip-path="url(#card)">
    <rect width="1200" height="340" fill="{BG}"/>
    <rect width="1200" height="340" fill="url(#dots)"/>
    <rect width="1200" height="340" fill="url(#glow)"/>
    <rect width="1200" height="3" fill="url(#edge)"/>
  </g>
  <rect x="0.75" y="0.75" width="1198.5" height="338.5" rx="15.5" fill="none" stroke="{BORDER}" stroke-width="1.5"/>
  <text x="64" y="92" class="mono" font-size="13.5" letter-spacing="2.2" fill="{ACCENT}">INSTRUCTION LENGTHS · HEADER-ONLY</text>
  <text x="61" y="168" class="mono" font-size="60" font-weight="700" fill="{FG}">insn-len</text>
  <text x="64" y="212" class="mono" font-size="19" fill="{MUTED}">x86 and x64 lengths, checked against</text>
  <text x="64" y="240" class="mono" font-size="19" fill="{MUTED}">{VERIFIED["instructions"]} dumpbin instructions.<tspan class="cursor" fill="{ACCENT}"> &#9608;</tspan></text>
  <g transform="translate(64 266)"><rect width="84" height="30" rx="15" fill="{BAR_BG}" stroke="{BORDER}"/><circle cx="18" cy="15" r="5" fill="#f34b7d"/><text x="31" y="20" class="mono" font-size="14" fill="{TEXT}">C++17</text></g>
  <g transform="translate(158 266)"><rect width="136" height="30" rx="15" fill="{BAR_BG}" stroke="{BORDER}"/><circle cx="18" cy="15" r="5" fill="{ACCENT}"/><text x="31" y="20" class="mono" font-size="14" fill="{TEXT}">header-only</text></g>
  <g transform="translate(304 266)"><rect width="114" height="30" rx="15" fill="{BAR_BG}" stroke="{BORDER}"/><circle cx="18" cy="15" r="5" fill="#7ee787"/><text x="31" y="20" class="mono" font-size="14" fill="{TEXT}">x86 · x64</text></g>
  <rect x="628" y="30" width="{width_card}" height="282" rx="10" fill="{CARD}" stroke="#21262d" stroke-width="1.5"/>
  <text x="650" y="57" class="mono" font-size="12.5"><tspan fill="{MUTED}">example.cpp</tspan></text>
  <line x1="628" y1="72" x2="{628 + width_card}" y2="72" stroke="#21262d" stroke-width="1.5"/>
  {chr(10).join("  " + r for r in rows).strip()}
</svg>
"""


# --------------------------------------------------------- how-it-works.svg

def how_it_works() -> str:
    # (field, label, sizes, example bytes)
    fields = [
        ("prefix", "legacy prefixes", "0-14", "F0"),
        ("rex", "REX", "0-1", "48"),
        ("opcode", "opcode", "1-3", "0F B1"),
        ("modrm", "ModRM", "0-1", "8C"),
        ("sib", "SIB", "0-1", "24"),
        ("disp", "displacement", "0,1,2,4,8", "10 01 00 00"),
        ("imm", "immediate", "0,1,2,3,4,6,8", ""),
    ]
    evex = [("vex", "EVEX", "62 F1 7C 48"), ("opcode", "opcode", "58"), ("modrm", "ModRM", "05"),
            ("disp", "disp32", "00 01 00 00")]
    notes = [
        ("prefix", "66 67 F0 F2 F3 and segment overrides, in any order. A REX counts only right before the opcode."),
        ("vex", "C5 / C4 / 62 / 8F start VEX, EVEX or XOP, which carry REX, the map and the operand-size bits."),
        ("opcode", "0F, 0F 38 and 0F 3A escape to the other maps. Each map's table says: ModRM or not, which immediate."),
        ("modrm", "mod and rm decide SIB and the displacement: rm=100 means SIB, mod=00 rm=101 means [rip+disp32]."),
        ("disp", "66, 67 and REX.W resize immediates and moffs; near branches keep rel32 in 64-bit mode."),
    ]
    x0, y0, h = 40, 150, 56
    unit = 34
    widths = [max(len(f[3].split()) if f[3] else 1, 1) * unit + 26 for f in fields]
    widths = [max(w, 112) for w in widths]
    widths[-1] = 150
    gap = 10
    boxes, labels, k_delay = [], [], 0
    x = x0
    for (key, label, sizes, ex), w in zip(fields, widths):
        c = FIELD[key]
        d = 0.3 + 0.25 * k_delay
        empty = not ex
        boxes.append(
            f'<g class="fade" style="animation-delay: {d:.2f}s">'
            f'<rect x="{x}" y="{y0}" width="{w}" height="{h}" rx="6" fill="{BAR_BG}" stroke="{c}" stroke-opacity="{0.35 if empty else 0.9}" '
            f'{DASHED if empty else ""}/>'
            f'<text x="{x + w / 2:.1f}" y="{y0 + 34}" font-size="15" fill="{c if not empty else DIM}" text-anchor="middle" '
            f'xml:space="preserve">{escape(ex) if ex else "none"}</text>'
            f'<text x="{x + w / 2:.1f}" y="{y0 - 12}" font-size="12" fill="{c}" text-anchor="middle">{escape(label)}</text>'
            f'<text x="{x + w / 2:.1f}" y="{y0 + h + 20}" font-size="11" fill="{DIM}" text-anchor="middle">{sizes} bytes</text>'
            f'</g>')
        x += w + gap
        k_delay += 1
    total_w = x - gap - x0
    # The EVEX example on a second row.
    y1 = 300
    x = x0
    evex_boxes = []
    for k, (key, label, ex) in enumerate(evex):
        c = FIELD[key]
        w = max(len(ex.split()) * unit + 26, 112)
        d = 2.2 + 0.25 * k
        evex_boxes.append(
            f'<g class="fade" style="animation-delay: {d:.2f}s">'
            f'<rect x="{x}" y="{y1}" width="{w}" height="{h}" rx="6" fill="{BAR_BG}" stroke="{c}" stroke-opacity="0.9"/>'
            f'<text x="{x + w / 2:.1f}" y="{y1 + 34}" font-size="15" fill="{c}" text-anchor="middle" xml:space="preserve">{escape(ex)}</text>'
            f'<text x="{x + w / 2:.1f}" y="{y1 - 12}" font-size="12" fill="{c}" text-anchor="middle">{escape(label)}</text>'
            f'</g>')
        x += w + gap
    evex_end = x - gap
    # What decode() returns for the EVEX example, beside it.
    fields_out = [("r.length", "10", ""), ("r.vex", "{0, 4}", "evex"), ("r.opcode", "{4, 1}", "map 1, opcode_byte 0x58"),
                  ("r.modrm", "{5, 1}", ""), ("r.disp", "{6, 4}", "rip_relative()")]
    out_rows = []
    for k, (name, val, note) in enumerate(fields_out):
        yy = y1 - 6 + 16 * k
        out_rows.append(f'<g class="fade" style="animation-delay: {3.2 + 0.15 * k:.2f}s"><text x="{evex_end + 40}" y="{yy}" '
                        f'font-size="12.5" xml:space="preserve"><tspan fill="{TEXT}">{name:<10}</tspan><tspan fill="{ACCENT}">'
                        f'{val:<8}</tspan><tspan fill="{DIM}">{escape(note)}</tspan></text></g>')
    note_rows = []
    ny = y1 + h + 46
    for k, (key, text) in enumerate(notes):
        note_rows.append(f'<g class="fade" style="animation-delay: {2.6 + 0.2 * k:.2f}s"><circle cx="46" cy="{ny + 22 * k - 4}" r="4" fill="{FIELD[key]}"/>'
                         f'<text x="60" y="{ny + 22 * k}" font-size="12.5" fill="{MUTED}" xml:space="preserve">{escape(text)}</text></g>')
    note_rows += out_rows
    height = ny + 22 * len(notes) + 14
    return f"""<svg xmlns="http://www.w3.org/2000/svg" width="1200" height="{height}" viewBox="0 0 1200 {height}" role="img" aria-labelledby="t d">
  <title id="t">The anatomy of an x86 instruction</title>
  <desc id="d">An instruction is legacy prefixes, REX or a VEX/EVEX/XOP prefix, one to three opcode bytes, ModRM, SIB, a displacement and an immediate. decode() reads them left to right and lets the opcode map and ModRM decide which parts follow.</desc>
  <style>
    text {{ font-family: {FONT}; }}
    .fade {{ opacity: 0; animation: fade 0.6s ease-out forwards; }}
    @keyframes fade {{ to {{ opacity: 1; }} }}
    @keyframes sweep {{ 0% {{ transform: translateX(0px); opacity: 0; }} 8% {{ opacity: 1; }} 70% {{ transform: translateX({total_w - 14}px); opacity: 1; }} 80%, 100% {{ transform: translateX({total_w - 14}px); opacity: 0; }} }}
    .sweep {{ animation: sweep 6s ease-in-out 1.2s infinite; opacity: 0; }}
    @media (prefers-reduced-motion: reduce) {{ .fade {{ animation: none; opacity: 1; }} .sweep {{ display: none; }} }}
  </style>
  <defs>
    <pattern id="dots" width="22" height="22" patternUnits="userSpaceOnUse"><circle cx="2" cy="2" r="1" fill="#1c2128"/></pattern>
    <linearGradient id="edge" x1="0" x2="1"><stop offset="0" stop-color="{ACCENT}"/><stop offset="0.6" stop-color="{ACCENT}" stop-opacity="0.35"/><stop offset="1" stop-color="{ACCENT}" stop-opacity="0"/></linearGradient>
    <clipPath id="card"><rect width="1200" height="{height}" rx="16"/></clipPath>
  </defs>
  <g clip-path="url(#card)">
    <rect width="1200" height="{height}" fill="{BG}"/>
    <rect width="1200" height="{height}" fill="url(#dots)"/>
    <rect width="1200" height="3" fill="url(#edge)"/>
  </g>
  <rect x="0.75" y="0.75" width="1198.5" height="{height - 1.5}" rx="15.5" fill="none" stroke="{BORDER}" stroke-width="1.5"/>
  <text x="40" y="48" font-size="13" letter-spacing="2" fill="{ACCENT}">HOW insn::decode READS AN INSTRUCTION</text>
  <text x="40" y="76" font-size="13" fill="{MUTED}" xml:space="preserve">Left to right, one table lookup per decision, and every byte bounds-checked against avail and 15.</text>
  <text x="40" y="96" font-size="13" fill="{MUTED}" xml:space="preserve">lock cmpxchg [rsp+0x110], rcx  =  F0 48 0F B1 8C 24 10 01 00 00  (10 bytes):</text>
  <rect class="sweep" x="{x0}" y="{y0 + h + 30}" width="14" height="3" rx="1.5" fill="{ACCENT}"/>
  {chr(10).join("  " + b for b in boxes).strip()}
  <text x="40" y="{y1 - 34}" font-size="13" fill="{MUTED}" xml:space="preserve">vaddps zmm0, zmm0, [rip+0x100]  =  62 F1 7C 48 58 05 00 01 00 00, with EVEX in place of the prefixes and REX:</text>
  {chr(10).join("  " + b for b in evex_boxes).strip()}
  {chr(10).join("  " + n for n in note_rows).strip()}
</svg>
"""


def main() -> None:
    if len(sys.argv) != 2:
        sys.exit(__doc__)
    tool = str(Path(sys.argv[1]).resolve())
    (DOCS / "demo.svg").write_text(demo(tool), encoding="utf-8", newline="\n")
    (DOCS / "banner.svg").write_text(banner(tool), encoding="utf-8", newline="\n")
    (DOCS / "how-it-works.svg").write_text(how_it_works(), encoding="utf-8", newline="\n")
    print("wrote docs/demo.svg, docs/banner.svg, docs/how-it-works.svg")


if __name__ == "__main__":
    main()
