#!/usr/bin/env python3
"""Draw the pictures of the documentation.

Every *.seq (sequence diagram) and *.flow (boxes and arrows) in docs/ and assets/ becomes two pictures beside it:
<name>-light.svg and <name>-dark.svg. The formats are described in README.md, in this directory.

  tools/diagrams/build.py            write the pictures
  tools/diagrams/build.py --check    fail if a picture does not match its source
"""

import re
import shlex
import sys
from html import escape
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
WIDTH = 1000

LIGHT = dict(INK="#16181d", MUTED="#59616e", PAPER="#ffffff", CARD="#ffffff", SHELL="#f5f6f8", LINE="#cfd4dc",
             WIRE="#7b8494", NOTE="#e6e9ee", YESBG="#d9f5e3", YES="#13703a", NOBG="#fde0dd", NO="#b3261e",
             ASKBG="#ffebc2", ASK="#8a5200")
DARK = dict(INK="#eef1f5", MUTED="#a3acb9", PAPER="#12151a", CARD="#1b2028", SHELL="#12161c", LINE="#3a424e",
            WIRE="#8892a0", NOTE="#2a313c", YESBG="#143d26", YES="#6fe09a", NOBG="#4c1f1c", NO="#ff9c94",
            ASKBG="#45310c", ASK="#ffc766")

STYLE = """
    text { font-family: system-ui, -apple-system, "Segoe UI", "Noto Sans", Helvetica, Arial, sans-serif; fill: INK; }
    .t { font-size: 16.5px; font-weight: 600; }
    .s { font-size: 14px; fill: MUTED; }
    .l { font-size: 14.5px; }
    .m { text-anchor: middle; }
    .e { text-anchor: end; }
    .head { font-size: 20px; font-weight: 700; fill: PAPER; }
    .head-note { font-size: 14px; fill: PAPER; opacity: .75; text-anchor: end; }
    .card { fill: CARD; stroke: LINE; stroke-width: 1.5; }
    .opt { fill: none; stroke: WIRE; stroke-width: 1.5; stroke-dasharray: 5 5; }
    .group { fill: none; stroke: LINE; stroke-width: 2; }
    .shell { fill: SHELL; stroke: INK; stroke-width: 2.5; }
    .bar { fill: INK; }
    .bar-icon { fill: none; stroke: PAPER; stroke-width: 2.2; stroke-linecap: round; }
    .icon { fill: none; stroke: INK; stroke-width: 2; stroke-linecap: round; stroke-linejoin: round; }
    .icon .dot, .origin { stroke: none; fill: INK; }
    .origin { fill: WIRE; }
    .life { fill: none; stroke: LINE; stroke-width: 2; }
    .wire { fill: none; stroke: WIRE; stroke-width: 2; stroke-linecap: round; stroke-linejoin: round; }
    .strong { stroke: INK; stroke-width: 3.5; }
    .dash { stroke-dasharray: 5 6; }
    .note { fill: NOTE; }
    .chip { font-size: 14px; font-weight: 600; text-anchor: middle; }
    .yes { fill: YESBG; } .yes-t { fill: YES; }
    .no { fill: NOBG; } .no-t { fill: NO; }
  """
# Only for the pictures that use them.
RARE = {
    "ask": "  .ask { fill: ASKBG; } .ask-t { fill: ASK; }\n  ",
    "tick": "  .tick { fill: none; stroke: YES; stroke-width: 2.6; stroke-linecap: round; stroke-linejoin: round; }\n  ",
    "wire dots": "  .dots { stroke-dasharray: 1 6; }\n  ",
}

# Every icon is drawn around 0,0 and is about 32 units wide.
ICONS = {
    "agent": '<rect x="-14" y="-7" width="28" height="21" rx="6"/><path d="M0-7v-7M-18 1v5M18 1v5"/>'
             '<circle class="dot" cx="0" cy="-16" r="2.6"/><circle class="dot" cx="-5.5" cy="3.5" r="2.3"/>'
             '<circle class="dot" cx="5.5" cy="3.5" r="2.3"/>',
    "browser": '<rect x="-16" y="-13" width="32" height="26" rx="4"/><path d="M-16-5h32"/>',
    "client": '<rect x="-16" y="-13" width="32" height="26" rx="6"/><path d="M-8-4h16M-8 4h9"/>',
    "cluster": '<path d="M0-16l14 8v16l-14 8-14-8v-16zM-14-8l14 8 14-8M0 0v16"/>',
    "computer": '<rect x="-15" y="-14" width="30" height="21" rx="3"/><path d="M-20 14h40"/>',
    "git": '<circle cx="-8" cy="-11" r="4"/><circle cx="-8" cy="11" r="4"/><circle cx="9" cy="-5" r="4"/>'
           '<path d="M-8-7v14M9-1c0 6-8 5-14 9"/>',
    "gateway": '<path d="M0-17l13 5v10c0 9-6 14-13 17-7-3-13-8-13-17v-10zM-6-2l4.5 4.5 8-8.5"/>',
    "id": '<rect x="-17" y="-13" width="34" height="26" rx="4"/><circle cx="-7" cy="-3" r="3.5"/>'
          '<path d="M-13 7c.5-4 3-5.5 6-5.500s5.5 1.5 6 5.500M5-4h7M5 3h7"/>',
    "key": '<circle cx="-11" cy="0" r="7"/><path d="M-4 0h20M9 0v7M16 0v5"/>',
    "page": '<path d="M-11-15h14l8 8v22h-22zM3-15v8h8M-5 0h10M-5 7h10"/>',
    "passless": '<path d="M-11 6v-5a11 11 0 0 1 22 0v4"/><path d="M-6 11v-10a6 6 0 0 1 12 0v7"/><path d="M0 1v12"/>',
    "person": '<circle cx="0" cy="-9" r="7.5"/><path d="M-14 15c1-9 7-13 14-13s13 4 14 13"/>',
    "route": '<circle cx="-12" cy="0" r="4"/><circle cx="12" cy="-10" r="4"/><circle cx="12" cy="10" r="4"/>'
             '<path d="M-8 0h4c6 0 4-10 12-10M-4 0c6 0 4 10 12 10"/>',
    "site": '<circle r="16"/><path d="M-16 0h32M0-16c-10 10-10 22 0 32M0-16c10 10 10 22 0 32"/>',
    "tools": '<rect x="-16" y="-13" width="32" height="26" rx="4"/><path d="M-9-5l5 5-5 5M1 6h8"/>',
    "volume": '<ellipse cx="0" cy="-10" rx="13" ry="5"/><path d="M-13-10v20c0 3 6 5 13 5s13-2 13-5v-20M-13 0c0 3 6 5 13 5s13-2 13-5"/>',
    "vault": '<rect x="-15" y="-15" width="30" height="27" rx="4"/><circle cx="0" cy="-1.5" r="6"/>'
             '<path d="M0-7.500v-2M0 4.500v2M-6-1.500h-2M6-1.500h2M-9 12v4M9 12v4"/>',
}

# Widths of the characters from space to ~ in DejaVu Sans, in thousandths of the font size. It is the widest of the
# usual fonts, so what fits with it fits everywhere.
REGULAR = [318, 401, 460, 838, 636, 950, 780, 275, 390, 390, 500, 838, 318, 361, 318, 337, 636, 636, 636, 636, 636, 636,
           636, 636, 636, 636, 337, 337, 838, 838, 838, 531, 1000, 684, 686, 698, 770, 632, 575, 775, 752, 295, 295, 656,
           557, 863, 748, 787, 603, 787, 695, 635, 611, 732, 684, 989, 685, 611, 685, 390, 337, 390, 838, 500, 500, 613,
           635, 550, 635, 615, 352, 635, 634, 278, 278, 579, 278, 974, 634, 612, 635, 635, 411, 521, 392, 634, 592, 818,
           592, 592, 525, 636, 337, 636, 838]
BOLD = [348, 456, 521, 838, 696, 1002, 872, 306, 457, 457, 523, 838, 380, 415, 380, 365, 696, 696, 696, 696, 696, 696,
        696, 696, 696, 696, 400, 400, 838, 838, 838, 580, 1000, 774, 762, 734, 830, 683, 683, 821, 837, 372, 372, 775,
        637, 995, 837, 850, 733, 850, 770, 720, 682, 812, 774, 1103, 771, 724, 725, 457, 365, 457, 838, 500, 500, 675,
        716, 593, 716, 678, 435, 716, 712, 343, 343, 665, 343, 1042, 712, 687, 716, 716, 493, 595, 478, 712, 652, 924,
        645, 652, 582, 712, 365, 712, 838]
FONTS = {"t": (16.5, BOLD), "s": (14, REGULAR), "l": (14.5, REGULAR), "chip": (14, BOLD), "head": (20, BOLD),
         "head-note": (14, REGULAR)}


class Problem(Exception):
    """Something in a source that cannot be drawn well."""


def width(text, font):
    size, table = FONTS[font]
    return sum(table[ord(c) - 32] if " " <= c <= "~" else 1000 for c in text) * size / 1000


def wrap(text, font, room):
    """Break text into as few lines as fit in room, of about equal length. "|" is a line break."""
    if "|" in text:
        return [line for part in text.split("|") for line in wrap(part.strip(), font, room)]

    def fill(limit):
        lines = [""]
        for word in text.split():
            longer = f"{lines[-1]} {word}".strip()
            if lines[-1] and width(longer, font) > limit:
                lines.append(word)
            else:
                lines[-1] = longer
        return lines

    best = fill(room)
    if max(width(line, font) for line in best) > room:
        raise Problem(f"no room for {text!r}")
    for limit in range(int(room), 0, -4):
        lines = fill(limit)
        if len(lines) > len(best) or max(width(line, font) for line in lines) > limit:
            break
        best = lines
    return best


def least_width(text, font, lines):
    """The narrowest room in which text takes at most so many lines."""
    room = max(width(word, font) for word in re.split(r"[ |]", text))
    while len(wrap(text, font, room)) > max(lines, text.count("|") + 1):
        room += 4
    return room


def num(value):
    return f"{value:.1f}".rstrip("0").rstrip(".")


class Picture:
    def __init__(self):
        self.title = self.desc = ""
        self.layers = {"back": [], "lines": [], "front": []}

    def add(self, line, layer="front"):
        self.layers[layer].append("  " + line)

    def text(self, x, y, text, css):
        self.add(f'<text class="{css}" x="{num(x)}" y="{num(y)}">{escape(text, quote=False)}</text>')

    def rect(self, css, x, y, w, h, r=12, layer="front"):
        self.add(f'<rect class="{css}" x="{num(x)}" y="{num(y)}" width="{num(w)}" height="{num(h)}" rx="{num(r)}"/>', layer)

    def path(self, css, d, layer="front"):
        self.add(f'<path class="{css}" d="{d}"/>', layer)

    def icon(self, name, x, y, css="icon"):
        if name not in ICONS:
            raise Problem(f"no icon {name!r}, there are: {', '.join(ICONS)}")
        self.add(f'<g class="{css}" transform="translate({num(x)} {num(y)})">{ICONS[name]}</g>')

    def head(self, x, y, dx, dy, css="wire"):
        """The point of an arrow that goes in the direction dx, dy."""
        if dx:
            self.path(css, f"M{num(x - 7 * dx)} {num(y - 7)}l{7 * dx} 7 {-7 * dx} 7")
        else:
            self.path(css, f"M{num(x - 7)} {num(y - 7 * dy)}l7 {7 * dy} 7 {-7 * dy}")

    def shell(self, x, y, w, h, name, note):
        """The box of Passless, with its black header."""
        self.rect("shell", x, y, w, h, 18, "back")
        self.path("bar", f"M{num(x)} {num(y + 50)}v-32a18 18 0 0 1 18-18h{num(w - 36)}a18 18 0 0 1 18 18v32z", "back")
        self.icon("passless", x + 38, y + 25, "bar-icon")
        self.text(x + 62, y + 32, name, "head")
        end = x + 62 + width(name, "head")
        if note:
            self.text(x + w - 18, y + 31, note, "head-note")
            end += 16 + width(note, "head-note")
        if end > x + w - 14:
            raise Problem(f"the header {name!r} is too long for its box")

    def svg(self, height, source, colours):
        body = "\n".join(line for layer in self.layers.values() for line in layer)
        style = STYLE + "".join(rule for css, rule in RARE.items() if f'class="{css}"' in body)
        style = re.sub(r"\b(" + "|".join(colours) + r")\b", lambda m: colours[m[1]], style)
        return (f'<svg xmlns="http://www.w3.org/2000/svg" viewBox="0 0 {WIDTH} {num(height)}" role="img" '
                f'aria-labelledby="title desc">\n'
                f'  <title id="title">{escape(self.title, quote=False)}</title>\n'
                f'  <desc id="desc">{escape(self.desc, quote=False)}</desc>\n'
                f"  <!-- Made from {source} by tools/diagrams/build.py. Change that file, not this one. -->\n"
                f"  <style>{style}</style>\n{body}\n</svg>\n")


# ---- Sequence diagrams


class Sequence(Picture):
    PAD = 16        # from a head to the border of its box
    GAP = 14        # between two heads, and from a border to a head outside
    TOP = 12

    def __init__(self, text):
        super().__init__()
        self.names, self.icons, self.box_of, self.boxes, self.order = {}, {}, {}, [], []
        self.cuts = []
        steps = self.parse(text)
        self.place(steps)
        self.y += 8
        self.draw(steps)
        self.finish()

    def parse(self, text):
        """Read the source into a list of steps; a block (opt, alt, loop) is a step with its own lists of steps."""
        root = []
        stack = [(None, root)]
        box = None
        for number, line in enumerate(text.splitlines(), 1):
            line = line.strip()
            if not line or line.startswith("%%"):
                continue
            word, _, rest = line.partition(" ")
            steps = stack[-1][1]
            if word in ("title:", "desc:"):
                setattr(self, word[:-1], (getattr(self, word[:-1]) + " " + rest).strip())
            elif word == "box":
                name, _, note = rest.partition("|")
                box = len(self.boxes)
                self.boxes.append((name.strip(), note.strip()))
            elif m := re.fullmatch(r"participant (\w+) as (.+?) \[(\w+)\]", line):
                self.order.append(m[1])
                self.names[m[1]], self.icons[m[1]], self.box_of[m[1]] = m[2], m[3], box
            elif word in ("opt", "alt", "loop"):
                block = ("block", word, [(rest, [])])
                steps.append(block)
                stack.append((block, block[2][0][1]))
            elif word == "else" and len(stack) > 1:
                block = stack[-1][0]
                block[2].append((rest, []))
                stack[-1] = (block, block[2][-1][1])
            elif word == "end" and (box is not None or len(stack) > 1):
                if len(stack) > 1:
                    stack.pop()
                else:
                    box = None
            elif m := re.fullmatch(r"Note over (\w+)(?:,\s*(\w+))?: (.+)", line):
                steps.append(("note", self.column(m[1]), self.column(m[2] or m[1]), m[3]))
            elif m := re.fullmatch(r"(\w+?)(->>|-->>|--x)(\w+): (.+)", line):
                a, b = self.column(m[1]), self.column(m[3])
                steps.append(("self", a, m[4]) if a == b else ("message", a, b, m[2], m[4]))
            else:
                raise Problem(f"line {number}: cannot read {line!r}")
        if len(stack) > 1:
            raise Problem("a block has no end")
        return root

    def column(self, name):
        if name not in self.order:
            raise Problem(f"no participant {name!r}")
        return self.order.index(name)

    def box(self, column):
        return self.box_of[self.order[column]] if 0 <= column < len(self.order) else None

    def flat(self, steps):
        for step in steps:
            if step[0] == "block":
                for _, inner in step[2]:
                    yield from self.flat(inner)
            else:
                yield step

    def blocks(self, steps):
        for step in steps:
            if step[0] == "block":
                yield step
                for _, inner in step[2]:
                    yield from self.blocks(inner)

    @staticmethod
    def columns(step):
        return step[1:2] if step[0] == "self" else step[1:3]

    def place(self, steps):
        """Choose the columns: wide enough for the heads, the rest of the room where the labels need it."""
        count = len(self.order)
        between = [(self.box(i), self.box(i + 1)) for i in range(count - 1)]
        inside = [0 if a == b else self.PAD * ((a is not None) + (b is not None)) for a, b in between]
        left = 5 + (self.PAD if self.box(0) is not None else 0)
        right = 5 + (self.PAD if self.box(count - 1) is not None else 0)
        # Labels between neighbours take two lines at most. Make the heads narrower for that, and if they get too narrow,
        # let the labels have three lines.
        room = WIDTH - left - right
        widest = min(176 if count > 3 else 212, int((room - sum(inside) - self.GAP * (count - 1)) / count))
        for lines, w in [(2, w) for w in range(widest, 127, -2)] + [(3, w) for w in range(widest, 99, -2)]:
            least = [w + self.GAP + extra for extra in inside]
            want = list(least)
            for step in self.flat(steps):
                if step[0] == "message" and abs(step[1] - step[2]) == 1:
                    i = min(step[1], step[2])
                    beside = 24 + inside[i] / self.PAD * (w / 2 + self.PAD)
                    least[i] = max(least[i], least_width(step[4], "l", lines) + beside)
                    want[i] = max(want[i], least[i], min(width(step[4], "l"), 350) + beside)
                elif step[0] == "self":
                    half = least_width(step[2], "l", 2) / 2 + 30
                    for i in (step[1] - 1, step[1]):
                        if 0 <= i < count - 1:
                            want[i] = max(want[i], half)
            for _, kind, sections in self.blocks(steps):
                columns = {i for step in self.flat([("block", kind, sections)]) for i in self.columns(step)}
                i = min(columns)
                if max(columns) == i + 1 and self.box(i) == self.box(i + 1) is not None:
                    label = max(width(text, "s") for text, _ in sections) + width("repeat", "chip") + 60
                    least[i] = max(least[i], label + 20 - 2 * self.PAD - w)
            if sum(least) <= room - w:
                break
        else:
            raise Problem("the labels between neighbours are too long")
        self.w = w
        room = WIDTH - left - right - w
        spare, more = room - sum(least), sum(want) - sum(least)
        if more > spare:
            gaps = [a + (b - a) * spare / more for a, b in zip(least, want)]
        else:
            gaps = [b + (spare - more) / (count - 1) for b in want]
        self.x = [left + w / 2]
        for gap in gaps:
            self.x.append(self.x[-1] + gap)

        top = self.TOP + (68 if self.boxes else 0)
        titles = []
        for name in self.order:
            title, _, sub = self.names[name].partition(" | ")
            titles.append([(line, "t") for line in wrap(title, "t", w - 14)]
                          + [(line, "s") for line in wrap(sub, "s", w - 14) if line])
        height = 66 + 20 * max(len(lines) for lines in titles)
        for name, x, lines in zip(self.order, self.x, titles):
            self.rect("card", x - w / 2, top, w, height)
            self.icon(self.icons[name], x, top + 32)
            y = top + 72 + 10 * (max(len(other) for other in titles) - len(lines))
            for line, font in lines:
                self.text(x, y, line, font + " m")
                y += 20
        self.y = self.start = top + height

        self.borders = []
        for number in range(len(self.boxes)):
            columns = [i for i in range(count) if self.box(i) == number]
            self.borders += [self.x[columns[0]] - w / 2 - self.PAD, self.x[columns[-1]] + w / 2 + self.PAD]

    def cut(self, x0, x1, y0, y1):
        """Keep the lifelines out of a text."""
        self.cuts.append((x0 - 5, x1 + 5, y0, y1))

    def draw(self, steps):
        """Draw steps from self.y on. Returns how far they reach to the left and to the right."""
        reach = [min(self.x), max(self.x)][::-1]
        for step in steps:
            x0, x1 = getattr(self, "draw_" + step[0])(*step[1:])
            reach = [min(reach[0], x0), max(reach[1], x1)]
        return reach

    def draw_message(self, a, b, kind, text):
        x1, x2 = self.x[a], self.x[b]
        way = 1 if x2 > x1 else -1
        low, high = min(x1, x2), max(x1, x2)
        # The label goes between two lines that it does not have to cross. One line of text is worth crossing one lifeline.
        stops = sorted([low, high] + [x for x in self.x + self.borders if low < x < high])
        best = None
        for i, start in enumerate(stops):
            for end in stops[i + 1:]:
                if any(start < border < end for border in self.borders):
                    continue
                try:
                    lines = wrap(text, "l", end - start - 20)
                except Problem:
                    continue
                crossed = sum(start < x < end for x in self.x)
                away = abs((start if way > 0 else end) - x1) / WIDTH
                cost = 10 * len(lines) + 6 * crossed + away
                if best is None or cost < best[0]:
                    best = (cost, lines, (start + end) / 2)
        if best is None:
            raise Problem(f"no room for {text!r}")
        _, lines, middle = best
        self.y += 24
        half = max(width(line, "l") for line in lines) / 2
        self.cut(middle - half, middle + half, self.y - 15, self.y + 19 * (len(lines) - 1) + 5)
        for line in lines:
            self.text(middle, self.y, line, "l m")
            self.y += 19
        y = self.y - 7
        dash = "" if kind == "->>" else " dash"
        lost = kind == "--x"
        end = x2 - way * (22 if lost else 4)
        self.add(f'<circle class="origin" cx="{num(x1)}" cy="{num(y)}" r="3.5"/>')
        self.path("wire" + dash, f"M{num(x1 + way * 8)} {num(y)}H{num(end)}")
        if lost:
            self.path("wire", f"M{num(end - 6)} {num(y - 6)}l12 12M{num(end - 6)} {num(y + 6)}l12-12")
        else:
            self.head(end, y, way, 0)
        self.y = y + 10
        return min(low, middle - half), max(high, middle + half)

    def limits(self, column):
        """How far a card on a lifeline may reach: not to the next lifeline, and not over a border."""
        x = self.x[column]
        lines = [(other, 14) for other in self.x if other != x] + [(border, 20) for border in self.borders]
        left = max([6] + [line + room for line, room in lines if line < x])
        right = min([WIDTH - 6] + [line - room for line, room in lines if line > x])
        return left, right

    def draw_self(self, column, text):
        x = self.x[column]
        left, right = self.limits(column)
        side = 2 * min(x - left, right - x)
        try:
            lines = wrap(text, "l", min(side, 270) - 26)
        except Problem:
            lines = None
        if lines is None or len(lines) > 3:
            wider = wrap(text, "l", min(right - left, 270) - 26)
            if lines is None or len(wider) < len(lines):
                lines = wider
        w = max(width(line, "l") for line in lines) + 26
        x0 = min(max(x - w / 2, left), right - w)
        h = 19 * len(lines) + 15
        self.y += 12
        self.rect("card", x0, self.y, w, h, 9)
        for i, line in enumerate(lines):
            self.text(x0 + w / 2, self.y + 22 + 19 * i, line, "l m")
        self.y += h + 6
        return x0, x0 + w

    def draw_note(self, a, b, text):
        if a == b:
            left, right = self.limits(a)
            middle = self.x[a]
            room = min(2 * min(middle - left, right - middle), 270)
        else:
            middle = (self.x[a] + self.x[b]) / 2
            room = abs(self.x[b] - self.x[a]) + 60
        lines = wrap(text, "s", room - 28)
        w = room if a != b else max(width(line, "s") for line in lines) + 28
        h = 18 * len(lines) + 14
        self.y += 14
        self.rect("note", middle - w / 2, self.y, w, h, 8)
        for i, line in enumerate(lines):
            self.text(middle, self.y + 21 + 18 * i, line, "s m")
        self.y += h + 6
        return middle - w / 2, middle + w / 2

    @staticmethod
    def label_width(label, tone):
        return width(label, "chip") + 24 if tone else width(label, "s")

    def draw_block(self, kind, sections):
        """A frame around steps that are optional (opt), of which one happens (alt), or that repeat (loop)."""
        self.y += 18
        top = self.y
        rows, reach = [], [WIDTH, 0]
        for i, (label, steps) in enumerate(sections):
            rows.append((self.y, label, {"opt": "only", "loop": "repeat", "alt": "or" if i else "either"}[kind]))
            self.y += 40
            inner = self.draw(steps)
            reach = [min(reach[0], inner[0]), max(reach[1], inner[1])]
            self.y += 14
        columns = [i for step in self.flat([("block", kind, sections)]) for i in self.columns(step)]
        x0, x1 = max(reach[0] - 18, 3), min(reach[1] + 18, WIDTH - 3)
        labels = []
        for y, label, chip in rows:
            tone = re.search(r" \{(yes|no)\}$", label)
            label = label[:tone.start()] if tone else label
            labels.append((y, label, chip, tone[1] if tone else ""))
        long = max(width(chip, "chip") + 30 + self.label_width(label, tone) for _, label, chip, tone in labels)
        boxes = {self.box(i) for i in columns}
        if len(boxes) == 1 and boxes != {None}:
            left, right = self.borders[2 * min(boxes)] + 10, self.borders[2 * min(boxes) + 1] - 10
        else:
            left, right = 3, WIDTH - 3
        # No border goes through a label: move the frame to the left a little, or write the labels behind the border.
        indent = 12
        for border in self.borders:
            if x0 + indent - 6 < border < x0 + indent + long + 8:
                moved = border - 10 - long - indent
                if moved > max([left - 1] + [x + 12 for x in self.x if x < x0]):
                    x0 = moved
                else:
                    indent = border + 14 - x0
        x1 = max(x1, x0 + indent + long + 14)
        if x1 > right:
            x0, x1 = x0 - (x1 - right), right
        x0 = max(x0, left)
        for border in self.borders:
            if abs(x1 - border) < 10:
                x1 = border - 10
            if abs(x0 - border) < 10:
                x0 = border + 10
        for y, label, chip, tone in labels:
            if y > top:
                self.path("life", f"M{num(x0)} {num(y)}H{num(x1)}", "lines")
            w = width(chip, "chip") + 20
            start = x0 + indent
            self.rect("note", start, y + 11, w, 24, 12)
            self.text(start + w / 2, y + 28, chip, "chip")
            self.cut(start, start + w + 10 + self.label_width(label, tone), y + 9, y + 36)
            start += w + 10
            end = start + self.label_width(label, tone)
            if tone:
                self.rect(tone, start, y + 11, end - start, 24, 12)
                self.text((start + end) / 2, y + 28, label, f"chip {tone}-t")
            else:
                self.text(start, y + 28, label, "s")
            if end > x1 - 8:
                raise Problem(f"no room for {label!r}")
        self.rect("opt" if kind == "opt" else "group", x0, top, x1 - x0, self.y - top, 12, "lines")
        self.y += 8
        return x0, x1

    def finish(self):
        end = self.y + 18
        for x in self.x:
            y = self.start
            for _, _, y0, y1 in sorted((c for c in self.cuts if c[0] < x < c[1]), key=lambda c: c[2]):
                if y0 > y:
                    self.layers["lines"].insert(0, f'  <path class="life" d="M{num(x)} {num(y)}V{num(y0)}"/>')
                y = max(y, y1)
            self.layers["lines"].insert(0, f'  <path class="life" d="M{num(x)} {num(y)}V{num(end - 1)}"/>')
        for i, (name, note) in enumerate(self.boxes):
            left, right = self.borders[2 * i: 2 * i + 2]
            self.shell(left, self.TOP, right - left, end - self.TOP, name, note)
        y = end + 30
        self.path("wire", f"M14 {num(y)}h34")
        self.head(50, y, 1, 0)
        self.text(60, y + 5, "request", "s")
        self.path("wire dash", f"M142 {num(y)}h34")
        self.head(178, y, 1, 0)
        self.text(188, y + 5, "answer", "s")
        self.height = y + 18


# ---- Boxes and arrows


class Flow(Picture):
    def __init__(self, text):
        super().__init__()
        self.cards, self.labels, self.segments = {}, [], []
        self.height = 0
        for number, line in enumerate(text.splitlines(), 1):
            line = line.strip()
            if not line or line.startswith("%%"):
                continue
            word, _, rest = line.partition(" ")
            try:
                if word in ("title:", "desc:"):
                    setattr(self, word[:-1], (getattr(self, word[:-1]) + " " + rest).strip())
                elif word == "height":
                    self.height = int(rest)
                elif word in ("shell", "group"):
                    name, x, y, w, h, title, *note = shlex.split(rest)
                    self.container(word, name, *map(float, (x, y, w, h)), title, *note)
                elif word in ("card", "optional", "question"):
                    name, x, y, w, h, icon, title, *sub = shlex.split(rest)
                    self.card(word, name, *map(float, (x, y, w, h)), icon, title, *sub)
                elif word == "arrow":
                    self.arrow(*shlex.split(rest))
                elif word == "icon":
                    name, x, y = shlex.split(rest)
                    self.icon(name, float(x), float(y))
                elif word in ("title", "text"):
                    x, y, text, *middle = shlex.split(rest)
                    self.text(float(x), float(y), text, ("t" if word == "title" else "s") + (" m" if middle else ""))
                elif word in ("yes", "ask", "no"):
                    x, y, w, text = shlex.split(rest)
                    self.rect(word, float(x), float(y), float(w), 25, 12.5)
                    self.text(float(x) + float(w) / 2, float(y) + 17.5, text, f"chip {word}-t")
                elif word == "tick":
                    x, y, text = shlex.split(rest)
                    self.path("tick", f"M{x} {num(float(y) - 5)}l4.5 4.5 8-9")
                    self.text(float(x) + 51, float(y), text, "chip yes-t")
                elif word == "dots":
                    x, y, w = shlex.split(rest)
                    self.path("wire dots", f"M{x} {y}h{w}")
                elif word == "legend":
                    x, y, text = shlex.split(rest)
                    self.path("wire dash", f"M{x} {y}h34")
                    self.text(float(x) + 44, float(y) + 5, text, "s")
                else:
                    raise Problem(f"cannot read {line!r}")
            except (Problem, ValueError, TypeError, KeyError) as error:
                raise Problem(f"line {number}: {error}") from error
        self.check()

    def container(self, kind, name, x, y, w, h, title, note=""):
        if kind == "shell":
            self.shell(x, y, w, h, title, note)
        else:
            self.rect("group", x, y, w, h, 18, "back")
            self.text(x + 20, y + 30, title, "t")
        self.cards[name] = (x, y, w, h, kind)

    def card(self, kind, name, x, y, w, h, icon, title, sub=""):
        self.rect("opt" if kind == "optional" else "card", x, y, w, h, h / 2 if kind == "question" else 12)
        self.cards[name] = (x, y, w, h, kind)
        lines = [(line, "t") for line in title.split("|") if line] + [(line, "s") for line in sub.split("|") if line]
        tall = h >= 100 and icon != "-"
        if tall:
            first = y + (h - 44 - 21 * len(lines)) / 2
            self.icon(icon, x + w / 2, first + 17)
            top, height = first + 44, 21 * len(lines)
        else:
            if icon != "-":
                self.icon(icon, x + 34, y + h / 2)
            top, height = y, h
        step = 21
        base = top + height / 2 + 5.5 - step * (len(lines) - 1) / 2
        for line, font in lines:
            if tall or icon == "-":
                self.text(x + w / 2, base, line, font + " m")
                room = w - 10
            else:
                self.text(x + 64, base, line, font)
                room = w - 64 - 6
            if width(line, font) > room:
                raise Problem(f"{line!r} is {width(line, font):.0f} wide, the card has {room:.0f}")
            base += step

    def port(self, spec):
        """agent.right+10 is the point 10 below (or right of) the middle of that side, and the way out of the card."""
        m = re.fullmatch(r"(\w+)\.(left|right|top|bottom)([+-]\d+)?", spec)
        if not m:
            raise Problem(f"cannot read {spec!r}")
        x, y, w, h, _ = self.cards[m[1]]
        off = int(m[3] or 0)
        return {"left": (x, y + h / 2 + off, -1, 0), "right": (x + w, y + h / 2 + off, 1, 0),
                "top": (x + w / 2 + off, y, 0, -1), "bottom": (x + w / 2 + off, y + h, 0, 1)}[m[2]]

    def arrow(self, start, kind, end, label="", *options):
        options = dict(option.split("=") for option in options)
        x1, y1, ax, ay = self.port(start)
        x2, y2, bx, by = self.port(end)
        points = [(x1 + 8 * ax, y1 + 8 * ay)]
        # turn=X or turn=X,Y,X...: where the arrow bends, coordinates across and down in turn, as it needs them.
        across = bool(ax)
        for value in filter(None, options.get("turn", "").split(",")):
            x, y = points[-1]
            points.append((float(value), y) if across else (x, float(value)))
            across = not across
        last = (x2 + 8 * bx, y2 + 8 * by)
        x, y = points[-1]
        if x != last[0] and y != last[1]:
            points.append((last[0], y) if across else (x, last[1]))
        points.append(last)
        if any(p[0] != q[0] and p[1] != q[1] for p, q in zip(points, points[1:])):
            raise Problem(f"the arrow from {start} to {end} is not straight, use turn=")

        d = f"M{num(points[0][0])} {num(points[0][1])}"
        sign = lambda value: (value > 0) - (value < 0)
        for (px, py), (x, y), (nx, ny) in zip(points, points[1:], points[2:]):
            d += (f"L{num(x - 12 * sign(x - px))} {num(y - 12 * sign(y - py))}"
                  f"Q{num(x)} {num(y)} {num(x + 12 * sign(nx - x))} {num(y + 12 * sign(ny - y))}")
        d += f"L{num(last[0])} {num(last[1])}"
        if kind not in ("->", "-->", "==>", "<->", "<-->"):
            raise Problem(f"no arrow {kind!r}")
        css = "wire strong" if kind == "==>" else "wire"
        self.path("wire dash" if "--" in kind else css, d)
        self.head(*last, -bx, -by, css)
        if kind.startswith("<"):
            self.head(*points[0], -ax, -ay)
        pairs = list(zip(points, points[1:]))
        self.segments += pairs
        if label:
            longest = max(range(len(pairs)), key=lambda i: abs(sum(pairs[i][0]) - sum(pairs[i][1])))
            self.label(label.split("|"), pairs[int(options.get("on", longest))], options)

    def label(self, lines, segment, options):
        (x0, y0), (x1, y1) = segment
        x, y = (x0 + x1) / 2, (y0 + y1) / 2
        w = max(width(line, "s") for line in lines)
        side = options.get("label", "above" if y0 == y1 else "right")
        css = {"above": "s m", "below": "s m", "right": "s", "left": "s e"}[side]
        first = {"above": y - 11 - 18 * (len(lines) - 1), "below": y + 22}.get(side, y + 5 - 9 * (len(lines) - 1))
        x += {"right": 12, "left": -12}.get(side, 0) + float(options.get("dx", 0))
        first += float(options.get("dy", 0))
        for i, line in enumerate(lines):
            self.text(x, first + 18 * i, line, css)
        left = x - {"s m": w / 2, "s": 0, "s e": w}[css]
        self.labels.append((lines, left, first - 12, left + w, first + 18 * (len(lines) - 1) + 4))

    def check(self):
        """No label on a card or on an arrow, everything in the picture."""
        for lines, x0, y0, x1, y1 in self.labels:
            if x0 < 0 or x1 > WIDTH:
                raise Problem(f"the label {lines} leaves the picture")
            for name, (x, y, w, h, kind) in self.cards.items():
                if kind not in ("shell", "group"):
                    hit = x0 < x + w + 2 and x1 > x - 2 and y0 < y + h and y1 > y
                else:
                    hit = y0 < y + h and y1 > y and any(x0 < line < x1 for line in (x, x + w))
                if hit:
                    raise Problem(f"the label {lines} touches {name}")
            for (ax, ay), (bx, by) in self.segments:
                if x0 < max(ax, bx) + 2 and x1 > min(ax, bx) - 2 and y0 < max(ay, by) and y1 > min(ay, by):
                    raise Problem(f"an arrow crosses the label {lines}")


def main():
    check = sys.argv[1:] == ["--check"]
    if sys.argv[1:] and not check:
        sys.exit(__doc__)
    bad = 0
    for source in sorted(path for place in ("assets", "docs") for path in (ROOT / place).rglob("*")
                         if path.suffix in (".seq", ".flow")):
        name = source.relative_to(ROOT)
        try:
            text = source.read_text(encoding="utf-8")
            picture = (Sequence if source.suffix == ".seq" else Flow)(text)
            if not picture.title or not picture.desc:
                raise Problem("title: and desc: are missing")
        except Problem as problem:
            print(f"{name}: {problem}", file=sys.stderr)
            bad += 1
            continue
        for tone, colours in (("light", LIGHT), ("dark", DARK)):
            target = source.with_name(f"{source.stem}-{tone}.svg")
            svg = picture.svg(picture.height, source.name, colours)
            if not check:
                target.write_text(svg, encoding="utf-8")
            elif not target.exists() or target.read_text(encoding="utf-8") != svg:
                print(f"{target.relative_to(ROOT)} does not match {source.name}: run `make diagrams`", file=sys.stderr)
                bad += 1
    sys.exit(1 if bad else 0)


if __name__ == "__main__":
    main()
