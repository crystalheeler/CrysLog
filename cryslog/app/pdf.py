"""Minimal PDF writer (Python standard library only) for downloading reports.

blocks_to_pdf() draws a report's blocks: logo, tables with wrapped cells, raw log.
html_to_pdf() is for reports saved as finished pages before 1.2.1: plain text with headings.
Both use the standard Helvetica fonts that every PDF reader has. No extra software.
"""
import textwrap
import zlib
from html.parser import HTMLParser

PAGE_W, PAGE_H, MARGIN = 612, 792, 50
STYLES = {  # font, size, leading, wrap width in characters
    'h1': ('F2', 16, 22, 60),
    'h2': ('F2', 13, 19, 75),
    'h3': ('F2', 11, 16, 90),
    'h4': ('F2', 10, 14, 95),
    'p': ('F1', 9, 12, 110),
    'mono': ('F3', 7, 9, 120),
}


class _Text(HTMLParser):
    """Collects (style, text) lines from a report fragment."""

    def __init__(self):
        super().__init__(convert_charrefs=True)
        self.lines, self.buf, self.style, self.cells, self.in_pre = [], [], 'p', None, False

    def flush(self, prefix=''):
        text = ''.join(self.buf).strip()
        self.buf = []
        if text:
            if self.in_pre:
                for ln in text.split('\n'):
                    self.lines.append(('mono', ln))
            else:
                self.lines.append((self.style, prefix + ' '.join(text.split())))

    def handle_starttag(self, tag, attrs):
        if tag in ('h1', 'h2', 'h3', 'h4'):
            self.flush()
            self.lines.append(('p', ''))
            self.style = tag
        elif tag in ('p', 'li', 'summary', 'section', 'table', 'ul'):
            self.flush()
        elif tag == 'pre':
            self.flush()
            self.in_pre = True
        elif tag == 'tr':
            self.flush()
            self.cells = []
        elif tag in ('td', 'th'):
            self.buf = []

    def handle_endtag(self, tag):
        if tag in ('h1', 'h2', 'h3', 'h4'):
            self.flush()
            self.style = 'p'
        elif tag == 'li':
            self.flush('- ')
        elif tag == 'pre':
            self.flush()
            self.in_pre = False
        elif tag in ('td', 'th') and self.cells is not None:
            self.cells.append(' '.join(''.join(self.buf).split()))
            self.buf = []
        elif tag == 'tr' and self.cells is not None:
            self.lines.append(('p', '   '.join(c for c in self.cells if c) if len(self.cells) != 2 else
                               '%s: %s' % tuple(self.cells)))
            self.cells = None
        elif tag in ('p', 'summary'):
            self.flush()

    def handle_data(self, data):
        self.buf.append(data)


def _esc(s):
    s = s.encode('latin-1', 'replace').decode('latin-1')
    return s.replace('\\', '\\\\').replace('(', '\\(').replace(')', '\\)')


# Character widths of Helvetica and Helvetica-Bold (thousandths of the font size) for codes 32 to 126.
WIDTHS = {'F1': (
    278, 278, 355, 556, 556, 889, 667, 191, 333, 333, 389, 584, 278, 333, 278, 278, 556, 556, 556, 556, 556, 556,
    556, 556, 556, 556, 278, 278, 584, 584, 584, 556, 1015, 667, 667, 722, 722, 667, 611, 778, 722, 278, 500, 667,
    556, 833, 722, 778, 667, 778, 722, 667, 611, 722, 667, 944, 667, 667, 611, 278, 278, 278, 469, 556, 333, 556,
    556, 500, 556, 556, 278, 556, 556, 222, 222, 500, 222, 833, 556, 556, 556, 556, 333, 500, 278, 556, 500, 722,
    500, 500, 500, 334, 260, 334, 584), 'F2': (
    278, 333, 474, 556, 556, 889, 722, 238, 333, 333, 389, 584, 278, 333, 278, 278, 556, 556, 556, 556, 556, 556,
    556, 556, 556, 556, 333, 333, 584, 584, 584, 611, 975, 722, 722, 722, 722, 667, 611, 778, 722, 278, 556, 722,
    611, 833, 722, 778, 667, 778, 722, 667, 611, 722, 667, 944, 667, 667, 611, 333, 278, 333, 584, 556, 333, 556,
    611, 556, 611, 556, 333, 611, 611, 278, 278, 556, 278, 889, 611, 611, 611, 611, 389, 556, 333, 611, 556, 778,
    556, 556, 500, 389, 280, 389, 584)}
LEVELS = {'High': ((.78, .16, .16), (1, 1, 1)), 'Medium': ((1, .85, .47), (.29, .21, 0)),
          'Low': ((.81, .89, .97), (.07, .22, .36)), 'Quiet': ((.88, .89, .91), (.27, .27, .27))}
TEXT, DIM, LINE, HEAD, ZEBRA = (.11, .13, .15), (.4, .42, .46), (.82, .84, .87), (.925, .918, .973), (.965, .967, .973)
SIDE = 34  # page margin of the block layout
SMALL = .86  # size of a cell's second line


def width(text, font, size):
    if font == 'F3':
        return len(text) * .6 * size
    w = WIDTHS[font]
    return sum(w[ord(c) - 32] if 32 <= ord(c) < 127 else 556 for c in text) * size / 1000


def wrap(text, font, size, room):
    """Lines that fit in room points; long names and numbers are broken where needed."""
    out, line = [], ''
    for word in text.split():
        trial = line + ' ' + word if line else word
        if width(trial, font, size) <= room:
            line = trial
            continue
        if line:
            out.append(line)
        while width(word, font, size) > room and len(word) > 1:
            n = len(word) - 1
            while n > 1 and width(word[:n], font, size) > room:
                n -= 1
            out.append(word[:n])
            word = word[n:]
        line = word
    return out + [line] if line else out or ['']


class _Page:
    """Draws blocks from top to bottom and starts a new page when one is full."""

    def __init__(self):
        self.pages, self.ops, self.y = [], [], PAGE_H - SIDE
        self.room = PAGE_W - 2 * SIDE

    def new(self):
        self.pages.append(self.ops)
        self.ops, self.y = [], PAGE_H - SIDE

    def need(self, h):
        if self.y - h < SIDE + 8 and self.ops:
            self.new()
            return True
        return False

    def text(self, x, y, text, font='F1', size=8.5, color=TEXT):
        self.ops.append('BT %.3g %.3g %.3g rg /%s %.4g Tf %.2f %.2f Td (%s) Tj ET' % (*color, font, size, x, y, _esc(text)))

    def box(self, x, y, w, h, fill=None, line=None):
        if fill:
            self.ops.append('%.3g %.3g %.3g rg %.2f %.2f %.2f %.2f re f' % (*fill, x, y, w, h))
        if line:
            self.ops.append('.5 w %.3g %.3g %.3g RG %.2f %.2f %.2f %.2f re S' % (*line, x, y, w, h))

    def logo(self):
        """The CrysLog shield and name, centered. The colors match the page's logo."""
        size, k = 24, .3
        word = width('CrysLog', 'F2', size)
        x, y = (PAGE_W - (100 * k + 6 + word)) / 2, self.y
        def path(points, op):  # noqa: E306
            return ' '.join('%.2f %.2f %s' % (x + px * k, y - py * k, 'm' if i == 0 else 'l') for i, (px, py) in enumerate(points)) + ' h ' + op
        shield = [(50, 0), (94, 16), (94, 52), (89, 72), (75, 88), (50, 100), (25, 88), (11, 72), (6, 52), (6, 16)]
        self.ops += ['q ' + path(shield, 'W n'),
                     '/G1 sh Q', '1 1 1 rg ' + path([(50, 14), (74, 38), (50, 86), (26, 38)], 'f'),
                     '.7 .9 .99 rg ' + path([(26, 38), (50, 86), (50, 38)], 'f')]
        self.logo_box = (x, y - 100 * k, x + 100 * k, y)
        tx, stops = x + 100 * k + 6, ((0, .72, .83), (.49, .3, 1), (.96, 0, .34))
        for ch in 'CrysLog':
            f = (tx - x - 100 * k) / word * 2
            a, b = stops[int(f)], stops[min(int(f) + 1, 2)]
            self.text(tx, y - 23, ch, 'F2', size, tuple(p + (q - p) * (f - int(f)) for p, q in zip(a, b)))
            tx += width(ch, 'F2', size)
        self.y -= 100 * k + 6

    # A cell becomes lines of (text, font, size, color) or ('level', name).
    def lines(self, c, room, font='F1', size=8.5):
        if isinstance(c, str):
            return [(t, font, size, TEXT) for t in wrap(c, font, size, room)]
        if 'level' in c:
            return [('level', c['level'])]
        if 'list' in c:
            return [ln for x in c['list'] for ln in self.lines(x, room, font, size)]
        out = self.lines(c['t'], room, font, size)
        return out + ([(t, 'F1', size * SMALL, DIM) for t in wrap(c['sub'], 'F1', size * SMALL, room)] if c.get('sub') else [])

    def row(self, cells, widths, fills, x0):
        """Draws one row; a row taller than what is left on the page continues on the next."""
        pad, lead = 3, 10
        while any(cells):
            fit = max(1, int((self.y - SIDE - 8 - 2 * pad) / lead))
            part = [c[:fit] for c in cells]
            cells = [c[fit:] for c in cells]
            h = max(len(c) for c in part) * lead + 2 * pad
            x = x0
            for c, w, fill in zip(part, widths, fills):
                self.box(x, self.y - h, w, h, fill, LINE)
                for i, ln in enumerate(c):
                    y = self.y - pad - (i + 1) * lead + 2.6
                    if ln[0] == 'level':
                        bg, fg = LEVELS.get(ln[1], LEVELS['Quiet'])
                        tw = width(ln[1], 'F2', 7.5)
                        self.box(x + 3, y - 2, tw + 8, 9.4, bg)
                        self.text(x + 7, y + .4, ln[1], 'F2', 7.5, fg)
                    else:
                        self.text(x + 4, y, *ln)
                x += w
            self.y -= h
            if any(cells):
                self.new()

    def table(self, cols, rows):
        total = sum(w for _t, w in cols)
        widths = [self.room * w / total for _t, w in cols]
        def head():  # noqa: E306
            self.row([self.lines(t, w - 8, 'F2', 8) for (t, _w), w in zip(cols, widths)], widths, [HEAD] * len(cols), SIDE)
        head()
        for n, r in enumerate(rows):
            cells = [self.lines(c, w - 8) for c, w in zip(r, widths)]
            if self.need(min(max(len(c) for c in cells) * 10 + 6, 200)):
                head()
            self.row(cells, widths, [ZEBRA if n % 2 == 0 else None] * len(cols), SIDE)

    def head(self, title, facts):
        self.logo()
        self.y -= 14
        self.text((PAGE_W - width(title, 'F2', 13)) / 2, self.y, title, 'F2', 13)
        self.y -= 7
        widths = [self.room * f for f in (.14, .36, .14, .36)]
        for i in range(0, len(facts), 2):
            cells, fills = [], []
            for k, v in facts[i:i + 2]:
                cells += [self.lines(k, widths[0] - 8, 'F2', 8), self.lines(v, widths[1] - 8)]
                fills += [HEAD, None]
            self.row(cells, widths, fills, SIDE)

    def raw(self, caption, text):
        self.need(40)
        self.y -= 11
        self.text(SIDE, self.y, caption, 'F2', 8)
        self.y -= 2
        size, lead = 6.5, 7.8
        chars = int(self.room / (.6 * size))
        for ln in text.split('\n'):
            for i in range(0, max(len(ln), 1), chars):
                self.need(lead)
                self.y -= lead
                self.text(SIDE, self.y, ln[i:i + chars], 'F3', size)
            self.y -= 2


def blocks_to_pdf(blocks, title='Report'):
    """A report's blocks (report.blocks) as a PDF with the logo, real tables and the raw log at the end."""
    p = _Page()
    for b in blocks:
        if b[0] == 'head':
            p.head(b[1], b[2])
        elif b[0] == 'title':
            p.head(b[1], [])
        elif b[0] == 'h':
            p.need(60)
            p.y -= 17
            p.text(SIDE, p.y, b[1], 'F2', 10.5)
            p.y -= 4
        elif b[0] in ('table', 'fold'):  # paper cannot unfold, so the table is always shown
            p.table(b[1], b[2])
        elif b[0] == 'raw':
            p.raw(b[1], b[2])
        else:
            for ln in wrap(b[1], 'F1', 8, p.room):
                p.need(12)
                p.y -= 12
                p.text(SIDE, p.y, ln, 'F1', 8, DIM)
    p.pages.append(p.ops)
    return _file(p.pages, title, SIDE, getattr(p, 'logo_box', None))


def html_to_pdf(fragment, title='Report'):
    p = _Text()
    p.feed(fragment)
    p.flush()
    pages, ops, y = [], [], PAGE_H - MARGIN
    for style, text in p.lines:
        font, size, lead, width = STYLES[style]
        chunks = textwrap.wrap(text, width, break_long_words=True, subsequent_indent='  ') or ['']
        for chunk in chunks:
            if y - lead < MARGIN:
                pages.append(ops)
                ops, y = [], PAGE_H - MARGIN
            y -= lead
            if chunk:
                ops.append('BT /%s %d Tf %d %d Td (%s) Tj ET' % (font, size, MARGIN, y, _esc(chunk)))
    pages.append(ops)
    return _file(pages, title, MARGIN)


def _file(pages, title, margin, logo_box=None):
    """The finished PDF from each page's drawing commands. logo_box is where the shield's colors run."""
    objs = []  # index 0 -> object 1

    def add(body):
        objs.append(body)
        return len(objs)

    catalog = add(None)
    pages_id = add(None)
    f1 = add(b'<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>')
    f2 = add(b'<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold /Encoding /WinAnsiEncoding >>')
    f3 = add(b'<< /Type /Font /Subtype /Type1 /BaseFont /Courier /Encoding /WinAnsiEncoding >>')
    shading = ''
    if logo_box:
        x0, y0, x1, y1 = logo_box
        ramp = '<< /FunctionType 2 /Domain [0 1] /C0 [%s] /C1 [%s] /N 1 >>'
        colors = ('0 .9 1', '.49 .3 1', '1 .25 .51')
        shading = ('/Shading << /G1 << /ShadingType 2 /ColorSpace /DeviceRGB /Coords [%.2f %.2f %.2f %.2f] /Extend [true true] '
                   '/Function << /FunctionType 3 /Domain [0 1] /Bounds [.5] /Encode [0 1 0 1] /Functions [%s %s] >> >> >>' % (
                       x0, y1, x1, y0, ramp % colors[:2], ramp % colors[1:]))
    kids = []
    total = len(pages)
    for n, ops in enumerate(pages, 1):
        ops = ops + ['BT .4 .42 .46 rg /F1 7 Tf %d %d Td (%s) Tj ET' % (margin, margin - 14, _esc('%s - page %d of %d' % (title, n, total)))]
        stream = zlib.compress('\n'.join(ops).encode('latin-1', 'replace'))
        content = add(b'<< /Length %d /Filter /FlateDecode >>\nstream\n' % len(stream) + stream + b'\nendstream')
        kids.append(add(('<< /Type /Page /Parent %d 0 R /MediaBox [0 0 %d %d] /Contents %d 0 R '
                         '/Resources << /Font << /F1 %d 0 R /F2 %d 0 R /F3 %d 0 R >> %s >> >>' % (
                             pages_id, PAGE_W, PAGE_H, content, f1, f2, f3, shading)).encode()))
    objs[catalog - 1] = ('<< /Type /Catalog /Pages %d 0 R >>' % pages_id).encode()
    objs[pages_id - 1] = ('<< /Type /Pages /Kids [%s] /Count %d >>' % (' '.join('%d 0 R' % k for k in kids), len(kids))).encode()

    out = bytearray(b'%PDF-1.4\n%\xe2\xe3\xcf\xd3\n')
    offsets = []
    for i, body in enumerate(objs, 1):
        offsets.append(len(out))
        out += b'%d 0 obj\n' % i + body + b'\nendobj\n'
    xref = len(out)
    out += b'xref\n0 %d\n0000000000 65535 f \n' % (len(objs) + 1)
    for o in offsets:
        out += b'%010d 00000 n \n' % o
    out += b'trailer\n<< /Size %d /Root %d 0 R >>\nstartxref\n%d\n%%%%EOF\n' % (len(objs) + 1, catalog, xref)
    return bytes(out)
