"""Minimal PDF writer (Python standard library only) for downloading reports.

Turns a report's HTML fragment into a text PDF with headings, bullets and table rows,
using the standard Helvetica fonts that every PDF reader has. No extra software.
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

    objs = []  # index 0 -> object 1

    def add(body):
        objs.append(body)
        return len(objs)

    catalog = add(None)
    pages_id = add(None)
    f1 = add(b'<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica /Encoding /WinAnsiEncoding >>')
    f2 = add(b'<< /Type /Font /Subtype /Type1 /BaseFont /Helvetica-Bold /Encoding /WinAnsiEncoding >>')
    f3 = add(b'<< /Type /Font /Subtype /Type1 /BaseFont /Courier /Encoding /WinAnsiEncoding >>')
    kids = []
    total = len(pages)
    for n, ops in enumerate(pages, 1):
        ops = ops + ['BT /F1 7 Tf %d %d Td (%s) Tj ET' % (MARGIN, MARGIN - 20, _esc('%s - page %d of %d' % (title, n, total)))]
        stream = zlib.compress('\n'.join(ops).encode('latin-1', 'replace'))
        content = add(b'<< /Length %d /Filter /FlateDecode >>\nstream\n' % len(stream) + stream + b'\nendstream')
        kids.append(add(('<< /Type /Page /Parent %d 0 R /MediaBox [0 0 %d %d] /Contents %d 0 R '
                         '/Resources << /Font << /F1 %d 0 R /F2 %d 0 R /F3 %d 0 R >> >> >>' % (
                             pages_id, PAGE_W, PAGE_H, content, f1, f2, f3)).encode()))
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
