"""The report as an A4 PDF with the same content and look as the HTML page."""
import logging
import math
import os
from html import escape
from typing import List, Optional, Tuple

from reportlab.lib.colors import HexColor
from reportlab.lib.pagesizes import A4
from reportlab.lib.styles import ParagraphStyle
from reportlab.lib.units import cm
from reportlab.pdfbase import pdfmetrics
from reportlab.pdfbase.cidfonts import UnicodeCIDFont
from reportlab.pdfbase.ttfonts import TTFont
from reportlab.platypus import CondPageBreak, Flowable, KeepTogether, Paragraph, SimpleDocTemplate, Spacer, TableStyle
from reportlab.platypus import Table as PdfTable

from .findings import CRITICAL, INFO, OK, WARNING, Finding
from .i18n import get_language, t
from .report_content import SPEED_USES, VERSION, WIFI, Link, Report, Speed, Table, severity_of_score

logger = logging.getLogger(__name__)

_INK, _MUTED, _RULE, _TRACK = (HexColor(c) for c in ('#12233d', '#55657d', '#d6dfeb', '#e6edf6'))
_SIGNAL, _BAND, _BAND_MUTED, _WHITE = (HexColor(c) for c in ('#1667d9', '#0c3478', '#b9cdef', '#ffffff'))
_COLORS = {OK: HexColor('#0b7f3f'), INFO: HexColor('#2f6fb7'), WARNING: HexColor('#a85c00'),
           CRITICAL: HexColor('#c22f2f')}
_BAND_COLORS = {OK: HexColor('#7fe0a6'), INFO: _BAND_MUTED, WARNING: HexColor('#ffc566'),
                CRITICAL: HexColor('#ffa39c'), None: _BAND_MUTED}

_MARGIN = 1.8 * cm
_WIDTH = A4[0] - 2 * _MARGIN

# The built-in PDF fonts only have western European letters.
_FONTS = (
    (r'C:\Windows\Fonts\segoeui.ttf', r'C:\Windows\Fonts\seguisb.ttf'),
    (r'C:\Windows\Fonts\arial.ttf', r'C:\Windows\Fonts\arialbd.ttf'),
    ('/usr/share/fonts/truetype/dejavu/DejaVuSans.ttf', '/usr/share/fonts/truetype/dejavu/DejaVuSans-Bold.ttf'),
    ('/System/Library/Fonts/Supplemental/Arial.ttf', '/System/Library/Fonts/Supplemental/Arial Bold.ttf'),
)
_CHINESE_FONTS = ((r'C:\Windows\Fonts\msyh.ttc', r'C:\Windows\Fonts\msyhbd.ttc'),)


def _load_fonts(chinese: bool) -> Tuple[str, str]:
    names = ('WifG-CJK', 'WifG-CJK-Bold') if chinese else ('WifG', 'WifG-Bold')
    for paths in _CHINESE_FONTS if chinese else _FONTS:
        if all(os.path.exists(path) for path in paths):
            for name, path in zip(names, paths):
                pdfmetrics.registerFont(TTFont(name, path))
            return names
    if chinese:
        # Ships with PDF readers instead of the file, and has no bold.
        pdfmetrics.registerFont(UnicodeCIDFont('STSong-Light'))
        return 'STSong-Light', 'STSong-Light'
    logger.warning("No Unicode font found; some letters may be missing in the PDF")
    return 'Helvetica', 'Helvetica-Bold'


class _Style:
    """Fonts and paragraph styles of one document."""

    def __init__(self):
        chinese = get_language() == 'zh'
        self.regular, self.bold = _load_fonts(chinese)
        self.text = ParagraphStyle('text', fontName=self.regular, fontSize=9.5, leading=13.5, textColor=_INK,
                                   wordWrap='CJK' if chinese else None)
        self.muted = ParagraphStyle('muted', self.text, textColor=_MUTED)
        self.strong = ParagraphStyle('strong', self.text, fontName=self.bold)
        self.heading = ParagraphStyle('heading', self.strong, fontSize=13.5, leading=18, spaceAfter=7)
        self.verdict = ParagraphStyle('verdict', self.strong, fontSize=22, leading=27, textColor=_WHITE)

    def fit(self, text: str, font: str, size: float, width: float) -> float:
        """Largest font size up to size at which text fits width."""
        needed = pdfmetrics.stringWidth(text, font, size)
        return size if needed <= width else size * width / needed


def _icon(canvas, severity: str, x: float, y: float, size: float, color, cut) -> None:
    """Status mark with its lower left corner at x, y. The shape differs, not only the color."""
    canvas.saveState()
    canvas.translate(x, y)
    canvas.scale(size / 20, size / 20)
    canvas.setFillColor(color)
    canvas.setStrokeColor(cut)
    canvas.setLineWidth(2.2)
    canvas.setLineCap(1)
    if severity in (OK, INFO):
        canvas.circle(10, 10, 9, stroke=0, fill=1)
        lines = [(5.8, 9.6, 8.6, 6.8), (8.6, 6.8, 14.2, 12.8)] if severity == OK else [(10, 5.6, 10, 11), (10, 14.4, 10, 14.5)]
    else:
        corners = ([(10, 18.4), (18.8, 2.4), (1.2, 2.4)] if severity == WARNING else
                   [(6.3, 19), (13.7, 19), (19, 13.7), (19, 6.3), (13.7, 1), (6.3, 1), (1, 6.3), (1, 13.7)])
        shape = canvas.beginPath()
        shape.moveTo(*corners[0])
        for corner in corners[1:]:
            shape.lineTo(*corner)
        shape.close()
        canvas.drawPath(shape, stroke=0, fill=1)
        lines = ([(10, 12.6, 10, 7.8), (10, 5.2, 10, 5.1)] if severity == WARNING else
                 [(6.9, 6.9, 13.1, 13.1), (13.1, 6.9, 6.9, 13.1)])
    for line in lines:
        canvas.line(*line)
    canvas.restoreState()


class _Icon(Flowable):
    def __init__(self, severity: str, size: float = 10.5):
        super().__init__()
        self.severity, self.width, self.height = severity, size, size

    def draw(self):
        _icon(self.canv, self.severity, 0, -0.5, self.width, _COLORS[self.severity], _WHITE)


class _SpeedScale(Flowable):
    """Both speeds on one logarithmic axis, with the speeds that common uses need."""
    LANE = 19

    def __init__(self, speed: Speed, style: _Style):
        super().__init__()
        self.speed, self.style = speed, style
        self.lanes = [(name, value) for name, value in speed.rows if value is not None]
        self.width, self.height = _WIDTH, 26 + self.LANE * len(self.lanes) + 18

    def draw(self):
        canvas, speed, regular = self.canv, self.speed, self.style.regular
        left = max(pdfmetrics.stringWidth(name, regular, 9) for name, _ in self.lanes) + 14
        length = self.width - left - 4
        top = 18 + self.LANE * len(self.lanes)

        def x(mbps: float) -> float:
            return left + speed.position(mbps) * length

        canvas.setStrokeColor(_RULE)
        canvas.setLineWidth(0.6)
        canvas.line(left, 16, left + length, 16)
        canvas.setFont(regular, 8)
        canvas.setFillColor(_MUTED)
        canvas.drawString(left, 5, '1')
        for power in range(1, round(math.log10(speed.axis_top))):
            canvas.drawCentredString(x(10 ** power), 5, str(10 ** power))
        canvas.drawRightString(left + length, 5, f'{speed.axis_top} Mbps')

        places = [x(mbps) for mbps, _ in SPEED_USES] + [left + length]
        for (mbps, name), place, following in zip(SPEED_USES, places, places[1:]):
            canvas.setFont(regular, self.style.fit(t(name), regular, 8, following - place - 5))
            canvas.drawString(place, top + 14, t(name))
            canvas.setFont(regular, 8)
            canvas.drawString(place, top + 4, str(mbps))
            canvas.setStrokeColor(_MUTED)
            canvas.setLineWidth(0.6)
            canvas.setDash(3, 2)
            canvas.line(place, 16, place, top)
            canvas.setDash()

        for index, (name, value) in enumerate(self.lanes):
            y = top - self.LANE * (index + 0.5)
            canvas.setFont(regular, 9)
            canvas.setFillColor(_INK)
            canvas.drawString(0, y - 3, name)
            canvas.setStrokeColor(_SIGNAL)
            canvas.setLineWidth(1.6)
            canvas.line(left, y, x(value), y)
            canvas.setFillColor(_SIGNAL)
            canvas.setStrokeColor(_WHITE)
            canvas.circle(x(value), y, 5, stroke=1, fill=1)


class _Meter(Flowable):
    def __init__(self, score: int):
        super().__init__()
        self.score, self.width, self.height = score, 9 * cm, 12

    def draw(self):
        self.canv.setFillColor(_TRACK)
        self.canv.roundRect(0, 3, self.width, 7, 3.5, stroke=0, fill=1)
        if self.score:
            self.canv.setFillColor(_COLORS[severity_of_score(self.score)])
            self.canv.roundRect(0, 3, max(7, self.width * self.score / 100), 7, 3.5, stroke=0, fill=1)


def _draw_link(canvas, link: Link, x: float, y: float, length: float) -> None:
    canvas.setStrokeColor(_BAND_COLORS[link.severity])
    canvas.setLineWidth(2)
    canvas.setLineCap(1)
    if link.kind != WIFI:
        canvas.line(x, y, x + length, y)
        return
    height, waves = 2 + 9 * link.strength, 10
    shape = canvas.beginPath()
    shape.moveTo(x, y)
    for step in range(1, 201):
        shape.lineTo(x + length * step / 200, y + height * math.sin(step / 200 * waves * 2 * math.pi))
    canvas.drawPath(shape, stroke=1, fill=0)


def _verdict(report: Report, style: _Style) -> Tuple[Paragraph, float]:
    verdict = Paragraph(escape(report.verdict), style.verdict)
    return verdict, verdict.wrap(_WIDTH - 32, 5 * cm)[1]


def _band_height(report: Report, style: _Style) -> float:
    return _verdict(report, style)[1] + (6.3 if report.stops else 3.2) * cm


def _draw_band(canvas, report: Report, style: _Style) -> None:
    """Conclusion and the way to the internet, across the top of the first page."""
    right, band = A4[0] - _MARGIN, _band_height(report, style)
    canvas.setFillColor(_BAND)
    canvas.rect(0, A4[1] - band, A4[0], band, stroke=0, fill=1)
    canvas.setFillColor(_BAND_MUTED)
    canvas.setFont(style.regular, 9.5)
    canvas.drawString(_MARGIN, A4[1] - 1.45 * cm, report.title)
    canvas.drawRightString(right, A4[1] - 1.45 * cm, report.created)

    verdict, height = _verdict(report, style)
    top = A4[1] - 2.3 * cm
    _icon(canvas, report.severity, _MARGIN, top - 23, 20, _BAND_COLORS[report.severity], _BAND)
    verdict.drawOn(canvas, _MARGIN + 32, top - height)

    if not report.stops:
        return
    y = A4[1] - band + 2.5 * cm
    places = [_MARGIN + 7, (_MARGIN + right) / 2, right - 7]
    for place, stop, anchor in zip(places, report.stops, ('left', 'middle', 'right')):
        canvas.setStrokeColor(_WHITE)
        canvas.setLineWidth(3)
        canvas.circle(place, y, 6, stroke=1, fill=0)
        for text, font, size, color, drop in ((stop.name, style.bold, 11.5, _WHITE, 25),
                                              (stop.address, style.regular, 9, _BAND_MUTED, 38)):
            canvas.setFillColor(color)
            canvas.setFont(font, size)
            if anchor == 'left':
                canvas.drawString(place - 7, y - drop, text)
            elif anchor == 'middle':
                canvas.drawCentredString(place, y - drop, text)
            else:
                canvas.drawRightString(place + 7, y - drop, text)
    for start, end, link in zip(places, places[1:], report.links):
        _draw_link(canvas, link, start + 15, y, end - start - 30)
        canvas.setFillColor(_WHITE)
        for index, fact in enumerate(link.facts):
            canvas.setFont(style.regular, style.fit(fact, style.regular, 9, (end - start) * 0.55))
            canvas.drawCentredString((start + end) / 2, y - 25 - 12 * index, fact)


def _note(finding: Finding, style: _Style) -> PdfTable:
    body = [Paragraph(escape(finding.title), style.strong)]
    if finding.detail:
        body.append(Paragraph(escape(finding.detail).replace('\n', '<br/>'), style.muted))
    if finding.fix:
        body.append(Paragraph(escape(t('Fix: ') + finding.fix), style.text))
    # One table row never splits across pages.
    return PdfTable([[_Icon(finding.severity), body]], colWidths=[18, _WIDTH - 18], style=TableStyle([
        ('VALIGN', (0, 0), (-1, -1), 'TOP'), ('LEFTPADDING', (0, 0), (-1, -1), 0),
        ('RIGHTPADDING', (0, 0), (-1, -1), 0), ('TOPPADDING', (0, 0), (0, 0), 2),
        ('TOPPADDING', (1, 0), (1, 0), 0), ('BOTTOMPADDING', (0, 0), (-1, -1), 8)]))


def _figures(speed: Speed, style: _Style) -> PdfTable:
    values = [(name, value, 'Mbps', 21) for name, value in speed.rows]
    values += [(t('Idle latency'), speed.idle_ms, 'ms', 13), (t('Latency under load'), speed.loaded_ms, 'ms', 13)]

    def shown(value: Optional[float], unit: str, size: int) -> Paragraph:
        text = (f'{value:g} <font name="{style.regular}" size="9.5" color="#55657d">{unit}</font>' if value is not None
                else f'<font name="{style.regular}" size="9.5" color="#55657d">{escape(t("unknown"))}</font>')
        return Paragraph(text, ParagraphStyle('figure', style.strong, fontSize=size, leading=26))

    return PdfTable(
        [[Paragraph(escape(name), style.muted) for name, *_ in values],
         [shown(value, unit, size) for _, value, unit, size in values]],
        colWidths=[_WIDTH / 4] * 4, style=TableStyle([
            ('LEFTPADDING', (0, 0), (-1, -1), 0), ('VALIGN', (0, 0), (-1, -1), 'BOTTOM'),
            ('TOPPADDING', (0, 0), (-1, -1), 0), ('BOTTOMPADDING', (0, 0), (-1, 0), 0)]))


def _table(table: Table, style: _Style) -> PdfTable:
    rows = [[Paragraph(escape(str(cell)), style.muted if not table.headers and index == 0 else style.text)
             for index, cell in enumerate(row)] for row in table.rows]
    if table.headers:
        rows.insert(0, [Paragraph(escape(h), style.muted) for h in table.headers])
    return PdfTable(rows, colWidths=[_WIDTH / len(rows[0])] * len(rows[0]), repeatRows=1 if table.headers else 0,
                    style=TableStyle([
                        ('LINEBELOW', (0, 0), (-1, -2), 0.5, _RULE), ('VALIGN', (0, 0), (-1, -1), 'TOP'),
                        ('LEFTPADDING', (0, 0), (-1, -1), 0), ('TOPPADDING', (0, 0), (-1, -1), 4),
                        ('BOTTOMPADDING', (0, 0), (-1, -1), 5)]))


def _story(report: Report, style: _Style) -> List[Flowable]:
    story: List[Flowable] = [Spacer(1, _band_height(report, style) - _MARGIN + 0.7 * cm)]

    def section(title: str, *body: Flowable) -> None:
        story.append(CondPageBreak(3 * cm))
        # The heading stays with the first item, the rest may continue on the next page.
        story.append(KeepTogether([Paragraph(escape(title), style.heading), body[0]]))
        story.extend(body[1:])
        story.append(Spacer(1, 0.55 * cm))

    note = Paragraph(escape(report.speed_note), style.muted)
    if report.speed:
        section(t('Speed'), _figures(report.speed, style), Spacer(1, 6), _SpeedScale(report.speed, style), note)
    else:
        section(t('Speed'), note)
    if report.problems:
        section(t('Needs attention'), *(_note(f, style) for f in report.problems))
    if report.notices:
        section(t('Good to know'), *(_note(f, style) for f in report.notices))
    if report.score is not None:
        score = ParagraphStyle('score', style.strong, fontSize=21, leading=26)
        section(t('Security score'), Paragraph(
            f'{report.score} <font name="{style.regular}" size="11" color="#55657d">/ 100</font>', score),
            _Meter(report.score))
    if report.healthy:
        section(t('Working well'), *(_note(f, style) for f in report.healthy))
    for table in report.tables:
        section(table.title, _table(table, style))
    return story


def render(report: Report, path: str) -> None:
    style = _Style()

    def every_page(canvas, document):
        canvas.setFont(style.regular, 8.5)
        canvas.setFillColor(_MUTED)
        canvas.drawString(_MARGIN, 1 * cm, f'Wif-G {VERSION}')
        canvas.drawRightString(A4[0] - _MARGIN, 1 * cm, str(document.page))

    def first_page(canvas, document):
        _draw_band(canvas, report, style)
        every_page(canvas, document)

    SimpleDocTemplate(
        path, pagesize=A4, leftMargin=_MARGIN - 6, rightMargin=_MARGIN - 6, topMargin=_MARGIN, bottomMargin=_MARGIN,
        title=report.title, author='Wif-G', lang=get_language(),
    ).build(_story(report, style), onFirstPage=first_page, onLaterPages=every_page)
