"""The report as one self-contained HTML page: no scripts, nothing loaded from the network.

Everything scanned is escaped, because a network name is chosen by a stranger.
"""
import math
from html import escape
from typing import List, Optional

from .findings import CRITICAL, INFO, OK, WARNING, Finding
from .i18n import get_language, t
from .report_content import SPEED_USES, VERSION, WIFI, Link, Report, Speed, Stop, Table, severity_of_score

# A second barrier behind the escaping.
_POLICY = "default-src 'none'; style-src 'unsafe-inline'"

_ICON_SHAPES = {
    OK: '<circle cx="10" cy="10" r="9"/><path d="M5.8 10.4l2.8 2.8 5.6-6"/>',
    INFO: '<circle cx="10" cy="10" r="9"/><path d="M10 9v5.4M10 5.6v.2"/>',
    WARNING: '<path class="body" d="M10 1.6l8.8 16H1.2z"/><path d="M10 7.4v4.8M10 14.8v.2"/>',
    CRITICAL: '<path class="body" d="M6.3 1h7.4L19 6.3v7.4L13.7 19H6.3L1 13.7V6.3z"/>'
              '<path d="M6.9 6.9l6.2 6.2M13.1 6.9l-6.2 6.2"/>',
}

_CSS = """
:root {
  color-scheme: light dark;
  --page: #f8fafd; --ink: #12233d; --muted: #55657d; --rule: #d6dfeb; --track: #e6edf6;
  --signal: #1667d9; --band: #0c3478; --band-ink: #ffffff; --band-muted: #b9cdef;
  --ok: #0b7f3f; --info: #2f6fb7; --warning: #a85c00; --critical: #c22f2f;
  --figures: Bahnschrift, 'DIN Alternate', 'Avenir Next', 'Segoe UI', 'Microsoft YaHei', 'PingFang SC', sans-serif;
  --text: 'Segoe UI Variable Text', 'Segoe UI', system-ui, 'Noto Sans', 'Microsoft YaHei', 'PingFang SC', sans-serif;
}
@media (prefers-color-scheme: dark) {
  :root {
    --page: #101a2b; --ink: #e8eef8; --muted: #a0b0c8; --rule: #2a3a54; --track: #22314a;
    --signal: #6aa8ff; --band: #12397d;
    --ok: #4cc27d; --info: #7fb2ef; --warning: #f0a848; --critical: #ff8078;
  }
}
*, ::before, ::after { box-sizing: border-box; margin: 0; }
body { background: var(--page); color: var(--ink); font: 16px/1.5 var(--text); overflow-wrap: anywhere; }
.wrap { max-width: 1040px; margin: 0 auto; padding: 0 28px; }
svg.icon { width: 1.15em; height: 1.15em; flex: none; stroke: var(--page); stroke-width: 2; fill: none;
  stroke-linecap: round; stroke-linejoin: round; vertical-align: -.2em; }
svg.icon circle, svg.icon .body { stroke: none; fill: currentColor; }
.ok { color: var(--ok); } .info { color: var(--info); }
.warning { color: var(--warning); } .critical { color: var(--critical); }

.hero { background: var(--band); color: var(--band-ink); padding: 26px 0 34px;
  --ok: #7fe0a6; --info: #b9cdef; --warning: #ffc566; --critical: #ffa39c; --page: #0c3478; }
.hero .top { display: flex; justify-content: space-between; gap: 16px; color: var(--band-muted); }
.hero h1 { font: 600 clamp(1.75rem, 4.6vw, 2.75rem)/1.15 var(--figures); margin: 30px 0 34px; max-width: 22em;
  display: flex; gap: .45em; align-items: flex-start; text-wrap: balance; }
.hero h1 svg.icon { width: .95em; height: .95em; margin-top: .1em; }

.path { display: grid; grid-template-columns: auto 1fr auto 1fr auto; align-items: start; }
.stop strong { font: 600 1.15rem/1.3 var(--figures); display: block; }
.stop span { color: var(--band-muted); font-size: .9rem; }
.stop::before { content: ''; display: block; width: 18px; height: 18px; margin: 13px 0 12px; border-radius: 50%;
  border: 4px solid var(--band-ink); }
.stop:last-child { text-align: right; }
.stop:last-child::before { margin-left: auto; }
.link { padding: 0 12px; min-width: 0; }
.link svg.wave { display: block; width: 100%; height: 44px; fill: none; stroke: currentColor; stroke-width: 3; }
.link p { color: var(--band-ink); text-align: center; font-size: .95rem; line-height: 1.4; }
.link.unknown { color: var(--band-muted); }

section { display: grid; grid-template-columns: 200px minmax(0, 1fr); gap: 0 36px; padding: 34px 0;
  border-bottom: 1px solid var(--rule); }
section > h2 { font: 600 1.2rem/1.3 var(--figures); }
section > h2 small { display: block; font: 400 .875rem/1.45 var(--text); color: var(--muted); margin-top: 6px; }

.figures { display: grid; grid-template-columns: repeat(auto-fit, minmax(140px, 1fr)); gap: 18px 24px; }
.figures dt { color: var(--muted); font-size: .92rem; }
.figures dd { font: 600 1.45rem/1.2 var(--figures); white-space: nowrap; }
.figures .main dd { font-size: 2.6rem; }
.figures small { font-size: 1rem; font-weight: 400; color: var(--muted); }
.scale { margin-top: 30px; display: grid; grid-template-columns: max-content minmax(0, 1fr); gap: 0 18px;
  font-size: .875rem; }
.scale .uses, .scale .ticks { grid-column: 2; position: relative; color: var(--muted); }
.scale .uses { height: 3em; }
.scale .uses span { position: absolute; bottom: 6px; width: 16%; line-height: 1.25; }
.scale .ticks { height: 1.8em; border-top: 1px solid var(--rule); }
.scale .ticks span { position: absolute; top: 5px; transform: translateX(-50%); font-variant-numeric: tabular-nums; }
.scale .ticks span:first-child { transform: none; }
.scale .ticks span:last-child { transform: translateX(-100%); white-space: nowrap; }
.lane { position: relative; height: 38px; }
.lane i { position: absolute; top: 0; bottom: 0; border-left: 1.5px dashed var(--muted); opacity: .55; }
.lane b { position: absolute; left: 0; top: 18px; height: 2px; background: var(--signal); }
.lane b::after { content: ''; position: absolute; right: -7px; top: -6px; width: 14px; height: 14px; border-radius: 50%;
  background: var(--signal); box-shadow: 0 0 0 2px var(--page); }
.scale .name { align-self: center; }

.notes { list-style: none; padding: 0; display: grid; gap: 20px; }
.notes li { display: grid; grid-template-columns: auto minmax(0, 1fr); gap: 0 12px; break-inside: avoid; }
.notes svg.icon { margin-top: .2em; }
.notes strong { font-weight: 600; color: var(--ink); }
.notes p { color: var(--muted); white-space: pre-line; max-width: 70ch; }
.notes p.fix { color: var(--ink); margin-top: 4px; }
.notes.compact { grid-template-columns: repeat(auto-fill, minmax(290px, 1fr)); gap: 14px 28px; }
.notes.compact p { font-size: .92rem; }

.score { font: 600 2.6rem/1.1 var(--figures); }
.score small { font-size: 1.1rem; font-weight: 400; color: var(--muted); }
.meter { height: 10px; border-radius: 5px; background: var(--track); margin-top: 12px; max-width: 460px; }
.meter i { display: block; height: 100%; border-radius: 5px; background: currentColor; }

.data { overflow-x: auto; }
table { width: 100%; border-collapse: collapse; font-variant-numeric: tabular-nums; }
th, td { padding: 9px 16px 9px 0; text-align: left; vertical-align: top; border-bottom: 1px solid var(--rule); }
tr:last-child td { border-bottom: 0; }
tr:first-child > * { padding-top: 0; }
th { font-weight: 400; color: var(--muted); }
.facts td:first-child { color: var(--muted); width: 38%; }
section:last-child { border-bottom: 0; }
footer.wrap { color: var(--muted); padding-bottom: 48px; font-size: .9rem; }

@media (max-width: 720px) {
  .wrap { padding: 0 18px; }
  section { grid-template-columns: minmax(0, 1fr); gap: 18px; padding: 28px 0; }
  .path { grid-template-columns: minmax(0, 1fr); }
  .stop, .stop:last-child { display: grid; grid-template-columns: 18px 1fr; gap: 0 14px; align-items: center; text-align: left; }
  .stop::before, .stop:last-child::before { margin: 0; grid-row: 1 / span 2; }
  .stop span { grid-column: 2; }
  .link { border-left: 3px solid currentColor; margin: 8px 0 8px 7.5px; padding: 8px 0 8px 21px; }
  .link svg.wave { display: none; }
  .link p { text-align: left; }
  .figures { grid-template-columns: 1fr 1fr; }
  .figures .main dd { font-size: 2.1rem; }
  .scale { font-size: .78rem; }
}
@media print {
  :root { color-scheme: light; --page: #fff; }
  * { print-color-adjust: exact; -webkit-print-color-adjust: exact; }
  body { font-size: 12px; }
  section { padding: 20px 0; grid-template-columns: 130px minmax(0, 1fr); }
  h2, tr { break-inside: avoid; }
}
"""


def _icon(severity: str) -> str:
    return f'<svg class="icon {severity}" viewBox="0 0 20 20" aria-hidden="true">{_ICON_SHAPES[severity]}</svg>'


def _wave(link: Link) -> str:
    """Radio is drawn as a wave as high as its signal is strong, a cable as a straight line."""
    if link.kind != WIFI:
        points = 'M0 22H240'
    else:
        height = 3 + 15 * link.strength
        points = 'M' + ' '.join(f'{x} {22 - height * math.sin(x * math.pi / 12):.1f}' for x in range(0, 241, 2))
    return (f'<svg class="wave" viewBox="0 0 240 44" preserveAspectRatio="none" aria-hidden="true">'
            f'<path d="{points}" vector-effect="non-scaling-stroke"/></svg>')


def _path(stops: List[Stop], links: List[Link]) -> str:
    parts = []
    for index, stop in enumerate(stops):
        parts.append(f'<div class="stop"><strong>{escape(stop.name)}</strong><span>{escape(stop.address)}</span></div>')
        if index < len(links):
            link = links[index]
            facts = '<br>'.join(escape(fact) for fact in link.facts)
            parts.append(f'<div class="link {link.severity or "unknown"}">{_wave(link)}<p>{facts}</p></div>')
    return f'<div class="path">{"".join(parts)}</div>' if parts else ''


def _section(title: str, body: str, note: str = '') -> str:
    small = f'<small>{escape(note)}</small>' if note else ''
    return f'<section><h2>{escape(title)}{small}</h2><div>{body}</div></section>'


def _figure(label: str, value: Optional[float], unit: str, css: str = '') -> str:
    shown = f'{value:g}<small> {unit}</small>' if value is not None else f'<small>{escape(t("unknown"))}</small>'
    return f'<div class="{css}"><dt>{escape(label)}</dt><dd>{shown}</dd></div>'


def _speed(speed: Speed) -> str:
    figures = [_figure(name, value, 'Mbps', 'main') for name, value in speed.rows]
    figures += [_figure(t('Idle latency'), speed.idle_ms, 'ms'),
                _figure(t('Latency under load'), speed.loaded_ms, 'ms')]

    uses = [(speed.position(mbps) * 100, mbps, t(name)) for mbps, name in SPEED_USES]
    marks = ''.join(f'<i style="left:{x:.1f}%"></i>' for x, _, _ in uses)
    lanes = ''.join(
        f'<span class="name">{escape(name)}</span><div class="lane" title="{escape(name)}: {value:g} Mbps">{marks}'
        f'<b style="width:{speed.position(value) * 100:.1f}%"></b></div>'
        for name, value in speed.rows if value is not None)
    labels = ''.join(f'<span style="left:{x:.1f}%">{escape(name)}<br>{mbps}</span>' for x, mbps, name in uses)
    powers = [10 ** n for n in range(round(math.log10(speed.axis_top)) + 1)]
    ticks = ''.join(f'<span style="left:{speed.position(p) * 100:.1f}%">{p}{" Mbps" if p == powers[-1] else ""}</span>'
                    for p in powers)
    return (f'<dl class="figures">{"".join(figures)}</dl>'
            f'<div class="scale"><div class="uses">{labels}</div>{lanes}<div class="ticks">{ticks}</div></div>')


def _notes(findings: List[Finding], compact: bool = False) -> str:
    items = []
    for finding in findings:
        detail = f'<p>{escape(finding.detail)}</p>' if finding.detail else ''
        fix = f'<p class="fix">{escape(t("Fix: "))}{escape(finding.fix)}</p>' if finding.fix else ''
        items.append(f'<li>{_icon(finding.severity)}<div><strong>{escape(finding.title)}</strong>{detail}{fix}</div></li>')
    return f'<ul class="notes{" compact" if compact else ""}">{"".join(items)}</ul>'


def _score(score: int) -> str:
    return (f'<p class="score">{score} <small>/ 100</small></p>'
            f'<div class="meter {severity_of_score(score)}"><i style="width:{score}%"></i></div>')


def _table(table: Table) -> str:
    head = '<tr>' + ''.join(f'<th scope="col">{escape(h)}</th>' for h in table.headers) + '</tr>' if table.headers else ''
    rows = ''.join('<tr>' + ''.join(f'<td>{escape(str(cell))}</td>' for cell in row) + '</tr>' for row in table.rows)
    return f'<div class="data"><table class="{"" if table.headers else "facts"}">{head}{rows}</table></div>'


def render(report: Report) -> str:
    title = escape(report.title)
    sections = [_section(t('Speed'), _speed(report.speed), report.speed_note) if report.speed
                else _section(t('Speed'), f'<p>{escape(report.speed_note)}</p>')]
    if report.problems:
        sections.append(_section(t('Needs attention'), _notes(report.problems)))
    if report.notices:
        sections.append(_section(t('Good to know'), _notes(report.notices)))
    if report.score is not None:
        sections.append(_section(t('Security score'), _score(report.score)))
    if report.healthy:
        sections.append(_section(t('Working well'), _notes(report.healthy, compact=True)))
    sections += [_section(table.title, _table(table)) for table in report.tables]
    return f"""<!DOCTYPE html>
<html lang="{get_language()}">
<head>
<meta charset="UTF-8">
<meta http-equiv="Content-Security-Policy" content="{_POLICY}">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>{title}</title>
<style>{_CSS}</style>
</head>
<body>
<header class="hero"><div class="wrap">
<div class="top"><span>{title}</span><time>{report.created}</time></div>
<h1>{_icon(report.severity)}<span>{escape(report.verdict)}</span></h1>
{_path(report.stops, report.links)}
</div></header>
<main class="wrap">
{"".join(sections)}
</main>
<footer class="wrap">Wif-G {VERSION}</footer>
</body>
</html>
"""
