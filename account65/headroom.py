"""Write the SVG used by the integration notes, using the three layouts closest to the limit."""
import csv
from pathlib import Path

here = Path(__file__).resolve().parent
with (here / 'logs/matrix.csv').open() as source:
    data = list(csv.DictReader(source))

print("""<svg xmlns="http://www.w3.org/2000/svg" width="960" height="336" viewBox="0 0 960 336" role="img" aria-labelledby="title description">
<title id="title">Which operations fit at k = 21?</title>
<desc id="description">Row margins before the Rust polarity change. Left of zero exceeds the usable capacity. Right of zero fits.</desc>
<rect width="960" height="336" fill="#fafbfc" rx="8"/>
<g font-family="system-ui, sans-serif" fill="#15293f">
<text x="26" y="39" font-size="24" font-weight="650">Rows left at k = 21</text>
<text x="26" y="68" font-size="16">2,097,152 positions, seven reserved. All three layouts use the original Boolean backend.</text>
<g font-size="14" font-weight="600">
<text x="577" y="105" text-anchor="end" fill="#9e4118">OVER CAPACITY</text>
<text x="632" y="105" fill="#036758">FITS</text>
<text x="605" y="105" text-anchor="middle">0</text>
</g>""")
for y, label, relation, arm in [(140,'Rotate, original decoder','rotate','base'),
                                (194,'Rotate, byte decoder','rotate','bytes'),
                                (248,'Append, byte decoder','append','bytes')]:
    row, = [r for r in data if (r['relation'],r['arm'],r['polarity'],r['trial_k'])==(relation,arm,'0','21')]
    free = (1 << 21) - int(row['unusable']) - max(int(row['assigned']), int(row['lookup']))
    assert free == int(row['headroom']) and -6400 <= free <= 5350
    end = 605 + 0.045*free
    color = "#036758" if free >= 0 else "#9e4118"
    x = end - 12 if free >= 0 else 593
    anchor = 'end'
    ink = '#ffffff'
    n = f'{free:+,}'.replace('-', '−')
    print(f'<text x="26" y="{y+6}" font-size="18">{label}</text>')
    print(f'<rect x="{min(end,605):.2f}" y="{y-17}" width="{abs(605-end):.2f}" height="34" fill="{color}"/>')
    if 0 <= free and end-605 < 90:
        x, ink, anchor = end+12, color, 'start'
    if free < 0 and 605-end < 90:
        x, ink = end-12, color
    print(f'<text x="{x:.2f}" y="{y+6}" text-anchor="{anchor}" font-size="17" font-weight="600" fill="{ink}">{n}</text>')
print("""<path d="M605 113V273" stroke="#233f54" stroke-width="2"/>
<text x="26" y="310" font-size="16">The decoder alone fits the rotation. The inbox needs another change to stay in the same domain.</text>
</g>
</svg>""")
