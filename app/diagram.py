"""Схема стенда в SVG для веб-панели: ряды по ролям (ядро, распределение, доступ), линки, путь пакета, отказы."""
from html import escape

ROW = {"core": 0, "firewall": 0, "distribution": 1, "access": 2}
FILL = {"core": "#dbe7f6", "firewall": "#fbe4e2", "distribution": "#e3f1ec", "access": "#f3eee0"}
W, NODE_W, NODE_H, ROW_H = 860, 126, 46, 112


def layout(devices, links):
    """Координаты центров устройств. Внутри ряда устройства упорядочены по среднему положению соседей
    в ряду выше - так меньше пересечений линков. Устройства без линков - в нижнем ряду."""
    linked = {x for link in links for x in (link.a, link.b)}
    rows = {}
    for d in devices.values():
        rows.setdefault(ROW.get(d.role, 2) if d.code in linked else 3, []).append(d.code)
    pos = {}
    for r in sorted(rows):
        def weight(code):
            xs = [pos[n][0] for link in links for n in (link.a, link.b)
                  if code in (link.a, link.b) and n != code and n in pos]
            return (sum(xs) / len(xs) if xs else 0, code)
        if r == 0:
            # ядро - по центру над распределением, межсетевые экраны - справа от него
            cores = sorted(c for c in rows[r] if devices[c].role == "core")
            others = sorted(c for c in rows[r] if devices[c].role != "core")
            for i, code in enumerate(cores):
                pos[code] = (round(W / 2 + (i - (len(cores) - 1) / 2) * (NODE_W + 60)), 40)
            for i, code in enumerate(others):
                pos[code] = (round(W - NODE_W / 2 - 30 - i * (NODE_W + 30)), 40)
            continue
        codes = sorted(rows[r], key=weight if r in (1, 2) else (lambda c: c))
        for i, code in enumerate(codes):
            pos[code] = (round(W * (i + 1) / (len(codes) + 1)), 40 + r * ROW_H)
    return pos


def topology_svg(devices, links, path=(), down=()):
    """devices - словарь код -> Device; links - список Link; path - путь пакета; down - отказы (как в сценарии)."""
    pos = layout(devices, links)
    down_links = {frozenset(x) for x in down if not isinstance(x, str)}
    down_devices = {x for x in down if isinstance(x, str)}
    on_path = {frozenset(p) for p in zip(path, path[1:])}
    height = max([y for _, y in pos.values()] + [40]) + 40
    out = [f'<svg viewBox="0 0 {W} {height}" class="topo" xmlns="http://www.w3.org/2000/svg" role="img">']
    for link in links:
        if link.a not in pos or link.b not in pos:
            continue
        (x1, y1), (x2, y2) = pos[link.a], pos[link.b]
        cls = "path" if link.key in on_path else ("down" if link.key in down_links or not link.enabled else "up")
        out.append(f'<line x1="{x1}" y1="{y1}" x2="{x2}" y2="{y2}" class="ln {cls}"><title>{escape(link.title)} '
                   f'({escape(link.a_port)} – {escape(link.b_port)})</title></line>')
        if cls == "down":
            mx, my = (x1 + x2) / 2, (y1 + y2) / 2
            label = "отказ" if link.key in down_links else "откл."
            out.append(f'<text x="{mx:.0f}" y="{my - 6:.0f}" class="lbl-down">{label}</text>')
    if any(y == 40 + 3 * ROW_H for _, y in pos.values()):
        out.append(f'<text x="12" y="{40 + 3 * ROW_H - 30}" class="lbl-row">не подключены к стенду:</text>')
    for code, (x, y) in pos.items():
        d = devices[code]
        cls = "node" + (" on" if code in path else "") + (" off" if code in down_devices else "")
        out.append(f'<g class="{cls}"><title>{escape(d.name)}</title>'
                   f'<rect x="{x - NODE_W // 2}" y="{y - NODE_H // 2}" width="{NODE_W}" height="{NODE_H}" rx="8" '
                   f'fill="{FILL.get(d.role, "#eee")}"/>'
                   f'<text x="{x}" y="{y - 3}" class="code">{escape(code)}</text>'
                   f'<text x="{x}" y="{y + 13}" class="sub">{escape(d.model or d.role)}</text>')
        if d.acl_name:
            out.append(f'<text x="{x + NODE_W // 2 - 4}" y="{y - NODE_H // 2 + 12}" class="acl">ACL</text>')
        out.append("</g>")
    out.append("</svg>")
    return "".join(out)
