"""Отчёт «Единые точки отказа». Стенд по очереди «роняет» каждый рабочий линк и каждое устройство и
смотрит, какие пары устройств теряют связь. Перебор и подсчёт делают функции topology (failure_analysis,
failure_impact, connected_pairs - поиск в ширину, как reachable из заготовки преподавателя); здесь - сборка
отчёта по стенду и его текстовый вид для командной строки и файла.

Элемент, после отказа которого хотя бы одна пара теряет связь, - единая точка отказа. Дополнительно
перебираются парные отказы: два элемента, каждый из которых по отдельности связь не рвёт, а вместе - рвёт
(резерв есть, но только один).
"""
import textwrap
from itertools import combinations

from . import topology

KIND_RU = {"link": "линк", "device": "устройство"}


def build(stand):
    """Отчёт по текущему состоянию стенда. Отключённые линки уже считаются отказавшими и в перебор
    не входят; устройства без линков не входят в топологию и перечисляются отдельно.
    В итоге (spof) единые точки отказа упорядочены по числу потерянных пар - сначала самые опасные."""
    links = stand.up_links()
    devices = sorted({c for x in stand.links for c in (x.a, x.b)})
    rows = topology.failure_analysis(links, devices)
    return {"devices": len(devices), "links": len(links), "pairs": len(topology.connected_pairs(links, devices)),
            "checked": len(rows), "rows": rows,
            "spof": sorted((x for x in rows if x["lost"]), key=lambda x: -len(x["lost"])),
            "double": double_failures(links, devices, [x for x in rows if not x["lost"]]),
            "disabled": [x.title for x in stand.links if not x.enabled],
            "isolated": sorted(set(stand.devices) - set(devices))}


def double_failures(links, devices, safe):
    """Парные отказы среди элементов safe - тех, чей одиночный отказ связь не рвёт."""
    result = []
    for x, y in combinations(safe, 2):
        down = x["down"] + y["down"]
        lost = topology.failure_impact(links, devices, down)
        if lost:
            result.append({"what": f"{x['what']} + {y['what']}", "down": down, "lost": lost})
    return result


def pairs_text(lost):
    """Пары через запятую; внутри пары неразрывные пробелы, чтобы при переносе строки пара не разрывалась."""
    return ", ".join(f"{a}\u00a0↔\u00a0{b}" for a, b in lost) or "–"


def render_text(report, width=110):
    """Отчёт для консоли и файла: таблица всех одиночных отказов с потерянными парами, итог, парные отказы."""
    lines = ["Отчёт «Единые точки отказа» – перебор одиночных отказов на текущем состоянии стенда",
             f"Устройств в топологии: {report['devices']}, рабочих линков: {report['links']}, "
             f"связанных пар устройств: {report['pairs']}.",
             "Пар – сколько пар устройств теряют связь; пары с самим отказавшим устройством не считаются."]
    if report["disabled"]:
        lines.append("Уже отключены и считаются отказавшими: " + ", ".join(report["disabled"]) + ".")
    if report["isolated"]:
        lines.append("Не подключены к стенду и в перебор не входят: " + ", ".join(report["isolated"]) + ".")
    rows = report["rows"]
    w = max([len(x["what"]) for x in rows] + [len("Элемент")])
    head = f"  {'Отказ':<11} {'Элемент':<{w}} {'Пар':>4}"
    lines += ["", head + "  Кто теряет связь"]
    for x in rows:
        text = textwrap.wrap(pairs_text(x["lost"]), max(width - len(head) - 2, 30), break_on_hyphens=False)
        lines.append(f"  {KIND_RU[x['kind']]:<11} {x['what']:<{w}} {len(x['lost']):>4}  {text[0]}")
        lines += [" " * (len(head) + 2) + part for part in text[1:]]
    spof = report["spof"]
    lines += ["", f"Итог: проверено одиночных отказов {report['checked']}, единых точек отказа {len(spof)}"
              + ("." if spof else " – любой одиночный отказ стенд переживает.")]
    if spof:
        lines.append(head)
        lines += [f"  {KIND_RU[x['kind']]:<11} {x['what']:<{w}} {len(x['lost']):>4}" for x in spof]
    double = report["double"]
    lines += ["", f"Парные отказы (каждый элемент по отдельности связь не рвёт, вместе – рвут): {len(double)}."]
    if double:
        w2 = max(len(x["what"]) for x in double)
        lines.append(f"  {'Элементы':<{w2}} {'Пар':>4}")
        lines += [f"  {x['what']:<{w2}} {len(x['lost']):>4}" for x in double]
    return "\n".join(lines) + "\n"
