"""Топология стенда как граф: устройства - вершины, линки - рёбра. Функции neighbors и reachable взяты
из заготовки преподавателя (t03_netlab) и дополнены поиском пути и анализом отказов.

Отказы (down) задаются списком: строка - отказ устройства, пара (a, b) - отказ линка между ними.
"""
from collections import deque
from itertools import combinations


def _pair(link):
    return (link.a, link.b) if hasattr(link, "a") else tuple(link)


def split_down(down):
    """Разделяет отказы на линки (множество frozenset пар) и устройства."""
    links, devices = set(), set()
    for item in down or ():
        if isinstance(item, str):
            devices.add(item)
        else:
            links.add(frozenset(item))
    return links, devices


def neighbors(links, down=()):
    """Список смежности по рабочим линкам."""
    down_links, down_devices = split_down(down)
    graph = {}
    for link in links:
        a, b = _pair(link)
        if frozenset((a, b)) in down_links or a in down_devices or b in down_devices:
            continue
        graph.setdefault(a, set()).add(b)
        graph.setdefault(b, set()).add(a)
    return graph


def shortest_path(links, src, dst, down=()):
    """Поиск в ширину: кратчайший путь от src до dst (список устройств) или None.
    Соседи перебираются по алфавиту, поэтому при равных путях результат всегда один и тот же."""
    _, down_devices = split_down(down)
    if src in down_devices or dst in down_devices:
        return None
    if src == dst:
        return [src]
    graph = neighbors(links, down)
    prev = {src: None}
    queue = deque([src])
    while queue:
        cur = queue.popleft()
        for n in sorted(graph.get(cur, ())):
            if n not in prev:
                prev[n] = cur
                if n == dst:
                    path = [dst]
                    while prev[path[-1]] is not None:
                        path.append(prev[path[-1]])
                    return path[::-1]
                queue.append(n)
    return None


def reachable(links, src, dst, down=()):
    """Достижим ли dst из src при отказах down (как в заготовке преподавателя)."""
    return shortest_path(links, src, dst, down) is not None


def connected_pairs(links, devices, down=()):
    """Все пары устройств (по алфавиту), между которыми есть связь."""
    return {(a, b) for a, b in combinations(sorted(devices), 2) if reachable(links, a, b, down)}


def failure_impact(links, devices, down):
    """Пары устройств, которые теряют связь из-за отказа down (по сравнению с исправным стендом).
    Сам отказавший узел в подсчёт не входит: важно, кого он «отрезал»."""
    _, down_devices = split_down(down)
    alive = [d for d in devices if d not in down_devices]
    before = connected_pairs(links, alive)
    after = connected_pairs(links, alive, down)
    return sorted(before - after)


def failure_analysis(links, devices):
    """Перебор одиночных отказов: каждый линк и каждое устройство. Для каждого - потерянные пары.
    Отказ, после которого связь теряется, - единая точка отказа стенда."""
    result = []
    for link in links:
        a, b = _pair(link)
        result.append({"what": f"{a} – {b}", "kind": "link", "down": [[a, b]],
                       "lost": failure_impact(links, devices, [(a, b)])})
    for d in sorted(devices):
        result.append({"what": d, "kind": "device", "down": [d], "lost": failure_impact(links, devices, [d])})
    return result
