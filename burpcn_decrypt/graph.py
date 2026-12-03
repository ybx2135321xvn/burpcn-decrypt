"""
类依赖图：从 jar 的常量池里抽出「谁引用谁」，用于看清 agent 的注入链。

  Bootstrap → 各类 transformer → TranslationService / javassist
输出 Mermaid 或纯文本树，能直接贴进 Markdown / issue。
"""
from __future__ import annotations

import zipfile
from collections import defaultdict

from .classfile import ClassFile


def build_graph(jar_path: str) -> tuple[dict[str, set[str]], dict[str, str]]:
    """返回 (邻接表, 类名→包名)。只保留 jar 内部边。"""
    classes: dict[str, ClassFile] = {}
    with zipfile.ZipFile(jar_path) as z:
        for n in z.namelist():
            if n.endswith('.class'):
                try:
                    classes[n[:-6]] = ClassFile.parse(z.read(n))
                except Exception:
                    continue

    names = set(classes)
    graph: dict[str, set[str]] = defaultdict(set)
    packages: dict[str, str] = {}
    for name, cf in classes.items():
        packages[name] = name.rsplit('/', 1)[0] if '/' in name else '(default)'
        for _idx, ref in cf.classes():
            if ref in names and ref != name:
                graph[name].add(ref)
    return dict(graph), packages


def entry_points(jar_path: str) -> list[str]:
    """从 manifest 里读 Premain-Class / Main-Class / Agent-Class。"""
    out = []
    with zipfile.ZipFile(jar_path) as z:
        if 'META-INF/MANIFEST.MF' not in z.namelist():
            return out
        man = z.read('META-INF/MANIFEST.MF').decode('utf-8', 'replace')
    for key in ('Premain-Class', 'Agent-Class', 'Main-Class'):
        for line in man.splitlines():
            if line.startswith(key + ':'):
                val = line.split(':', 1)[1].strip().replace('.', '/')
                if val and val not in out:
                    out.append(val)
    return out


def reachable(graph: dict[str, set[str]], start: str, max_depth: int = 3,
              limit: int = 60) -> dict[str, int]:
    """BFS，返回 {类: 深度}。"""
    seen = {start: 0}
    frontier = [start]
    for depth in range(1, max_depth + 1):
        nxt = []
        for node in frontier:
            for ref in sorted(graph.get(node, ())):
                if ref not in seen:
                    seen[ref] = depth
                    nxt.append(ref)
                    if len(seen) >= limit:
                        return seen
        frontier = nxt
        if not frontier:
            break
    return seen


def to_mermaid(graph: dict[str, set[str]], start: str, max_depth: int = 2,
               limit: int = 30) -> str:
    nodes = reachable(graph, start, max_depth, limit)
    ids = {node: 'N%d' % i for i, node in enumerate(nodes)}
    lines = ['```mermaid', 'graph LR']
    for node, nid in ids.items():
        label = node.rsplit('/', 1)[-1]
        lines.append('  %s["%s"]' % (nid, label))
    for node in nodes:
        for ref in sorted(graph.get(node, ())):
            if ref in ids:
                lines.append('  %s --> %s' % (ids[node], ids[ref]))
    lines.append('```')
    return chr(10).join(lines)


def to_text_tree(graph: dict[str, set[str]], start: str, max_depth: int = 3,
                 limit: int = 40) -> str:
    nodes = reachable(graph, start, max_depth, limit)
    children: dict[str, list[str]] = defaultdict(list)
    for node, depth in nodes.items():
        for ref in graph.get(node, ()):
            if ref in nodes and nodes[ref] == depth + 1:
                children[node].append(ref)

    out = [start]

    def walk(node: str, prefix: str, depth: int) -> None:
        if depth >= max_depth:
            return
        kids = sorted(set(children.get(node, ())))
        for i, k in enumerate(kids):
            last = i == len(kids) - 1
            out.append('%s%s %s' % (prefix, '└──' if last else '├──', k))
            walk(k, prefix + ('    ' if last else '│   '), depth + 1)

    walk(start, '', 0)
    return '\n'.join(out)


def fan_out(graph: dict[str, set[str]], top: int = 10) -> list[tuple[str, int]]:
    return sorted(((k, len(v)) for k, v in graph.items()), key=lambda kv: -kv[1])[:top]
