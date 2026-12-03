"""
把分析结果写成 Markdown 报告：这个 jar 到底做了什么、哪些是混淆壳、汉化词典有多少条。
"""
from __future__ import annotations

import re
import zipfile
from collections import Counter

from .classfile import ClassFile
from .deobf import is_obfuscated
from .names import analyze_names, field_rate, method_rate
from .strings import analyze_strings, verdict as str_verdict

FEATURES = {
    'javaagent 入口': [b'Premain-Class', b'premain', b'Instrumentation'],
    '类转换器': [b'ClassFileTransformer', b'transform'],
    'javassist 字节码改写': [b'javassist', b'CtClass'],
    'Swing 界面改写': [b'javax/swing', b'getText', b'JLabel'],
    '授权/Keygen': [b'keygen', b'Bypass', b'license', b'serial'],
    '外部资源加载': [b'getResourceAsStream', b'zh_CN.properties'],
}


def analyze(jar_path: str) -> dict:
    info = {'entries': 0, 'classes': 0, 'obf': 0, 'packages': Counter(),
            'strings': 0, 'largest_strings': [], 'features': {}, 'manifest': ''}
    feature_hits = Counter()
    strings: list[bytes] = []

    with zipfile.ZipFile(jar_path) as z:
        info['entries'] = len(z.infolist())
        for n in z.namelist():
            data = z.read(n)
            if n == 'META-INF/MANIFEST.MF':
                info['manifest'] = data.decode('utf-8', 'replace')
            if not n.endswith('.class'):
                continue
            info['classes'] += 1
            pkg = n.rsplit('/', 1)[0] if '/' in n else '(default)'
            info['packages'][pkg.split('/')[0]] += 1
            if is_obfuscated(n[:-6]):
                info['obf'] += 1
            try:
                cf = ClassFile.parse(data)
            except Exception:
                continue
            for e in cf.utf8_entries():
                s = (e.value or '').encode('utf-8')
                strings.append(s)
                for name, pats in FEATURES.items():
                    if any(p in s for p in pats):
                        feature_hits[name] += 1

    info['names'] = analyze_names(jar_path)
    info['strcheck'] = analyze_strings(jar_path)
    info['strings'] = len(strings)
    info['features'] = dict(feature_hits)
    uniq = sorted({s for s in strings if 20 <= len(s) <= 200}, key=len, reverse=True)
    info['largest_strings'] = [s.decode('utf-8', 'replace') for s in uniq[:10]]
    return info


def to_markdown(jar_path: str, info: dict, dict_rows: int | None = None) -> str:
    lines = []
    lines.append('# 分析报告：`%s`\n' % jar_path.replace('\\', '/').split('/')[-1])
    lines.append('## 概览\n')
    lines.append('| 指标 | 值 |')
    lines.append('|---|---|')
    lines.append('| jar 条目数 | %d |' % info['entries'])
    lines.append('| class 数量 | %d |' % info['classes'])
    lines.append('| 混淆类占比 | %.1f%% |' % (0 if not info['classes'] else 100.0 * info['obf'] / info['classes']))
    lines.append('| 常量池字符串数 | %d |' % info['strings'])
    if dict_rows is not None:
        lines.append('| 汉化词条 | %d |' % dict_rows)
    nm = info.get('names')
    if nm:
        lines.append('| 方法混淆率 | %.1f%%（%d/%d） |'
                     % (method_rate(nm), nm['obf_methods'], nm['methods']))
        lines.append('| 字段混淆率 | %.1f%%（%d/%d） |'
                     % (field_rate(nm), nm['obf_fields'], nm['fields']))
    sc = info.get('strcheck')
    if sc:
        lines.append('| 字符串加密 | %s |' % str_verdict(sc))
    lines.append('')

    man = info['manifest']
    m = re.search(r'Premain-Class:\s*(\S+)', man)
    if m:
        lines.append('## 注入入口\n')
        lines.append('- `Premain-Class: %s`（作为 `-javaagent` 加载）' % m.group(1))
        m2 = re.search(r'Main-Class:\s*(\S+)', man)
        if m2:
            lines.append('- `Main-Class: %s`（可双击/单独运行，通常是授权对话框）' % m2.group(1))
        lines.append('')

    lines.append('## 顶层包分布\n')
    lines.append('| 包 | 类数 |')
    lines.append('|---|---|')
    for pkg, cnt in info['packages'].most_common(10):
        lines.append('| `%s` | %d |' % (pkg, cnt))
    lines.append('')

    lines.append('## 特征命中（按字符串内容判断）\n')
    lines.append('| 特征 | 命中次数 |')
    lines.append('|---|---|')
    for k, v in sorted(info['features'].items(), key=lambda kv: -kv[1]):
        lines.append('| %s | %d |' % (k, v))
    lines.append('')

    if info['largest_strings']:
        lines.append('## 最长的字符串常量（前 10）\n')
        for s in info['largest_strings']:
            lines.append('- `%s`' % s.replace('\n', '\\n')[:160])
        lines.append('')
    return '\n'.join(lines)
