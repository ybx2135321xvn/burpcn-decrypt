"""
对 BurpSuiteCN loader 这类 ZKM 混淆的 jar 做「结构性脱壳」：
  - 识别混淆类名（如 o/lIl01II1lo、Zpi）并重命名为 obf/C0001
  - 同步改写常量池里的类名、描述符（Lxxx;）和 jar 内路径
  - 保留可读类（com/burp/loader/**、leon406/**）不动
产物是一个仍然结构合法、能用 javap/反编译工具直接看的 jar。
"""
from __future__ import annotations

import re
import zipfile
from dataclasses import dataclass, field

from .classfile import ClassFile

# 明显是人写的命名，不重命名
KEEP_PATTERNS = [
    re.compile(r'^(com/burp/loader|leon406)/'),
    re.compile(r'^(java|javax|jdk|sun|com/sun|org/w3c|org/xml)/'),
]

OBF_SIMPLE = re.compile(r'^[A-Za-z0-9_$]{1,24}$')
VOWELS = set('aeiouAEIOU')


def _has_vowel(s: str) -> bool:
    return any(c in VOWELS for c in s)


def is_obfuscated(name: str) -> bool:
    """ZKM 类名特征：短包名（o/）、无元音、或数字/大小写交错的无意义标识。"""
    if any(p.search(name) for p in KEEP_PATTERNS):
        return False
    pkg, _, simple = name.rpartition('/')
    if pkg == 'obf':                        # 本工具自己重命名后的结果
        return False
    if not OBF_SIMPLE.match(simple):
        return False
    if len(pkg) == 1:                      # 单字母包名，人不会这么起
        return True
    if simple.startswith('$'):             # 内部类
        return True
    if len(simple) <= 3:                   # Zpi / Zw / IlI —— 人不会这么给类命名
        return True
    if not _has_vowel(simple):             # lIl01II1lo / lO0lo01l0l
        return True
    # 元音极少且夹杂大量数字
    digits = sum(c.isdigit() for c in simple)
    return digits >= 2 and digits * 3 >= len(simple)


@dataclass
class DeobfResult:
    renamed: dict[str, str] = field(default_factory=dict)
    kept: list[str] = field(default_factory=list)
    classes: int = 0
    entries: int = 0

    @property
    def rate(self) -> float:
        total = len(self.renamed) + len(self.kept)
        return 0.0 if total == 0 else 100.0 * len(self.renamed) / total


def build_map(names: list[str]) -> dict[str, str]:
    obf = sorted(n for n in names if is_obfuscated(n))
    return {old: 'obf/C%04d' % (i + 1) for i, old in enumerate(obf)}


def _rewrite_utf8(value: str, mapping: dict[str, str]) -> str:
    if not mapping:
        return value
    if value in mapping:                       # 直接是类名
        return mapping[value]
    # 描述符/签名里的 Lxxx;
    def repl(m: re.Match) -> str:
        inner = m.group(1)
        return 'L' + mapping.get(inner, inner) + ';'

    out = re.sub(r'L([\w/$]+);', repl, value)
    return out


def deobfuscate_jar(src_path: str, dst_path: str) -> DeobfResult:
    import os
    d = os.path.dirname(os.path.abspath(dst_path))
    if d:
        os.makedirs(d, exist_ok=True)
    res = DeobfResult()
    with zipfile.ZipFile(src_path) as zin:
        names = set()
        for info in zin.infolist():
            if info.filename.endswith('.class'):
                cf = ClassFile.parse(zin.read(info.filename))
                names.add(info.filename[:-6])
        mapping = build_map(sorted(names))
        res.classes = len(names)
        res.entries = len(zin.infolist())
        res.renamed = dict(mapping)
        res.kept = sorted(names - set(mapping))

        with zipfile.ZipFile(dst_path, 'w', zipfile.ZIP_DEFLATED) as zout:
            for info in zin.infolist():
                data = zin.read(info.filename)
                if info.filename.endswith('.class'):
                    cf = ClassFile.parse(data)
                    for e in cf.utf8_entries():
                        new = _rewrite_utf8(e.value or '', mapping)
                        if new != e.value:
                            e.value = new
                    out_name = info.filename[:-6]
                    out_name = mapping.get(out_name, out_name) + '.class'
                    zout.writestr(out_name, cf.serialize())
                else:
                    zout.writestr(info, data)
    return res


def verify_jar(path: str) -> list[str]:
    """结构自检：this_class 与文件路径一致、内部引用都能解析。"""
    problems: list[str] = []
    with zipfile.ZipFile(path) as z:
        names = {n[:-6] for n in z.namelist() if n.endswith('.class')}
        for n in z.namelist():
            if not n.endswith('.class'):
                continue
            try:
                cf = ClassFile.parse(z.read(n))
            except Exception as e:
                problems.append('%s: 解析失败 %s' % (n, e))
                continue
            want = n[:-6]
            got = cf.this_class_name()
            if got != want:
                problems.append('%s: this_class=%s 与路径不符' % (n, got))
            for _idx, cname in cf.classes():
                if cname.startswith('[') or cname in names:
                    continue
                head = cname.split('/')[0]
                if head in ('java', 'javax', 'jdk', 'sun', 'com', 'org', 'burp'):
                    continue
                problems.append('%s: 引用未知类 %s' % (n, cname))
    return problems
