"""
名字级分析：类 / 方法 / 字段的混淆率。

类名可以整体重命名（deobf 干的事），但方法是靠 name_index 引用的，
跨类共享同一个 Utf8 常量，所以只统计不改名——改了很容易 VerifyError。
"""
from __future__ import annotations

import re
import zipfile

from .classfile import ClassFile
from .deobf import is_obfuscated

VOWELS = set('aeiouAEIOU')
SPECIAL = {'<init>', '<clinit>', 'main', 'premain', 'agentmain', 'toString',
           'equals', 'hashCode', 'run', 'call', 'invoke', 'initialize'}

IDENT = re.compile(r'^[A-Za-z0-9_$]{1,24}$')


def looks_obfuscated(name: str) -> bool:
    if name in SPECIAL or not IDENT.match(name):
        return False
    if len(name) <= 3:
        return True
    if not any(c in VOWELS for c in name):
        return True
    digits = sum(c.isdigit() for c in name)
    if digits >= 2 and digits * 3 >= len(name):
        return True
    # 大小写无规律跳变：lIl01II1lo / I0oIOI1OOOoll1
    flips = sum(1 for a, b in zip(name, name[1:])
                if a.isalpha() and b.isalpha() and a.isupper() != b.isupper())
    return flips >= 2 and digits >= 1


def analyze_names(jar_path: str) -> dict:
    stats = {'classes': 0, 'methods': 0, 'obf_methods': 0,
             'fields': 0, 'obf_fields': 0, 'worst': []}
    with zipfile.ZipFile(jar_path) as z:
        for n in z.namelist():
            if not n.endswith('.class'):
                continue
            try:
                cf = ClassFile.parse(z.read(n))
            except Exception:
                continue
            stats['classes'] += 1
            methods = cf.methods()
            fields = cf.fields()
            obf_m = sum(1 for m in methods if looks_obfuscated(m['name']))
            obf_f = sum(1 for f in fields if looks_obfuscated(f['name']))
            stats['methods'] += len(methods)
            stats['obf_methods'] += obf_m
            stats['fields'] += len(fields)
            stats['obf_fields'] += obf_f
            if methods:
                stats['worst'].append((n[:-6], obf_m, len(methods), is_obfuscated(n[:-6])))
    stats['worst'].sort(key=lambda t: -t[1])
    return stats


def method_rate(stats: dict) -> float:
    return 0.0 if not stats['methods'] else 100.0 * stats['obf_methods'] / stats['methods']


def field_rate(stats: dict) -> float:
    return 0.0 if not stats['fields'] else 100.0 * stats['obf_fields'] / stats['fields']
