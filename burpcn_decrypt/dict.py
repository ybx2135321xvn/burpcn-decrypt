"""
zh_CN.properties 的读写：BurpSuiteCN 的汉化词典就明文躺在这个文件里，
格式是「English::::中文」，一行一条。
"""
from __future__ import annotations

import json
import zipfile

DICT_NAME = 'zh_CN.properties'


def load_pairs(jar_path: str) -> list[tuple[str, str]]:
    with zipfile.ZipFile(jar_path) as z:
        raw = z.read(DICT_NAME).decode('utf-8', 'replace')
    out = []
    for line in raw.splitlines():
        if not line.strip() or line.lstrip().startswith('#'):
            continue
        if '::::' not in line:
            continue
        k, v = line.split('::::', 1)
        out.append((k, v))
    return out


def dump_json(jar_path: str, out_path: str) -> int:
    pairs = load_pairs(jar_path)
    with open(out_path, 'w', encoding='utf-8', newline='\n') as fh:
        json.dump(dict(pairs), fh, ensure_ascii=False, indent=2)
    return len(pairs)


def dump_tsv(jar_path: str, out_path: str) -> int:
    pairs = load_pairs(jar_path)
    with open(out_path, 'w', encoding='utf-8', newline='\n') as fh:
        fh.write('#English\tChinese\n')
        for k, v in pairs:
            fh.write('%s\t%s\n' % (k.replace('\t', ' '), v.replace('\t', ' ')))
    return len(pairs)


def load_overrides(path: str) -> list[tuple[str, str]]:
    out = []
    with open(path, encoding='utf-8') as fh:
        for line in fh:
            line = line.rstrip('\r\n')
            if not line.strip() or line.lstrip().startswith('#'):
                continue
            if '::::' not in line:
                continue
            k, v = line.split('::::', 1)
            out.append((k, v))
    return out


def patch_jar(src_jar: str, overrides_path: str, dst_jar: str) -> tuple[int, int]:
    """把 overrides 合并进词典并重新打包 jar（其它条目原样保留）。"""
    pairs = load_pairs(src_jar)
    order, table = [], {}
    for k, v in pairs:
        if k not in table:
            order.append(k)
        table[k] = v
    added = 0
    for k, v in load_overrides(overrides_path):
        if k not in table:
            order.append(k)
            added += 1
        table[k] = v
    body = '\n'.join('%s::::%s' % (k, table[k]) for k in order if table.get(k, '').strip()) + '\n'

    with zipfile.ZipFile(src_jar) as zin, zipfile.ZipFile(dst_jar, 'w', zipfile.ZIP_DEFLATED) as zout:
        for info in zin.infolist():
            if info.filename == DICT_NAME:
                zout.writestr(DICT_NAME, body.encode('utf-8'))
            else:
                zout.writestr(info, zin.read(info.filename))
    return len(order), added
