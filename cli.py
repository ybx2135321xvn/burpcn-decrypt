#!/usr/bin/env python3
"""
burpcn-decrypt —— BurpSuiteCN loader 脱壳 / 汉化词典提取工具

  python cli.py analyze  loader.jar                 # 结构 + 特征分析，打印摘要
  python cli.py report   loader.jar -o report.md    # 生成 Markdown 报告
  python cli.py deobf    loader.jar -o deobf.jar    # 类名重命名脱壳
  python cli.py dict     loader.jar -o dict.json    # 导出汉化词典
  python cli.py patch    loader.jar overrides.txt -o patched.jar
"""
from __future__ import annotations

import argparse
import json
import os
import sys

sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from burpcn_decrypt import dict as dictmod
from burpcn_decrypt.deobf import deobfuscate_jar
from burpcn_decrypt import graph as graphmod
from burpcn_decrypt import names as namesmod
from burpcn_decrypt import strings as stringsmod
from burpcn_decrypt.report import analyze, to_markdown


def cmd_analyze(args) -> int:
    info = analyze(args.jar)
    try:
        rows = len(dictmod.load_pairs(args.jar))
    except KeyError:
        rows = None
    print('jar      :', args.jar)
    print('entries  :', info['entries'])
    print('classes  :', info['classes'], '（混淆 %d，%.1f%%）'
          % (info['obf'], 0 if not info['classes'] else 100.0 * info['obf'] / info['classes']))
    print('strings  :', info['strings'])
    if rows is not None:
        print('dict     : %d 条汉化词条' % rows)
    print('packages :', ', '.join('%s(%d)' % kv for kv in info['packages'].most_common(6)))
    print('features :', ', '.join('%s=%d' % kv for kv in sorted(info['features'].items(), key=lambda x: -x[1])))
    if args.json:
        with open(args.json, 'w', encoding='utf-8', newline='\n') as fh:
            json.dump(info, fh, ensure_ascii=False, indent=2, default=str)
        print('json     ->', args.json)
    return 0


def cmd_report(args) -> int:
    info = analyze(args.jar)
    try:
        rows = len(dictmod.load_pairs(args.jar))
    except KeyError:
        rows = None
    md = to_markdown(args.jar, info, rows)
    with open(args.out, 'w', encoding='utf-8', newline='\n') as fh:
        fh.write(md)
    print('报告已写入', args.out, '（%d 字节）' % len(md.encode('utf-8')))
    return 0


def cmd_deobf(args) -> int:
    res = deobfuscate_jar(args.jar, args.out)
    print('脱壳完成 ->', args.out)
    print('  类总数 %d：重命名 %d，保留 %d（%.1f%% 被改名）'
          % (res.classes, len(res.renamed), len(res.kept), res.rate))
    for old, new in list(res.renamed.items())[:8]:
        print('   %-28s -> %s' % (old, new))
    if len(res.renamed) > 8:
        print('   ...（共 %d 条）' % len(res.renamed))
    if args.map:
        with open(args.map, 'w', encoding='utf-8', newline='\n') as fh:
            json.dump(res.renamed, fh, ensure_ascii=False, indent=2)
        print('  映射表 ->', args.map)
    return 0


def cmd_dict(args) -> int:
    if args.format == 'json':
        n = dictmod.dump_json(args.jar, args.out)
    else:
        n = dictmod.dump_tsv(args.jar, args.out)
    print('导出 %d 条词条 -> %s' % (n, args.out))
    return 0


def cmd_patch(args) -> int:
    total, added = dictmod.patch_jar(args.jar, args.overrides, args.out)
    print('合并完成：总计 %d 条，新增 %d 条 -> %s' % (total, added, args.out))
    return 0


def cmd_graph(args) -> int:
    adj, _packages = graphmod.build_graph(args.jar)
    entries = graphmod.entry_points(args.jar)
    start = args.entry or (entries[0] if entries else None)
    if not start or start not in adj:
        print('找不到入口类，可手动用 --entry 指定；候选：', ', '.join(sorted(adj)[:5]))
        return 1
    print('入口类：', start, '（manifest 里声明的：%s）' % (', '.join(entries) or '无'))
    print()
    if args.format == 'mermaid':
        print(graphmod.to_mermaid(adj, start, args.depth, args.limit))
    else:
        print(graphmod.to_text_tree(adj, start, args.depth, args.limit))
    print()
    print('出度最高的类（改动风险最大的位置）：')
    for name, n in graphmod.fan_out(adj, 8):
        print('  %-34s 引用 %d 个类' % (name, n))
    return 0


def cmd_names(args) -> int:
    st = namesmod.analyze_names(args.jar)
    print('类        :', st['classes'])
    print('方法      : %d 个，其中混淆 %d 个（%.1f%%）'
          % (st['methods'], st['obf_methods'], namesmod.method_rate(st)))
    print('字段      : %d 个，其中混淆 %d 个（%.1f%%）'
          % (st['fields'], st['obf_fields'], namesmod.field_rate(st)))
    print()
    print('方法名最乱的类：')
    for name, obf, total, is_obf in st['worst'][: args.top]:
        print('  %-34s %d/%d 个方法名被混淆%s' % (name, obf, total, '（整类混淆）' if is_obf else ''))
    return 0


def cmd_strings(args) -> int:
    data = stringsmod.analyze_strings(args.jar)
    print('字符串常量:', data['string_consts'])
    print('判定      :', stringsmod.verdict(data))
    if data['encrypted']:
        print()
        print('命中加密特征的类：')
        for n in data['encrypted'][:20]:
            print('  ', n)
    if data['suspect']:
        print()
        print('只命中单特征（可疑）：')
        for n in data['suspect'][:10]:
            print('  ', n)
    return 0


def main(argv=None) -> int:
    p = argparse.ArgumentParser(prog='burpcn-decrypt', description='BurpSuiteCN loader 脱壳与汉化词典工具')
    sub = p.add_subparsers(dest='cmd', required=True)

    a = sub.add_parser('analyze', help='结构分析')
    a.add_argument('jar')
    a.add_argument('--json', help='把结果另存为 JSON')
    a.set_defaults(func=cmd_analyze)

    r = sub.add_parser('report', help='生成 Markdown 报告')
    r.add_argument('jar')
    r.add_argument('-o', '--out', default='report.md')
    r.set_defaults(func=cmd_report)

    d = sub.add_parser('deobf', help='类名重命名脱壳')
    d.add_argument('jar')
    d.add_argument('-o', '--out', default='deobf.jar')
    d.add_argument('-m', '--map', help='输出重命名映射 JSON')
    d.set_defaults(func=cmd_deobf)

    t = sub.add_parser('dict', help='导出汉化词典')
    t.add_argument('jar')
    t.add_argument('-o', '--out', default='zh_CN.json')
    t.add_argument('-f', '--format', choices=['json', 'tsv'], default='json')
    t.set_defaults(func=cmd_dict)

    q = sub.add_parser('patch', help='把覆盖词条合并回 jar')
    q.add_argument('jar')
    q.add_argument('overrides', help='覆盖文件，格式 English::::中文')
    q.add_argument('-o', '--out', default='patched.jar')
    q.set_defaults(func=cmd_patch)

    g = sub.add_parser('graph', help='类依赖图（注入链）')
    g.add_argument('jar')
    g.add_argument('--entry', help='起始类，默认取 manifest 的 Premain-Class')
    g.add_argument('-f', '--format', choices=['tree', 'mermaid'], default='tree')
    g.add_argument('--depth', type=int, default=3)
    g.add_argument('--limit', type=int, default=40)
    g.set_defaults(func=cmd_graph)

    nm = sub.add_parser('names', help='类/方法/字段混淆率')
    nm.add_argument('jar')
    nm.add_argument('--top', type=int, default=8)
    nm.set_defaults(func=cmd_names)

    sc = sub.add_parser('strings', help='字符串加密检测')
    sc.add_argument('jar')
    sc.set_defaults(func=cmd_strings)

    args = p.parse_args(argv)
    return args.func(args)


if __name__ == '__main__':
    raise SystemExit(main())
