"""
字符串加密检测。

ZKM / Allatori / Stringer 的常见形态：
  private static final String[] A = {...};          // 密文表
  private static String b(int i) { ... }            // 解密函数（常量折叠 / XOR / AES）
调用点用 ldc 把 int 常量喂进去。

判定规则（只看结构，不执行字节码）：
  - 有 static String[] 字段
  - 有 static (I)Ljava/lang/String; 方法
  - 两者同时出现 → 高度疑似字符串加密
只命中其一 → 可疑；都没命中 → 明文。
"""
from __future__ import annotations

import zipfile

from .classfile import ClassFile

STRING_ARRAY_DESC = '[Ljava/lang/String;'
DECRYPT_DESC = '(I)Ljava/lang/String;'


def analyze_strings(jar_path: str) -> dict:
    result = {'encrypted': [], 'suspect': [], 'plain': 0, 'string_consts': 0}
    with zipfile.ZipFile(jar_path) as z:
        for n in z.namelist():
            if not n.endswith('.class'):
                continue
            try:
                cf = ClassFile.parse(z.read(n))
            except Exception:
                continue
            name = n[:-6]
            result['string_consts'] += sum(1 for e in cf.cp if e.tag == 8)

            has_array = any(
                STRING_ARRAY_DESC in (f['descriptor'] or '')
                and (f['access'] & 0x0008)          # ACC_STATIC
                for f in cf.fields())
            has_decrypt = any(
                (m['descriptor'] or '') == DECRYPT_DESC
                and (m['access'] & 0x0008)            # ACC_STATIC
                for m in cf.methods())

            if has_array and has_decrypt:
                result['encrypted'].append(name)
            elif has_array or has_decrypt:
                result['suspect'].append(name)
            else:
                result['plain'] += 1
    return result


def verdict(data: dict) -> str:
    if data['encrypted']:
        return '存在字符串加密（%d 个类命中 Array+Decoder 双特征）' % len(data['encrypted'])
    if data['suspect']:
        return '可疑（%d 个类只命中单特征）' % len(data['suspect'])
    return '无字符串加密，常量池里的字符串是明文'
