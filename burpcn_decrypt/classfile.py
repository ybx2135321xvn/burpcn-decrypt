"""
最小 Java .class 解析/重写器。

支持：
  - 读常量池（全部 17 种 tag）
  - 定位 CONSTANT_Class / CONSTANT_Utf8
  - 改写 Utf8 内容后原样重建常量池（长度变了也不会破坏后面的结构，因为索引不变）

只依赖标准库。
"""
from __future__ import annotations

import struct
from dataclasses import dataclass, field

MAGIC = 0xCAFEBABE

TAG_NAMES = {
    1: 'Utf8', 3: 'Integer', 4: 'Float', 5: 'Long', 6: 'Double',
    7: 'Class', 8: 'String', 9: 'Fieldref', 10: 'Methodref',
    11: 'InterfaceMethodref', 12: 'NameAndType', 15: 'MethodHandle',
    16: 'MethodType', 17: 'Dynamic', 18: 'InvokeDynamic',
    19: 'Module', 20: 'Package',
}


@dataclass
class CpEntry:
    tag: int
    raw: bytes                      # 去除 tag 之后的原始负载
    value: str | None = None        # 仅 Utf8 有
    index: int = 0                  # 常量池下标
    # 引用型常量缓存
    name_index: int | None = None


@dataclass
class ClassFile:
    minor: int
    major: int
    cp: list[CpEntry] = field(default_factory=list)
    rest: bytes = b''               # access_flags 之后的所有字节，原样保留
    raw: bytes = b''

    # ---------------------------------------------------------------- 解析

    @classmethod
    def parse(cls, data: bytes) -> 'ClassFile':
        if len(data) < 10:
            raise ValueError('文件太短，不是 class')
        magic, minor, major = struct.unpack_from('>IHH', data, 0)
        if magic != MAGIC:
            raise ValueError('magic 不是 0xCAFEBABE')
        pos = 8
        (count,) = struct.unpack_from('>H', data, pos)
        pos += 2
        cp: list[CpEntry] = [CpEntry(0, b'', None, 0)]  # 下标 0 占位
        i = 1
        while i < count:
            tag = data[pos]
            pos += 1
            if tag == 1:
                (ln,) = struct.unpack_from('>H', data, pos)
                pos += 2
                raw = data[pos:pos + ln]
                pos += ln
                cp.append(CpEntry(1, raw, raw.decode('utf-8', 'replace'), i))
            elif tag in (3, 4):
                cp.append(CpEntry(tag, data[pos:pos + 4], None, i))
                pos += 4
            elif tag in (5, 6):
                cp.append(CpEntry(tag, data[pos:pos + 8], None, i))
                pos += 8
                cp.append(CpEntry(0, b'', None, i + 1))   # 8 字节常量占两个槽
                i += 1
            elif tag in (7, 8, 16, 19, 20):
                cp.append(CpEntry(tag, data[pos:pos + 2], None, i))
                pos += 2
            elif tag in (9, 10, 11, 12, 17, 18):
                cp.append(CpEntry(tag, data[pos:pos + 4], None, i))
                pos += 4
            elif tag == 15:
                cp.append(CpEntry(tag, data[pos:pos + 3], None, i))
                pos += 3
            else:
                raise ValueError('未知常量池 tag %d（下标 %d）' % (tag, i))
            i += 1
        return cls(minor, major, cp, data[pos:], data)

    # ---------------------------------------------------------------- 重建

    def serialize(self) -> bytes:
        out = bytearray()
        out += struct.pack('>IHH', MAGIC, self.minor, self.major)
        out += struct.pack('>H', len(self.cp))
        for e in self.cp[1:]:
            if e.tag == 0:
                continue
            out.append(e.tag)
            if e.tag == 1:
                b = e.value.encode('utf-8')
                out += struct.pack('>H', len(b))
                out += b
            else:
                out += e.raw
        out += self.rest
        return bytes(out)

    # ---------------------------------------------------------------- 查询

    def utf8(self, index: int) -> str:
        if 0 < index < len(self.cp) and self.cp[index].tag == 1:
            return self.cp[index].value or ''
        return ''

    def classes(self) -> list[tuple[int, str]]:
        """返回 [(常量池下标, 内部类名)]"""
        return [(e.index, self.utf8(struct.unpack('>H', e.raw)[0]))
                for e in self.cp if e.tag == 7]

    def utf8_entries(self) -> list[CpEntry]:
        return [e for e in self.cp if e.tag == 1]

    def this_class_index(self) -> int:
        return struct.unpack_from('>H', self.rest, 2)[0]

    def this_class_name(self) -> str:
        idx = self.this_class_index()
        e = self.cp[idx]
        if e.tag != 7:
            return ''
        name_idx = struct.unpack('>H', e.raw)[0]
        return self.utf8(name_idx)


    # ---------------------------------------------------------------- 成员表

    def _members(self, offset: int) -> tuple[list[dict], int]:
        """从 offset 处解析 fields/methods 数组，返回 (成员列表, 结束偏移)。"""
        (count,) = struct.unpack_from('>H', self.rest, offset)
        offset += 2
        out = []
        for _ in range(count):
            access, name_idx, desc_idx, attr_count = struct.unpack_from(
                '>HHHH', self.rest, offset)
            offset += 8
            for _ in range(attr_count):
                _an, alen = struct.unpack_from('>HI', self.rest, offset)
                offset += 6 + alen
            out.append({'access': access, 'name': self.utf8(name_idx),
                        'descriptor': self.utf8(desc_idx)})
        return out, offset

    def _body_offsets(self) -> tuple[int, int]:
        pos = 6                                     # access_flags + this + super
        (ic,) = struct.unpack_from('>H', self.rest, pos)
        pos += 2 + ic * 2                           # interfaces
        fields_at = pos
        _fields, after_fields = self._members(fields_at)
        return fields_at, after_fields

    def fields(self) -> list[dict]:
        at, _ = self._body_offsets()
        members, _end = self._members(at)
        return members

    def methods(self) -> list[dict]:
        _at, after_fields = self._body_offsets()
        members, _end = self._members(after_fields)
        return members
