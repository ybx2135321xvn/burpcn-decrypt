"""
用 unittest 跑，不依赖 pytest：python -m unittest discover -s tests -v

class 文件用 javac 现场生成（CI 装了 JDK），不把第三方 jar 塞进仓库。
"""
import os
import shutil
import subprocess
import sys
import tempfile
import unittest
import zipfile

ROOT = os.path.dirname(os.path.dirname(os.path.abspath(__file__)))
sys.path.insert(0, ROOT)

from burpcn_decrypt.classfile import ClassFile
from burpcn_decrypt.deobf import deobfuscate_jar, is_obfuscated, verify_jar
from burpcn_decrypt import dict as dictmod
from burpcn_decrypt import graph as graphmod
from burpcn_decrypt import names as namesmod
from burpcn_decrypt import strings as stringsmod

SRC = '''
package o;
public class Zq9Xl {
    public static String hello() { return "hi"; }
}
'''


def have_javac():
    return shutil.which('javac') is not None


@unittest.skipUnless(have_javac(), '需要 javac')
class TestClassFile(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.jar = os.path.join(self.tmp, 'sample.jar')
        src = os.path.join(self.tmp, 'o')
        os.makedirs(src)
        with open(os.path.join(src, 'Zq9Xl.java'), 'w', encoding='utf-8') as fh:
            fh.write(SRC)
        subprocess.run(['javac', '-d', self.tmp, os.path.join(src, 'Zq9Xl.java')],
                       check=True, capture_output=True)
        cls = os.path.join(self.tmp, 'o', 'Zq9Xl.class')
        with open(cls, 'rb') as fh:
            self.raw = fh.read()
        with zipfile.ZipFile(self.jar, 'w') as z:
            z.write(cls, 'o/Zq9Xl.class')

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_parse_serialize_roundtrip(self):
        cf = ClassFile.parse(self.raw)
        self.assertEqual(cf.serialize(), self.raw)
        self.assertEqual(cf.this_class_name(), 'o/Zq9Xl')

    def test_obfuscation_heuristics(self):
        self.assertTrue(is_obfuscated('o/Zq9Xl'))
        self.assertTrue(is_obfuscated('Zpi'))
        self.assertFalse(is_obfuscated('com/burp/loader/Bootstrap'))
        self.assertFalse(is_obfuscated('java/lang/Object'))
        self.assertFalse(is_obfuscated('obf/C0001'))

    def test_deobf_and_verify(self):
        out = os.path.join(self.tmp, 'deobf.jar')
        res = deobfuscate_jar(self.jar, out)
        self.assertIn('o/Zq9Xl', res.renamed)
        self.assertEqual(verify_jar(out), [])
        with zipfile.ZipFile(out) as z:
            self.assertIn('obf/C0001.class', z.namelist())
            cf = ClassFile.parse(z.read('obf/C0001.class'))
            self.assertEqual(cf.this_class_name(), 'obf/C0001')


class TestDict(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.jar = os.path.join(self.tmp, 'd.jar')
        with zipfile.ZipFile(self.jar, 'w') as z:
            z.writestr('zh_CN.properties', 'Home::::首页\nSave::::保存\n')
            z.writestr('other.txt', 'x')

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_load_and_dump(self):
        pairs = dictmod.load_pairs(self.jar)
        self.assertEqual(pairs, [('Home', '首页'), ('Save', '保存')])
        out = os.path.join(self.tmp, 'd.json')
        self.assertEqual(dictmod.dump_json(self.jar, out), 2)
        self.assertTrue(os.path.exists(out))

    def test_patch_merges_overrides(self):
        ovr = os.path.join(self.tmp, 'o.properties')
        with open(ovr, 'w', encoding='utf-8') as fh:
            fh.write('Save::::保存（覆盖）\nQuit::::退出\n')
        out = os.path.join(self.tmp, 'p.jar')
        total, added = dictmod.patch_jar(self.jar, ovr, out)
        self.assertEqual(total, 3)
        self.assertEqual(added, 1)
        pairs = dict(dictmod.load_pairs(out))
        self.assertEqual(pairs['Save'], '保存（覆盖）')
        self.assertEqual(pairs['Quit'], '退出')
        with zipfile.ZipFile(out) as z:
            self.assertIn('other.txt', z.namelist())


class TestGraph(unittest.TestCase):
    def setUp(self):
        self.tmp = tempfile.mkdtemp()
        self.jar = os.path.join(self.tmp, 'g.jar')
        import zipfile as zf
        with zf.ZipFile(self.jar, 'w') as z:
            z.writestr('META-INF/MANIFEST.MF', 'Premain-Class: a.A\r\n')
            z.writestr('a/A.class', b'')
            z.writestr('other.txt', 'x')

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)

    def test_entry_points(self):
        self.assertEqual(graphmod.entry_points(self.jar), ['a/A'])

    def test_empty_graph_is_safe(self):
        adj, pkgs = graphmod.build_graph(self.jar)
        self.assertEqual(adj, {})
        self.assertEqual(graphmod.reachable(adj, 'a/A'), {'a/A': 0})
        self.assertIn('graph LR', graphmod.to_mermaid(adj, 'a/A'))
        self.assertIn('a/A', graphmod.to_text_tree(adj, 'a/A'))


class TestNamesAndStrings(unittest.TestCase):
    def test_obfuscated_names(self):
        self.assertTrue(namesmod.looks_obfuscated('lIl01II1lo'))
        self.assertTrue(namesmod.looks_obfuscated('Zpi'))
        self.assertFalse(namesmod.looks_obfuscated('premain'))
        self.assertFalse(namesmod.looks_obfuscated('<init>'))
        self.assertFalse(namesmod.looks_obfuscated('TranslationService'))

    def test_verdict_states(self):
        self.assertIn('无字符串加密', stringsmod.verdict(
            {'encrypted': [], 'suspect': [], 'plain': 5, 'string_consts': 10}))
        self.assertIn('存在字符串加密', stringsmod.verdict(
            {'encrypted': ['a'], 'suspect': [], 'plain': 0, 'string_consts': 1}))
        self.assertIn('可疑', stringsmod.verdict(
            {'encrypted': [], 'suspect': ['a'], 'plain': 0, 'string_consts': 1}))


if __name__ == '__main__':
    unittest.main(verbosity=2)
