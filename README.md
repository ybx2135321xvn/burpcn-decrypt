# burpcn-decrypt

对 [BurpSuiteCN](https://github.com/Leon406/BurpSuiteCN-Release) 这类被 ZKM 混淆的 `-javaagent` 汉化包做**结构性脱壳**，并把它内嵌的中文词典完整抽出来。

一句话：**把 `o/lIl01II1lo` 这种名字变成 `obf/C0001`，让反编译工具（JD-GUI / CFR / jadx）能正常顺着类名读下去；词典本身就是明文，直接导出成 JSON/TSV。**

```
$ python cli.py analyze burpsuiteloader.jar
jar      : burpsuiteloader.jar
entries  : 117
classes  : 112 （混淆 109，97.3%）
strings  : 6140
dict     : 3408 条汉化词条
packages : o(109), com(3)
features : Swing 界面改写=75, 授权/Keygen=20, javaagent 入口=7, 类转换器=6, 外部资源加载=4
```

## 它能做什么

| 子命令 | 作用 |
|---|---|
| `analyze` | 结构统计：条目数、类数、混淆比例、包分布、按字符串内容判定的功能特征（Swing 改写 / javassist / keygen / javaagent） |
| `report` | 输出 Markdown 报告，含 manifest 注入入口、顶层包分布、最长字符串常量 |
| `deobf` | **类名重命名脱壳**：`o/xxx` → `obf/C0001`，同步改写常量池里的 `Lxxx;` 描述符和 jar 内路径，另存映射表 |
| `dict` | 导出 `zh_CN.properties`（3408 条）为 JSON / TSV，可直接进翻译工具或 Excel |
| `patch` | 把 `English::::中文` 覆盖文件合并回 jar，用于给汉化包打补丁（和 [BurpCN 词表工作区] 同一套格式） |
| `graph` | 类依赖图：从 manifest 的 `Premain-Class` 出发，输出注入链树或 Mermaid，附出度排行（改动风险最高的类） |
| `names` | 类/方法/字段混淆率统计（方法靠 `name_index` 引用，所以只统计不改名） |
| `strings` | 字符串加密检测：`static String[]` + `(I)String` 解密函数双特征 → 判定是否加密 |
| （库）`verify_jar` | 自检：每个 class 的 `this_class` 与路径一致、内部引用可解析 |

## 它不做什么（别被名字骗了）

- **不做控制流反混淆**（ZKM 的 goto 打散、条件不透明谓词）。要那层得配合 de4dot/Skiddie 或人工读。
- **不模拟字符串解密函数**。这个 loader 的字符串是明文常量（6140 条全部可读），所以不需要；哪天遇到加密字符串表，得另写一个小型字节码模拟器。
- **不解除授权校验**。`keygen/BypassHandler` 只是被识别出来（特征命中 20 次），工具不改它、不跑它。

## 安装

```bash
git clone <repo> && cd burpcn-decrypt
python cli.py --help        # 纯标准库，无第三方依赖，Python 3.9+
```

## 用法

```bash
# 1. 先看它是什么
python cli.py analyze path/to/burpsuiteloader.jar

# 2. 出报告
python cli.py report path/to/burpsuiteloader.jar -o report.md

# 3. 脱壳（类名重命名）
python cli.py deobf  path/to/burpsuiteloader.jar -o out/deobf.jar -m out/map.json

# 4. 抽词典
python cli.py dict   path/to/burpsuiteloader.jar -o out/zh_CN.json
python cli.py dict   path/to/burpsuiteloader.jar -o out/zh_CN.tsv -f tsv

# 5. 打补丁回灌（自己改词条后）
python cli.py patch  path/to/burpsuiteloader.jar my_overrides.properties -o out/patched.jar
```

然后拿 `out/deobf.jar` 丢进 JD-GUI / CFR：

```bash
java -jar cfr.jar out/deobf.jar --outputdir src/
```

## 方法名与字符串

```
$ python cli.py names burpsuiteloader.jar
类        : 112
方法      : 1182 个，其中混淆 831 个（70.3%）
字段      : 1144 个，其中混淆 607 个（53.1%）

方法名最乱的类：
  com/burp/loader/chs/TranslationService 68/108 个方法名被混淆
  o/IoIol0oooOl                          55/65 个方法名被混淆（整类混淆）
```

```
$ python cli.py strings burpsuiteloader.jar
字符串常量: 642
判定      : 无字符串加密，常量池里的字符串是明文
```

有意思的点：`TranslationService` 类名是可读的，但**内部 108 个方法里有 68 个名字被混淆**——
这正是"直接读反编译结果看不懂"的原因，光改类名不够。

## 看懂注入链

```
$ python cli.py graph path/to/burpsuiteloader.jar --depth 2
入口类： com/burp/loader/Bootstrap （manifest 里声明的：com/burp/loader/Bootstrap）

com/burp/loader/Bootstrap
├── com/burp/loader/chs/TranslationService
│   ├── o/IIo1o1O
│   └── o/O11l1
├── o/Oo1ooO0
└── o/llIl01II1lo
```

`--format mermaid` 出可直接贴 Markdown 的图；`出度最高的类` 那段能告诉你改哪会炸。
配合 `deobf` 一起用：先脱壳再出图，节点名就是 `obf/C0001`，不会满屏 `o/lIl01II1lo`。

## 怎么知道脱壳没把文件改坏

三道验证，任何一步失败都说明产物不可用：

1. **常量池往返**：解析再序列化，字节与原文件完全一致（`tests` 里断言 `cf.serialize() == raw`）
2. **结构自检**：`verify_jar()` 检查每个类的 `this_class` 与文件路径一致、所有 `CONSTANT_Class` 引用都能解析
3. **JVM 亲自验**：`java -Xverify:all -cp out/deobf.jar obf.C0001`
   → 错误必须是「找不到 main 方法」，**不能**是 `ClassFormatError` / `VerifyError`

真机结果：

```
结构问题数: 0
JVM: 错误: 在类 obf.C0001 中找不到 main 方法   ← 说明类已成功加载并通过校验
```

## 目录结构

```
burpcn_decrypt/
  classfile.py   .class 解析/重建（17 种常量池 tag，Utf8 长度可变也安全）
  deobf.py       混淆识别 + 类名重命名 + jar 重写 + 结构自检
  dict.py        zh_CN.properties 读写与合并
  report.py      分析数据 → Markdown
cli.py           命令行入口
tests/           unittest（现场用 javac 生成样本类，不依赖第三方 jar）
```

## 和汉化工作流的关系

脱壳只是「看懂别人怎么做汉化」，真要改词条不必反编译：
`dict` 导出 → 改 → `patch` 合并回 jar，全程不碰字节码。这也是本项目 `patch` 子命令存在的理由。

## 免责

仅用于分析**你自己机器上**的汉化包、排查汉化失效原因、或做兼容性研究。工具不包含任何绕过授权的逻辑；`keygen` 相关类只做特征识别，不执行、不修改。Burp Suite 是 PortSwigger Ltd. 的商业软件，请遵守其许可协议。

## License

MIT
