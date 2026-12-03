# 分析报告：`burpsuiteloader.jar`

## 概览

| 指标 | 值 |
|---|---|
| jar 条目数 | 117 |
| class 数量 | 112 |
| 混淆类占比 | 97.3% |
| 常量池字符串数 | 6140 |
| 汉化词条 | 3408 |
| 方法混淆率 | 79.4%（939/1182） |
| 字段混淆率 | 84.0%（961/1144） |
| 字符串加密 | 可疑（9 个类只命中单特征） |

## 注入入口

- `Premain-Class: com.burp.loader.Bootstrap`（作为 `-javaagent` 加载）
- `Main-Class: com.burp.loader.Bootstrap`（可双击/单独运行，通常是授权对话框）

## 顶层包分布

| 包 | 类数 |
|---|---|
| `o` | 109 |
| `com` | 3 |

## 特征命中（按字符串内容判断）

| 特征 | 命中次数 |
|---|---|
| Swing 界面改写 | 75 |
| 授权/Keygen | 20 |
| javaagent 入口 | 7 |
| 类转换器 | 6 |
| 外部资源加载 | 4 |

## 最长的字符串常量（前 10）

- `(Ljava/lang/invoke/MethodHandles$Lookup;Ljava/lang/String;Ljava/lang/invoke/TypeDescriptor;Ljava/lang/Class;Ljava/lang/String;[Ljava/lang/invoke/MethodHandle;)L`
- `(Ljava/lang/invoke/MethodHandles$Lookup;Ljava/lang/String;Ljava/lang/invoke/MethodType;Ljava/lang/String;[Ljava/lang/Object;)Ljava/lang/invoke/CallSite;`
- `{"product_name":"Burp Bounty Pro","short_code":"burpbountyprostripe","allow_trial":false,"trial_days":0,"authorization_method":"license-key"}`
- `(ILjava/lang/String;ILjava/lang/String;Ljava/util/List;Ljava/util/List;Ljava/util/List;Ljava/util/List;Ljava/util/List;)V`
- `(Ljava/lang/ClassLoader;Ljava/lang/String;Ljava/lang/Class;Ljava/security/ProtectionDomain;[B)[B`
- `(Ljava/lang/String;Ljava/lang/String;Ljava/lang/String;Lo/lOlIll1OI0oOol;Lo/lOlIll1OI0oOol;I)V`
- `(Lo/IoIol0oooOl;Lo/lIo11OoIlOo;Lo/lIo11OoIlOo;Lo/lIo11OoIlOo;Lo/lIo11OoIlOo;Lo/l1Ioo0O1Iol;)V`
- `(Lo/IoIol0oooOl;ILjava/lang/String;Ljava/lang/String;Ljava/lang/String;[Ljava/lang/String;I)V`
- `(Ljava/lang/Runnable;JJLjava/util/concurrent/TimeUnit;)Ljava/util/concurrent/ScheduledFuture;`
- `(Ljava/lang/String;Ljava/lang/String;Ljava/lang/String;ILjava/lang/String;)Ljava/lang/String;`
