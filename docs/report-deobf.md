# 分析报告：`deobf.jar`

## 概览

| 指标 | 值 |
|---|---|
| jar 条目数 | 117 |
| class 数量 | 112 |
| 混淆类占比 | 0.0% |
| 常量池字符串数 | 6140 |
| 汉化词条 | 3408 |

## 注入入口

- `Premain-Class: com.burp.loader.Bootstrap`（作为 `-javaagent` 加载）
- `Main-Class: com.burp.loader.Bootstrap`（可双击/单独运行，通常是授权对话框）

## 顶层包分布

| 包 | 类数 |
|---|---|
| `obf` | 109 |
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
- `(Ljava/lang/String;Ljava/lang/String;Ljava/lang/String;ILjava/lang/String;)Ljava/lang/String;`
- `(Ljava/lang/Runnable;JJLjava/util/concurrent/TimeUnit;)Ljava/util/concurrent/ScheduledFuture;`
- `(Ljava/lang/String;Ljava/lang/String;Ljava/lang/String;Ljava/lang/String;)Ljava/lang/String;`
- `(Lobf/C0105;IILjava/lang/String;Ljava/lang/String;Ljava/lang/String;[Ljava/lang/String;)V`
- `(Lobf/C0030;ILjava/lang/String;Ljava/lang/String;Ljava/lang/String;[Ljava/lang/String;I)V`
