sec6-tacacs-cmd-authz
=====================

实现须满足：命令行按 ASCII 空格与制表符切分，单双引号把内容并为一段、引号本身不入结果，空引号产出空字符串段，反斜杠转义其后一个字符且对空格、引号、反斜杠一律生效，引号未闭合或以反斜杠结尾报 ValueError，整行只有空白时没有段；规则表有序，每条含 command、args、action 与可选 arg_perm，command 为星号匹配任意命令、否则与第一段逐字节比较，args 缺省或为空匹配任意参数、否则个数须与模式个数相等且星号匹配任意单个参数、其余按字符串相等；action 与 arg_perm 只能是 permit 或 deny，任何非法取值须在处理命令之前报 ValueError；匹配按表内顺序，第一条同时满足命令与参数的规则定结果，permit 放行、deny 拒绝，无规则匹配默认拒绝（allowed 为假、reason 为 no-match）；拒绝与放行但 arg_perm 为 deny 时转发参数为空，结果只含 allowed、reason、args，reason 取 permit、deny 或 no-match；重复判定结论相同且不修改规则表。

## 字段表

| 字段 | 取值 |
| --- | --- |
| 所属领域 | 安全 |
| 子方向 | 漏洞检测与攻防 |
| 任务类型 | Bugfix |
| 语言/框架 | Python 3, pytest |
| 环境可复现等级 | 无外部依赖 |