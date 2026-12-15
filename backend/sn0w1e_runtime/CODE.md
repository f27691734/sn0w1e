# R3 · CodeAgent 教学验收与整改复核

本版在命令行运行。源码入口只使用 CodeAgent 判断用户指定的编码约定。没有 Tree-sitter、Semgrep、正则匹配或静态结果回退。内置两组小型 Java 和 MyBatis 教材，可独立检查每个版本。外部输入限已知整改项的脱敏前后片段，不接受无清单的任意仓库自动找漏洞。没有前端或数据库迁移。

## 内网安装

使用原有的 Linux amd64 Docker 主机、Bash 4.4+、Python 3.6+ 和已验收镜像 `sn0w1e/agent-base:py312-ca1.2615.02.05-r1`。容器 Python 为 3.12，UID 10001。沿用 R0 登录目录，不需要重新构建镜像。数据目录需要本机 rootful Docker、无 UID 重映射。使用新目录保留旧任务。中转站提供同名 ZIP 后执行。

```bash
set -e
umask 077
cd /data_disk/w00918904/sn0w1e
curl -fSL http://10.169.61.148:9999/sn0w1e-r3-ai.zip -o sn0w1e-r3-ai.zip
python3 -m zipfile -e sn0w1e-r3-ai.zip .
cd sn0w1e-r3-ai
chmod 644 ./*.py
chmod -R a+rX review skills classroom vendor
export R3_STATE=/data_disk/w00918904/sn0w1e/r3-ai-state
bash r3.sh init
bash r3.sh test
bash r3.sh policies
bash accept-r3.sh --simulate
```

所有离线命令都不挂载账号。每个新终端重新设置 R3_STATE 和原 R0_CAC_DIR。确认 .cac 是已登录的专用账号目录，UID 10001、权限 700，不能与其他任务并发共用。仅在批准的内网运行。CodeAgent 用户级配置可能加载 hooks、保存历史，事先核实账号设置和留存策略。无需提供密码或令牌。

```bash
test -n "${R0_CAC_DIR:-}" && test -d "$R0_CAC_DIR" && bash accept-r3.sh --live
```

## 验收规则

验收脚本按顺序发起两个独立任务。每版两个单独会话，通常共 4 次调用，每个会话只允许再纠正一次格式。模拟模式固定显示“模拟结果”，只检验流程，不能产生审核结论。真实模式验证每一项判定、关键证据行、待人工状态及调用次数。预期结果只在宿主机的验收脚本中，模型看不到文件名、版本标签和预期结果。

| 教材 | 整改前 | 整改后 |
| --- | --- | --- |
| SC-WEB-01 · MyBatis 业务值绑定 | before/mapper.xml 第 3 行用 `${name}` 做文本替换 | after/mapper.xml 第 3 行用 `#{name}` 绑定业务值 |
| SC-OPS-01 · 打印标签参数 | before/DemoService.java 第 3 行向 Runtime.exec(String) 传入拼接字符串 | after/DemoService.java 第 3 行限定允许值，第 6 行采用独立参数 |

`Runtime.exec(String)` 不自动启动 Shell。教材说明未限定的字符串与参数边界问题，不能据此认定任意系统命令执行。demo-printer 是虚构程序，教材没有启动入口、数据库或服务监听。不要执行样例。验收不构造攻击输入，不运行 Java、SQL 或系统命令。模型判断与预期不一致会让验收脚本退出并保留原报告，不能用预期值替换真实输出。

只运行一组时用 `bash r3.sh demo before` 或 `bash r3.sh demo after`。报告写入 `reports/任务号.随机后缀/audit.{json,md,html}`。新建任务时默认真实调用，模拟须显式加 `--simulate`。报告按明确偏差、待核实、符合和未完成判读分组，模型没有人工裁决权。

## 指定已知整改项

可先运行 `bash r3.sh audit classroom --simulate` 检查配对导入。参考 [changes.json](classroom/changes.json) 准备独立的整改材料目录，或者将目录内容打成 ZIP，清单位于根目录。目录内不要包含密钥、账号、原始客户数据、工作区、状态目录、符号链接或无关文件。目录需允许容器用户读取。ZIP 通过标准输入传递，无需给源目录加权限。

| 字段 | 约束 |
| --- | --- |
| project / redacted | 项目别名和布尔 true。脱敏由提交者负责，程序不自动识别敏感信息 |
| changes | 1 到 100 项，每项须提供独立 ID、已知整改要求和明确的前后位置 |
| id / rule / title / requirement | 本批唯一 ID、单个 SC 条款、标题、业务验收要求。可用 `bash r3.sh policies` 查看 65 条约定 |
| before / after | 两个不同相对路径。每个位置提供 path、start、end，物理行号从 1 开始，包含两端 |
| context | 至多四个附加位置，例如同一变更的调用契约。只纳入获准向模型披露的最小内容 |

每段最多 200 行。文件为 UTF-8 的 Java、XML、Python、C、C++、Go 源码，单文件至多 2 MiB，选中文件总量至多 32 MiB。ZIP 至多 64 MiB，条目至多 20000。单次提示词上限 64000 字节，超限时缩小范围后新建任务。程序拒绝不安全路径、缺失位置、错误编码与空片段，不截断后假报完成。

```bash
R3_TASK=fix-001 bash r3.sh audit /absolute/path/to/changes.zip --step
bash r3.sh status fix-001
bash r3.sh resume fix-001
bash r3.sh export fix-001
```

真实执行只在 start、resume、retry 挂载登录目录。离线准备容器读取清单和指定片段，将 SKILL 版本、条款、片段、行号和文件哈希固化到私有状态目录。执行容器仅挂载该任务、运行依赖和账号，不挂载原始仓库或人工裁决。模型接收通用要求、指定条款、业务约定和带行 ID 的片段。T 为当前版本，B 为整改前版本，C 为关联资料。程序校验引用是否存在且非空，复原文件和行号。行号校验不能代替对语义的人工复查。状态目录与 .cac 可能含源代码，报告可能含业务信息，均按内网敏感资料保护。

## 进度与恢复

- `bash r3.sh list` 列任务。用 `bash r3.sh logs ID --follow` 查看事件、心跳、用量和错误码。使用 `bash r3.sh cancel ID` 只停止该任务的容器。
- `--step` 只执行下一项。`--detach` 后台运行，结束后单独 export。模拟恢复也要带 `--simulate`。
- ready 可 resume。partial 表示有项纠正一次后仍不合法，后续项继续。blocked 表示运行环境或调用异常。uncertain 表示上次运行丢失回执，不能自动重放。检查重复计费风险后可用 `bash r3.sh retry ID --finding SQL --accept-replay --step` 单独重试，最多两次。之后 resume 和 export。
- 默认空闲 600 秒、单次 1200 秒、累计活动 7200 秒。已完成任务再次 resume 不额外调用模型。模型拒答、登录错误、超时不会触发静态分析，也不会自动用模拟结果替换。
- 人工标注沿用 [审核命令](R3.md)。单独导出可使用 `bash r3.sh report ID --format md`。已有报告的材料复核保留独立入口 `bash accept-materials.sh --simulate`。

## 打包

联网 Linux amd64、Python 3.12 执行 `bash package-r3.sh /tmp/sn0w1e-r3-ai.zip`。也可指定 R3_WHEELS 使用本地 wheel。打包白名单排除历史静态检查器、登录目录、业务输入与报告。仓库保留的历史检查器仅供旧版本维护，相关开发测试依赖在 requirements-legacy-coding.txt。
