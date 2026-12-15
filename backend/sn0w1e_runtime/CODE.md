# R3 1.1 · 源码规范检查

用目录或 ZIP 开始，不需要先有报告。目标是把可重复的编码规范偏差定位到源码，并提供人工核对清单。检查器使用 Tree-sitter 语法树，在无网络的临时容器内读取文件。它不会执行仓库脚本或安装项目依赖。源码检查默认不调用模型，不挂载 .cac，不访问 R0～R3 任务状态。旧的 [材料复核](R3.md) 独立保留。

## 内网安装

沿用 Linux amd64、本机 Docker、Bash 4.4+、Python 3.6+ 宿主机和已有的 sn0w1e/agent-base:py312-ca1.2615.02.05-r1。容器使用 Python 3.12、GNU timeout、UID 10001。包内包含五个语言解析器及其运行依赖，不需要安装 Java。将 sn0w1e-r3-code.zip 传入内网，在数据盘的私有目录解压。应用目录与源码目录分开，特别不要把待检查的材料放进 vendor、review 或 coding。

```bash
umask 077
python3 -m zipfile -e sn0w1e-r3-code.zip .
cd sn0w1e-r3-code
chmod 644 ./*.py
chmod -R a+rX review coding vendor
bash r3.sh test
bash r3.sh policies
bash r3.sh demo before
bash r3.sh demo after
```

test 共 92 项，policies 列出实际执行的规则。catalog 仍列出原材料复核的 30 类知识。每次检查打印一个独立的 Reports 路径，重复运行不会覆盖上一次报告。测试用源码在 coding/demo 下，前后两组分别独立编译，无网络服务，不含真实联系信息。无需编译即可运行检查。

| 样例 | 预期 |
| --- | --- |
| before/ContactController.java 第 7 行 | LOG-02 动态日志。此虚构样例实际输出了联系方式，规则只看到字符串组合。 |
| before/ContactService.java 第 9 行 | CRY-01 旧摘要。仅作为演示回执，需核对兼容例外，不能认定为口令或认证问题。 |
| 同文件第 10、12 行 | DATA-01 字符集未显式指定，LOG-03 直接打印堆栈。 |
| after | 同样两个文件检查完成，待复核为 0。只代表这组规则未命中。 |

## 检查自己的代码

任选一个命令，路径相对于发起命令时所在的目录。ZIP 从宿主机标准输入传入，对 root 私有文件无需调整权限。目录以只读方式挂载，容器用户需要读取和遍历权限。请使用专用源码快照，不挂载主目录、设备、系统目录或活动工作区。共享环境建议用 ZIP。输入目录和归档都不会被改写。

```bash
bash r3.sh audit /data_disk/w00918904/sn0w1e/project.zip
bash r3.sh audit ./coding/demo/before
```

- audit.html 可离线打开。目录按条目跳转，记录位置、语法观察、例外和整改建议，文件清单可展开。
- audit.md 适合终端。audit.json 包含清单、相对路径、已读取文件的 SHA-256、行号、规则和检查状态。清单摘要用于本地对照，不是签名，也未涵盖未读取文件的内容。报告包含本地路径，请按内部材料保管。
- review-001.json 等是可选复核输入，每批最多 100 条。文件内只含固定规则文案、语法类型、序号与清单摘要，不含原路径、源码或标识符。用同一报告目录和 F 编号对应本地位置。没有命中时不生成复核批次。
- 退出码 0 表示至少检查一个支持的文件，未发生受阻。即使命中规则也返回 0。3 表示检查有缺口或没有支持的文件，报告仍保留。其他非零退出码需核对解析、容器或磁盘错误。检查先写临时目录，收到完整结束记录后才发布。

## 范围与限制

| 规则 | 固定语法范围 | 不作出的判断 |
| --- | --- | --- |
| LOG-01 / 02 / 03 | Java、Python、Go 的常见直接输出、日志首参数拼接或插值，Java、Python 堆栈输出，C/C++ 常见控制台函数 | 字段的敏感级别、脱敏结果与可见范围 |
| CRY-01 | Java MessageDigest 字面量，Python hashlib 与 Go MD5/SHA-1 常见命名 | 实际密码学用途 |
| DATA-01 / WEB-01 | Java 无参 getBytes、单参表单编解码 | 真实字符集及输入安全 |
| FILE-01 / ACL-01 | Java File.createTempFile 和 C/C++ tmpfile，Java 常见文件对象的单参权限设置 | 文件归属和有效权限 |
| SYNC-01 / MEM-01 | Java 特定对象名的旧线程接口，C++ 显式 new 和 delete | 线程安全、越界或释放后访问 |
| AUTH-01 / SYS-01 | Java 常见口令组件名称的 getText，五种语言中的部分直接退出接口 | 身份认证结果和实际权限 |

详见 [10 个领域的人工规范](coding/skill/SKILL.md) 和 [规则库](coding/skill/rules.json)。CWE 仅作主题索引。实际命中以 coding/policy.py 中固定匹配逻辑为准。按语法和部分名称匹配，没有类型解析、宏展开、别名跟踪、跨函数数据流或项目业务逻辑判定。有同名误报和漏报，结果需人工判断。语法树不完整会将文件列为受阻，不发布不完整语法树上的判断。

支持 UTF-8 的 .java、.py、.go、.c、.h（按 C）、.cpp、.cc、.cxx、.hpp、.hh、.hxx。不展开嵌套压缩包。当前是有限批次原型。单次最多 20,000 个文件和目录条目、64 MiB ZIP、每文件 2 MiB、累计读取 128 MiB、3,000 条记录、300 秒。目录递归最多 64 层。ZIP 不解压，重复名、越界路径、特殊文件拒绝。解析器不能读取的文件、链接和超限情况会明确列出或中断。请勿把不支持的文件计入已检查。未做十万文件性能验收。

## 可选的 CodeAgent 材料复核

只运行上面的命令即可得到源码报告。下面的 start 会用专用登录账号发起真实调用，可能消耗大量 Token。先确认没有其他任务共享账号、确认批次内容及配置。模型只判读规则与脱敏语法观察能支持什么结论，无法看到源码，无法独立确认语法之外的事实。批次按条目调用，每条最多一次自动格式纠正。先用 --step 仅执行一条。

```bash
export R3_STATE=/data_disk/w00918904/sn0w1e/r3-state
export R0_CAC_DIR=/absolute/path/to/auth-test/cac
bash r3.sh init
bash r3.sh import code-review-001 < reports/替换为本次目录名/review-001.json
bash r3.sh start code-review-001 --step
bash r3.sh report code-review-001 --format md
```

按实际目录和唯一任务名替换。继续、人工审核、取消及额度设置见 [R3.md](R3.md)。复核结果另存，原静态报告始终是检查时的快照。请勿将自动语法观察直接当作确认缺陷的依据。
