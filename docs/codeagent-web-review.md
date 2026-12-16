# CodeAgent Web 项目审阅

开发测试版。全新安装请使用空目录。用浏览器打开页面即可，不生成网页管理员口令。参阅[问题复核与置信度](issue-review.md)。新项目的运行与验收见 [运行手册](review-operations.md)。

在「新建代码审阅」选择「自动规划」，上传 ZIP，确认允许企业模型读取本次审阅所需源码，然后点击「启动 AI 分析」。自动规划会生成项目画像、信任边界、模块计划与工作项，后台进行初审。初审提交的问题可提前查看，初审结束后只对这些问题独立复核并汇总。项目名称默认取 ZIP 文件名，架构说明选填。已有事项可从「指定片段复核」入口单独复核。

## 从 a70c5ac 免登版原地更新

在原部署目录运行。只需下载 sn0w1e-web-access.zip，解压到单独的临时目录。请勿将 ZIP 覆盖解压到正在运行的目录。

~~~bash
(
set -eu
read -r -p '中转服务地址（含协议与端口）: ' REVIEW_MIRROR
patch=$(mktemp -d)
curl -fSL "${REVIEW_MIRROR%/}/sn0w1e-web-access.zip" -o "$patch/web.zip"
python3 -m zipfile -e "$patch/web.zip" "$patch"
bash "$patch/sn0w1e-web-review/update-access.sh" "$PWD"
)
~~~

脚本将原配置保存到当前部署目录下的 `.access-backup.*`，移除原测试电脑 IP 配置，并仅重建 frontend。数据库、操作记录、应用服务以及 CodeAgent 登录目录保持原样。更新前使用默认回环绑定的旧测试版也会改为监听所有 IPv4 网卡。检查首页和任务列表即可，无需重跑审阅。

## 内网安装与启动

需要 Linux x86_64、已有 Docker Engine、Python 3.6 以上、curl、GNU Bash，以及可用的 CodeAgent 镜像和已登录的专用 `.cac` 目录。包内提供独立版 Docker Compose v2.24.7、前端构建产物、Python 应用、数据库迁移、桥接代码和阶段提示词。应用不在启动时拉镜像或安装依赖。

预先准备以下镜像。如果内网已经导入兼容镜像，但本机标签不同，在 `.env` 设置表中的变量。

| 服务 | 默认镜像 | 标签变量 |
| --- | --- | --- |
| API 与审阅 worker | `ai-security-audit-backend:offline-b5a77fa18703` | `REVIEW_BACKEND_IMAGE` |
| 前端 | `ai-security-audit-frontend:offline-b5a77fa18703` | `REVIEW_FRONTEND_IMAGE` |
| PostgreSQL | `ai-security-audit-postgres:offline-b5a77fa18703` | `REVIEW_POSTGRES_IMAGE` |
| Redis | `ai-security-audit-redis:offline-b5a77fa18703` | `REVIEW_REDIS_IMAGE` |
| CodeAgent | `sn0w1e/agent-base:py312-ca1.2615.02.05-r1` | `AUDIT_CODEAGENT_IMAGE` |

登录目录沿用已登录的专用 .cac 实体目录，要求 UID 10001 和权限 700。8089 与登录目录必须空闲。Web 入口免登录，CodeAgent 仍使用该目录登录。先将本次发布的 sn0w1e-web-review.zip 放到内网中转服务。可按上表 export 自定义镜像标签。

~~~bash
(
set -eu
read -r -p '中转服务地址（含协议与端口）: ' REVIEW_MIRROR
read -r -p '已登录 .cac 的绝对路径: ' REVIEW_LOGIN
install_root=$(mktemp -d "$PWD/review.XXXXXXXX")
cd "$install_root"
curl -fSL "${REVIEW_MIRROR%/}/sn0w1e-web-review.zip" -o web.zip
python3 -m zipfile -e web.zip .
cd sn0w1e-web-review
pwd
cat revision.txt
bash start.sh "$REVIEW_LOGIN"
)
~~~

## 免登录与访问范围

- 默认监听 `0.0.0.0:8089`，用浏览器访问 `http://服务器地址:8089`。不校验客户端 IP，无需填写测试电脑地址。
- **仅限隔离开发测试。** 能访问该端口的所有人共享同一操作身份，均可查看源码和报告、启动任务或提交审核。审核记录不能区分个人。请勿对公网发布。
- 刷新页面无需重新输入令牌。左侧显示“单人测试”，提交的审核记录归属 `single-tester`。上传时保留向企业模型提供材料的授权确认。内部网关使用仅有操作和审核权限的服务身份，不签发管理员账号。备份时保护 `.env`、`.review-proxy.conf` 和登录目录。不要把它们复制到源码目录或转发给他人。

网关仍保护浏览器同源请求，保留后端及 CodeAgent 服务间认证。排查时可直接读取状态。

~~~bash
curl -fsS -H 'X-Review-Client: web' 'http://服务器IPv4:8089/api/v1/access'
~~~

若需调整端口，改为先执行 bash setup.sh "$REVIEW_LOGIN"，修改 .env 的 AUDIT_PORT 后执行 bash start.sh。新安装包含 frontend、backend、postgres、redis、review-worker、codeagent 六个服务。所有数据写入本项目目录和指定的登录目录，容器可写层和 Docker 日志仍位于 Docker 数据盘。启停使用随包提供的 ./docker-compose --profile live-review。停止命令为 ./docker-compose --profile live-review stop。

## 页面流程与验收

1. 上传一个含多个模块的 ZIP。启动后应直接进入执行进度页。条款、文件和行号由工作流生成。
2. 在「覆盖与任务计划」核对文件、字节、排除原因、计划条款，以及高优先级或普通优先级。
3. 在「问题报告」查看标题、经校验的路径行号、独立复核意见、置信度和整改建议。在「安全规范合规报告」查看各条款完成和缺口。
4. 使用有审核权限的账号确认、标误报、要求补证或重新打开。可在页面查看追加记录。确认发现时可选填 CVSS 3.1 基础向量，由程序计算并将分值随本次人工裁决保存。
5. 导出 JSON，核对项目画像、模块、文件、工作项、合规统计、证据和审核历史。模拟模式只生成模拟覆盖，不产生可确认的发现。

## 阶段契约

| 阶段 | 输入 | 输出 |
| --- | --- | --- |
| 项目画像 | ZIP 文件清单、类型、模块统计和构建文件名 | 持久化资产清单、概要、未知项 |
| 信任边界 | 项目画像及可选架构说明 | 入口与数据来源有关的边界说明、假设和未知项 |
| 审阅计划 | 资产分组、边界说明、SKILL 条款族 | 模块优先级、基础和专项条款、相关模块 |
| 生成工作项 | 快照中的纳入范围文件 | 带文件哈希、起止行的分段任务 |
| 控制项审阅 | 已验证的代码分段、有限的同模块及相关模块片段 | 证据引用、偏差、限制和整改建议 |
| 问题复核 | 新会话只取得已提出的主张、相关要求、依据、限制和已引用行 | 每条意见给出证据判断、理由、引用与置信度。零问题不调用 |
| 结果汇总 | 已入账的问题和缺口 | 程序统计全部记录，无需模型重读文件 |
| 报告与人工裁决 | 已保存的复核记录 | 在线报告、JSON 和审核历史 |

独立提示词在 `backend/app/code_review/prompts/`。CodeAgent 只能读取请求中的有限材料。程序检查回执结构、计划归属、条款集合及引用位置。格式不符时在原会话定向纠正一次。单个片段异常会留下缺口。主计划格式持续异常时，受影响模块执行基础条款并标注专项缺口。技术受阻与证据不足分开记录。要恢复被取消或中断的任务，从任务页重入检查点。正在执行的调用可能在运行时限内才退出，作业状态不会接受已取消调用的回执。

## 覆盖边界

- ZIP 最大 32 MiB，解包内容最多 1 GiB，条目含目录合计最多 100,000。支持 ZIP 路径中的 `./` 与 Windows 分隔符。平台流式读取，无需在磁盘解包。
- 支持 Java、Python、C/C++、Go 与 XML 的 UTF-8 源码。排除目录、非支持文件、空文件、超过单文件 2 MiB 或单行预算的内容有独立状态。大规模真实仓库吞吐需内网验证。
- 前期画像不读取业务函数体，框架和外部入口如无法从元数据或架构补充确认则保留未知。跨文件上下文为有限的同行证据，未构建全仓调用图。
- 审阅仅核对源码与安全编码约定。工作流不接入静态扫描候选，不执行上传项目、构造 PoC 或验证运行影响。是否构成实际风险由审核员结合证据裁决。
