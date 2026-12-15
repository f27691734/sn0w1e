# CodeAgent Web 项目审阅

适用基线为 `project-review-22c541288b80`。旧版命令行实验包及三阶段应用包的启动命令不同。

在「新建代码审阅」选择「自动规划」，上传 ZIP，确认允许企业模型读取本次审阅所需源码，然后点击「启动 AI 分析」。自动规划会生成项目画像、信任边界、模块计划与工作项，后台依次执行判读、独立复核和报告生成。项目名称默认取 ZIP 文件名，架构说明选填。已有事项可从「指定片段复核」入口单独复核。

## 内网安装与启动

需要 Linux x86_64、已有 Docker Engine、Python 3、GNU Bash，以及可用的 CodeAgent 镜像和已登录的专用 `.cac` 目录。包内提供独立版 Docker Compose v2.24.7、前端构建产物、Python 应用、数据库迁移、桥接代码和阶段提示词。应用不在启动时拉镜像或安装依赖。

预先准备以下镜像。如果内网已经导入兼容镜像，但本机标签不同，在 `.env` 设置表中的变量。

| 服务 | 默认镜像 | 标签变量 |
| --- | --- | --- |
| API 与审阅 worker | `ai-security-audit-backend:offline-42b1d76f3038` | `REVIEW_BACKEND_IMAGE` |
| 前端 | `ai-security-audit-frontend:offline-42b1d76f3038` | `REVIEW_FRONTEND_IMAGE` |
| PostgreSQL | `ai-security-audit-postgres:offline-42b1d76f3038` | `REVIEW_POSTGRES_IMAGE` |
| Redis | `ai-security-audit-redis:offline-42b1d76f3038` | `REVIEW_REDIS_IMAGE` |
| CodeAgent | `sn0w1e/agent-base:py312-ca1.2615.02.05-r1` | `AUDIT_CODEAGENT_IMAGE` |

登录目录沿用内网验证过的实际路径，要求实体目录、UID 10001、权限 700。同一个登录目录由一个审阅服务使用，避免并行修改 CLI 状态。将 Release 的 ZIP 放到中转服务器，再从目标主机下载。下面的命令用于新装。新装示例使用 8089。若已占用，在提示时输入可用端口。使用已有安装时请直接看升级章节，不要在同一主机上重复启动同名项目。

```bash
(
set -eu
read -r -p '中转服务器地址（含协议与端口）: ' REVIEW_MIRROR
read -r -p '新装目录的绝对路径: ' REVIEW_HOME
read -r -p '已有 .cac 绝对路径: ' REVIEW_LOGIN
[[ "$REVIEW_HOME" = /* && ! -e "$REVIEW_HOME" && ! -L "$REVIEW_HOME" ]] || { echo "请指定未使用的新装目录"; exit 1; }
install -d -m 700 "$REVIEW_HOME"
cd "$REVIEW_HOME"
curl -fSL "${REVIEW_MIRROR%/}/sn0w1e-web-review.zip" -o sn0w1e-web-review.zip
python3 -m zipfile -e sn0w1e-web-review.zip .
cd sn0w1e-web-review
cat revision.txt
bash setup.sh "$REVIEW_LOGIN"
read -r -p '服务端口（默认 8089）: ' REVIEW_PORT
REVIEW_PORT=${REVIEW_PORT:-8089}
[[ "$REVIEW_PORT" =~ ^[1-9][0-9]{0,4}$ && "$REVIEW_PORT" -le 65535 ]] || exit 1
sed -i "s/^AUDIT_PORT=.*/AUDIT_PORT=$REVIEW_PORT/" .env
./docker-compose --profile live-review up -d --no-build --pull never --wait
./docker-compose --profile live-review ps
curl -fsS "http://127.0.0.1:$REVIEW_PORT/api/v1/health"
)
```

首次初始化生成网页管理员令牌，文件为 `.review-admin-token`，默认映射 `0.0.0.0:8089`。数据库、上传和报告在部署目录的 `data/` 下。CodeAgent 与前端、API 分容器运行，桥接端口只在内部网络使用。兼容实际 CLI 的默认可写容器模式，保留独立的内存、进程、日志和临时目录限制。启动后用既有的小 ZIP 做一次真实验收，避免把模拟结果用于人工裁决。

### 升级 Web 审阅版本

在旧部署目录外解压 ZIP。记录当前版本，备份 `.env`、令牌和数据库后，将新包内的 `backend/`、`frontend/`、`compose.yaml`、`docker-compose`、`setup.sh`、`README.md`、`revision.txt` 替换至旧部署目录。保留旧部署目录名称、`.env`、`data/`、`.review-admin-token`、登录目录及本机 Compose 覆盖文件。在旧部署目录执行以下命令。服务启动时应用增量迁移。

```bash
bash setup.sh
./docker-compose --profile live-review config --quiet
./docker-compose --profile live-review up -d --no-build --pull never --wait --force-recreate backend review-worker frontend codeagent
./docker-compose --profile live-review exec -T backend alembic current
./docker-compose --profile live-review logs --tail 80 review-worker codeagent
```

使用自定义 Compose 覆盖文件的部署，在 `up`、`config` 等命令保留原来的 `-f` 参数。观察真实运行日志时，桥接输出首个事件和调用完成事件，日志仅含协议摘要。单次调用最多 600 秒，480 秒无有效进展时收回进程。主机数据盘应定期查看 CLI 登录目录的空间使用。

## 页面流程与验收

1. 上传一个含多个模块的 ZIP。启动后应直接进入执行进度页。条款、文件和行号由工作流生成。
2. 在「覆盖与任务计划」核对文件、字节、排除原因、计划条款，以及高优先级或普通优先级。
3. 在「审阅报告」查看候选和明确偏差的标题、依据、经校验的路径行号、独立复核意见和整改建议。在「安全规范合规报告」查看各条款完成和缺口。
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
| 独立复核 | 独立会话、同一代码材料与初判 | 每项结论的反证核查或证据缺口 |
| 归并与反思 | 覆盖计数、条款统计和具体缺口样本 | 共性控制与补证建议 |
| 报告与人工裁决 | 已保存的复核记录 | 在线报告、JSON 和审核历史 |

独立提示词在 `backend/app/code_review/prompts/`。CodeAgent 只能读取请求中的有限材料。程序检查回执结构、计划归属、条款集合及引用位置。格式不符时在原会话定向纠正一次。单个片段异常会留下缺口。主计划格式持续异常时，受影响模块执行基础条款并标注专项缺口。归并失败时仍可阅读已保存的发现。要恢复被取消或中断的任务，从任务页重入检查点。正在执行的调用可能在运行时限内才退出，作业状态不会接受已取消调用的回执。

## 覆盖边界

- ZIP 最大 32 MiB，解包内容最多 1 GiB，条目含目录合计最多 100,000。支持 ZIP 路径中的 `./` 与 Windows 分隔符。平台流式读取，无需在磁盘解包。
- 支持 Java、Python、C/C++、Go 与 XML 的 UTF-8 源码。排除目录、非支持文件、空文件、超过单文件 2 MiB 或单行预算的内容有独立状态。大规模真实仓库吞吐需内网验证。
- 前期画像不读取业务函数体，框架和外部入口如无法从元数据或架构补充确认则保留未知。跨文件上下文为有限的同行证据，未构建全仓调用图。
- 审阅仅核对源码与安全编码约定。工作流不接入静态扫描候选，不执行上传项目、构造 PoC 或验证运行影响。是否构成实际风险由审核员结合证据裁决。
