# Phase 5 报告与质量验证

新增异步报告任务、报告管理页面、在线预览和 HTML/PDF/JSON/SARIF 2.1.0 导出。报告使用生成时的同一份数据快照，记录仓库摘要、筛选、发现、代码证据、人工审核、Source/Sink 候选、AI 调查、覆盖限制与质量指标。报告不会调用模型或运行用户仓库中的代码。

## 内网升级

本阶段新增 ReportLab 5.1.3 和本地嵌入字体，需要导入一次 Phase 5 运行升级包，已包含配套应用包。后续依赖不变的代码更新继续使用小应用包，字体保留在运行镜像中。服务器不需要联网安装依赖。

下载对应 Release 的 ai-security-audit-runtime-amd64.tar.gz 和同名 .sha256 文件并传入已有离线目录。升级前备份 PostgreSQL、上传卷及已有报告卷，等待扫描、AI 审计和报告任务结束。

```bash
cd /data_disk/w00918904/sn0w1e/ai-security-audit-offline
sha256sum -c ai-security-audit-runtime-amd64.tar.gz.sha256
mkdir phase5-upgrade
tar -xzf ai-security-audit-runtime-amd64.tar.gz -C phase5-upgrade
bash phase5-upgrade/runtime-update/install.sh "$PWD"
./manage.sh ps
```

API 自动执行 Alembic 0005，新增 reports 表，首次启动创建 reports 命名卷。保留历史扫描、审核、模型配置和 compose.expose.yaml 中的 *:8089 设置。后端只读挂载报告卷，Scanner Worker 挂载可写报告卷并消费 scanner,reports 队列，Agent Worker 继续消费 agent 队列。

## 使用方法

1. 在已完成扫描的任务详情点击生成报告，或进入侧栏报告管理。
2. 选择扫描、审核状态、严重程度及是否包含 AI 调查，默认包含所有发现与 AI 记录。
3. 点击生成四种格式，HTTP 立即返回排队任务，页面自动刷新生成状态。
4. 在报告详情查看固定快照、审核统计、限制提示和 HTML 在线预览，下载 PDF、HTML、JSON 或 SARIF。

报告生成前需等待该扫描的 AI 审计结束，同一扫描仅允许一个活动报告任务。报告生成过程中仍可人工审核，生成任务通过 PostgreSQL REPEATABLE READ 获取一致快照。后续人工审核不改变已有报告，需重新生成以记录新状态。生成时间由 Worker 获取快照时确定。

审核状态与严重程度筛选作用于发现列表及关联 AI 分析；仓库元数据、文件索引、图统计和 AI 运行摘要保留扫描范围。include_ai=false 时不包含 AI 发现或 AI 调查记录。报告中的已审核误报占比为 false_positive/(confirmed+false_positive)，未审核记录不计入分母；它不能表示全仓库误报率或漏报率。

## 格式说明

- HTML 为单文件，文本全部转义，无脚本、外部样式、图片或字体请求。在线预览使用 sandbox iframe 与严格 CSP，允许同源框架展示；其他页面保持原有防框架策略。
- PDF 在 Worker 本地通过 ReportLab 生成，嵌入 Audit Sans SC 字体子集，离线可读。该字体派生自 Noto Sans SC，保留 SIL OFL 1.1 与来源摘要，见 backend/fonts。字体主要覆盖简体中文与常用拉丁字符，罕见字符应结合 HTML/JSON 核对。
- JSON 使用 schema_version=1.0，保存完整结构化快照，时间字段为 ISO 8601；HTML/PDF 时间显示为 Asia/Shanghai。
- SARIF 2.1.0 使用规则索引、相对仓库 URI、程序行号、代码证据与近似 codeFlows。误报以 accepted external suppression 保存，severity/confidence/review_status 分别保存在 properties 中。位置列号使用 UTF-8 字节的原始值保存在 byteColumn/byteEndColumn 中，避免误当作 Unicode SARIF 列号。SARIF 标准 region 使用行号定位。
- finding_type、severity、confidence、人工 status 和 AI verdict 分开保存。AI 路径仍属于待人工验证的静态候选，证据关联完整不代表漏洞已验证。
- 无发现的报告仍会提示当前选择范围及覆盖限制。

## 存储与资源边界

报告任务最多 2000 条发现、10000 条最近审核历史、100 次最近 AI 运行、1000 项 AI 分析和 200 条数据流展示。超出可截取的历史/数据流会在报告中明确提示，超过发现数则要求缩小筛选。快照上限 32 MiB，单格式产物 64 MiB，PDF 最多 1000 页，软/硬超时为 150/180 秒。

四种格式先写入独立临时目录，校验大小和 SHA256 后发布，再提交完成状态。部分失败不会作为已完成报告提供下载。任务状态为 queued/running/completed/failed，终态重复投递不重复生成。运行超过 5 分钟或排队超过 60 分钟的遗留任务在查询时检查并标记失败，允许重新生成。

下载和预览均校验文件大小、SHA256、存储键和文件类型。报告文件名由程序生成，下载附带 no-store/nosniff。报告包括代码及审核信息，应按内部审计资料管理。报告卷需纳入备份；异常硬终止可能留下未发布的临时目录，可在确认无活动报告任务后由管理员清理 reports 卷内的 .*.part 目录。当前不提供自动删除历史报告功能。

## 质量回归

安装 backend 的 test 依赖后，在源码根目录执行。

```bash
backend/.venv/bin/python -m pytest backend/tests
backend/.venv/bin/python scripts/evaluate-quality.py --output /tmp/quality-result.json --workers 2 --repeat 2
```

quality/suite.json 包含五语言正/负规则样本和跨文件数据流样本。评估记录规则候选 TP/FP/FN/TN、precision/recall、样本误报率、跨文件调用关联率，以及双线程重复扫描的指纹稳定性。基线保存在 docs/quality-baseline.json。样本是合成规则契约与有限数据依赖标签，不是企业真实漏洞基准，也不用于宣称通用检出率。

上下文测试检查精确字节范围、摘要、UTF-8 截断、预算、跨任务隔离、调用扩展和无关函数排除。Phase 5 将模块/类型头裁剪到第一个子定义之前，避免夹带无关方法体，并为方法补齐类型与模块头。

## 多任务并发验证

在隔离验证环境中运行两个 Scanner 执行槽，然后使用下面的脚本。它创建四个带唯一文件路径的合成项目、并行提交扫描，再生成四份报告，检查扫描时间重叠、发现/符号隔离和快照归属。会写入测试记录，建议使用独立测试部署。

```bash
backend/.venv/bin/python scripts/check-concurrency.py \
  --base-url http://127.0.0.1:8089 \
  --output /tmp/concurrency-result.json --require-overlap
```

默认部署仍为一个 Scanner 执行槽。可在测试用 Compose 覆盖文件中将 scanner-worker 命令设为 --concurrency=2，并将内存限制相应调至 2 GiB；验证后恢复原配置。报告与扫描使用同一 Worker 的不同队列，长报告会占用一个执行槽。

测试机可选传入 --duplicate-worker-container 容器名，脚本通过本地 Docker CLI 重放四个合成扫描任务 ID，检查 started/completed 事件和发现不重复。该选项仅供拥有测试机 Docker 管理权限的开发者使用，不向平台或模型开放 Docker 接口。

## 本地开发与依赖

沿用根目录 README 的 Docker 或 Python 3.12 / Node.js 24 开发流程。新增 Python 运行依赖 reportlab==5.1.3，测试依赖 pypdf==6.9.1；字体工具仅用于生成已提交字体，不是运行依赖。源码运行使用 backend/fonts 下字体，独立 wheel 安装需设置 AUDIT_PDF_FONT 指向可读字体；Docker 使用 /opt/audit-fonts。

本地报告目录通过 AUDIT_REPORT_ROOT 配置，默认 ./local-reports。Scanner Worker 需有写权限，API 只需读权限。源码启动 Scanner Worker 时使用 -Q scanner,reports。LLM 配置沿用 Phase 4。

## API

| API | 功能 |
| --- | --- |
| POST /api/v1/scans/{id}/reports | 创建异步四格式报告，参数 statuses、severities、include_ai |
| GET /api/v1/reports | 按 job_id/status 查询，limit/offset 分页 |
| GET /api/v1/reports/{id} | 状态、筛选、校验值、质量统计与限制 |
| GET /api/v1/reports/{id}/view | 带 CSP 的 HTML 在线预览 |
| GET /api/v1/reports/{id}/download/{format} | html/pdf/json/sarif 下载 |

Phase 6 动态验证仍为后续独立阶段，本阶段不提供漏洞利用或 Shell 执行。

## 交付验证

- 后端 88 项测试通过，包含中文 PDF 与代码缩进、SARIF 官方 Schema、HTML 转义、快照不变性、筛选、文件校验、失败清理、活动任务互斥、队列确认丢失和历史数据迁移。
- TypeScript 与 Vite 生产构建、Python 依赖检查、Alembic 模型一致性检查和 Compose 配置检查通过。
- 10 个规则正/负样本和 10 个跨文件数据流正/负样本通过双线程重复回归，规则指纹稳定。该合成基线的 TP/FP/FN/TN 与适用范围保存在 quality-baseline.json。
- 真实 PostgreSQL、Redis、Celery 两个执行槽下完成四个并行扫描和四份报告，观察到三个重叠扫描区间对。重放四个扫描任务 ID 后未产生重复发现或事件，跨任务数据隔离通过，记录见 concurrency-baseline.json。验证后恢复单 Scanner 执行槽。
- 浏览器完成扫描、Mock AI 调查、报告生成、sandbox 预览和四格式下载。PDF 通过文本提取与页面渲染检查，中文可读；预览无脚本执行或外部资源请求。升级迁移至 0005，历史任务、人工审核和模型模式保留。
