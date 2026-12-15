# CodeAgent Web 代码审阅

平台接收代码 ZIP，建立项目画像，并按用户指定的已知事项或编码约定做源码核对、独立复核和报告。模型调用使用内网的 CodeAgent CLI。整个审阅流程无需静态扫描结果。

## 内网部署

使用已有的 x86_64 Docker 镜像和 CodeAgent 登录目录。离线 ZIP 内有前端构建产物、应用源码和数据库迁移，无镜像层及凭据。默认复用 `offline-42b1d76f3038` 的 backend、frontend、postgres 和 redis 镜像。如果本机标签不同，在 `.env` 填 `REVIEW_BACKEND_IMAGE`、`REVIEW_FRONTEND_IMAGE`、`REVIEW_POSTGRES_IMAGE` 和 `REVIEW_REDIS_IMAGE`。后端运行时需要 Python 3.12 及原平台依赖，兼容性以上述标签为基准。

先把包放到内网中转目录，再在数据盘单独部署。

```bash
cd /data_disk/w00918904/sn0w1e
curl -fSL http://10.169.61.148:9999/sn0w1e-web-review.zip -o sn0w1e-web-review.zip
python3 -m zipfile -e sn0w1e-web-review.zip .
cd sn0w1e-web-review
chmod -R a+rX backend frontend
cp -n .env.example .env
chmod 600 .env
```

在 `.env` 设置 `POSTGRES_PASSWORD`、`AUDIT_CODEAGENT_KEY`、`AUDIT_CODEAGENT_IMAGE` 和 `R0_CAC_DIR`。桥接密钥使用独立随机值，至少 32 字符，可以用 `openssl rand -hex 32` 生成。登录目录使用此前内网已验收的实际路径，UID 10001、权限 700。使用专用登录目录，避免和独立 R3 命令行同时写入。同一 Compose 项目运行一个审阅 worker。使用 `AUDIT_ACCESS_POLICY` 配置操作员和审核员权限，空值使用旧平台的本地共享模式。局域网访问前配置访问权限。两套应用同机运行时可在 `.env` 给新版指定不同的 `AUDIT_PORT`，例如 8090。离线包将数据写到解压目录下的 data，原有部署无需清理。首次启动前以 root 创建应用存储目录。

```bash
install -d -m 700 -o 10001 -g 10001 data/uploads data/reports
mkdir -p data/postgres data/redis
docker compose --profile live-review config --quiet
docker compose --profile live-review up -d --no-build --pull never
docker compose --profile live-review ps
docker compose logs --tail 80 review-worker codeagent
```

不使用 `--profile live-review` 也可以启动页面并验证模拟流程，模拟结果不能用于人工裁决。Compose 只在启用真实运行配置时接入登录目录。桥接服务无对外发布端口，使用私有网络和独立密钥。它不能访问 PostgreSQL、业务上传卷或审核记录。CodeAgent 用户配置可能包含 hooks 和历史留存，使用前核实专用账号的配置。源码 ZIP 只做流式读取，作业不执行代码，也不生成利用验证资料。

## 页面流程

1. 在「新建代码审阅」上传不超过 32 MiB 的 ZIP，选择真实模式或模拟模式。
2. 项目画像只使用文件数量、后缀、归档大小等信息。完成后页面进入「等待指定范围」。
3. 填写架构约定及要复核的已知控制项，为每项选择 SKILL 条款并标注文件与行号。路径从 ZIP 根目录算起。最多 12 项，每项最多 4 段，每段最多 120 行。确认这些材料可以提交给企业模型，再启动审阅。
4. 任务详情按阶段展示产物、运行状态和结果。报告列出明确偏差、待核实和符合，提供引用行、反证和整改建议。报告可直接在页面查看，亦可导出 JSON。
5. 有审核权限的人员对偏差或待核实项填写备注，可确认、标误报、要求补证或重新打开。记录追加保存，模型没有修改接口。

## 阶段契约

| 阶段 | 输入 | 输出 |
| --- | --- | --- |
| 项目画像 | 归档清单统计 | 概况与未知项 |
| 信任边界 | 人工架构说明、清单统计 | 边界、假设和未知项 |
| 审阅计划 | 已授权控制项及上游产物 | 原任务范围和补证建议 |
| 控制项审阅 | SKILL 单条知识、控制要求和指定片段 | 判断、依据、限制、整改和引用 |
| 独立复核 | 新会话、同一批准片段和上一阶段主张 | 反证说明、确认或争议及引用 |
| 归并与反思 | 每条控制项的判读与复核摘要 | 共性控制和缺口，不改判 |
| 报告与裁决 | 结构化数据及独立审核记录 | 在线报告、JSON 导出和审核历史 |

独立提示词位于 `backend/app/code_review/prompts/`，报告规范用于程序渲染。模型回执按 Schema 与实际行 ID 验证。格式错误在同会话纠正一次。单项证据或输出错误保留为缺口，其余继续。任务状态按步骤提交到 PostgreSQL。取消后在途调用可能在超时前完成，回执不会写入已取消任务。异常退出后的未知调用不会自动重放，用户从页面发起恢复。服务间失败时使用状态和错误码排查。版本变更会阻止检查点混用提示词，可恢复同版本应用后再继续。

## 本版边界

- 项目画像按文件清单生成，框架入口识别和产品信任边界来自人工提供的材料。页面范围是审阅授权和覆盖的依据。
- 自动发现未知漏洞、全项目业务函数覆盖和自主追踪、动态验证、基于实际测试的风险定级均未实装。现有 Scope、阶段适配器、证据契约和报告结构支持追加防御性审阅能力。
- 在线报告与 JSON 面向本流程。历史报告、旧任务和旧审核仍用历史页面。旧扫描的执行默认关闭。
- 真实 CodeAgent 能力以企业内网执行结果为准。使用用户已有镜像与登录目录，无新镜像构建步骤。
