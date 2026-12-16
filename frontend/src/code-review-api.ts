export const stages: Record<string, string> = {
  profile: '项目画像', boundaries: '信任边界', plan: '审阅计划', prepare: '生成工作项', assess: '初审',
  challenge: '问题复核', reflection: '结果汇总', report: '报告', compliance: '安全规范合规报告', limitations: '阶段缺口',
}
export const states: Record<string, string> = {
  queued: '等待执行', running: '执行中', awaiting_scope: '等待指定范围', completed: '已完成',
  partial: '部分完成', failed: '执行失败', interrupted: '执行中断', cancelled: '已取消',
}
export const outcomes: Record<string, string> = {
  supported: '证据支持', insufficient: '材料不足', disputed: '有反证', confirmed: '已确认', false_positive: '误报', needs_info: '需要补证', pending: '待人工审核',
  deviation: '明确偏差', conforms: '符合', uncertain: '待核实',
  unavailable: '未判读', simulated: '模拟结果',
}
export interface JobSummary {
  id: string; project: string; status: string; stage: string; simulation: boolean;
  created: number; updated: number; error: string | null; mode?: 'project' | 'targeted';
}
export interface Span { path: string; start: number; end: number }
export interface Control { id: string; title: string; rule: string; requirement: string; scope: Span[] }
export interface ReviewedControl extends Control {
  disposition: string; bucket?:string; nature?:string; topic?:string; receipt?:boolean; display_title?:string
  location?:{file:string;path:string;label:string;primary_refs:string[]}
  delivery?:string; delivery_basis?:string; policy_version?:string; policy_hash?:string
  partial_scope?:boolean; auxiliary_excerpts?:number
  confidence?:number|null; review_error?:string|null
  before_recovery?:{error?:string}

  assess_error?: string;
  challenge_error?: string;
  assessment?: { related_note?:string; verdict: string; basis: string; limitation: string; recommendation: string; references: string[] };
  challenge?: { verdict: string; confidence:number; counterpoint: string; references: string[] };
  evidence?: Record<string, { path: string; line: number; sha256: string }>;
  history: { verdict: string; nature?:string;feedback?:string; review_seconds?:number; reviewer: string; note: string; created: number;
             rating?: { vector: string; score: number; severity: string } }[];
}
export interface JobDetail extends JobSummary {
  knowledge?:{security?:string; enterprise?:string; mandatory?:string[]; titles?:Record<string,string>; source:string; version?:string; sample_suite:string}
  edition?:string; encoding?:string; versions?:{skill:string;prompts:Record<string,string>}
  progress?:{summaries:Record<string,string>;states:Counts;total:number;assessed:number;challenged:number;coverage_gaps:number;review:{required_units:number;not_required_units:number;issues:number;completed:number;blocked:number;pending:number};entered:number}
  stages: string[];
  inventory?: { file_count: number; unpacked_bytes: number; extensions: Record<string, number> };
  documents: Record<string, Record<string, string | string[]>>;
  controls: ReviewedControl[];
  archive_sha256: string;
  receipts: number;
  compliance?: Record<string, {
    planned: number; checked: number; gaps: number; deviations?: number; uncertain?: number;
  }>;
  coverage?: { files: Record<string, number>; bytes: Record<string, number>; total_files: number; total_bytes: number };
}

export interface ReviewFile {
  id: string; path: string; status: string; reason: string | null; size: number;
}
export interface PlannedModule {
  id: string; label: string; profile: { files: number; eligible: number };
  plan: { rules: string[]; reason: string; priority: string } | null;
}
export interface ReviewPage<T> { items: T[]; has_more: boolean }
export const coverageStates: Record<string, string> = {
  pending: '待分配', ready: '审阅中', reviewed: '已完成初审', needs_info: '待补证',
  blocked: '受阻', excluded: '已排除', simulated: '模拟',
}

export interface CallEntry {
  id:string; stage:string; unit_id?:string; status:string; error?:string; started:number; elapsed_ms?:number; kind:string
  metrics:Record<string, string|number|boolean|Record<string,number>>
}
type Counts = Record<string,number>
export interface Runtime extends ReviewPage<CallEntry> {
  total:Counts; stages:Record<string,Counts>; limits:Counts
}
export interface Distribution {
  total:number; manual:Counts; buckets:Counts; confirmed_security:number; unclassified_confirmations:number; natures:Counts; feedback:Counts
  human_outcomes:Record<string,Counts>
  human_seconds:number; timed_reviews:number; more_groups:boolean
  common:{rule:string;limitation:string;count:number;sample:string}[]
}
export interface Gap {
  id:string; path:string; start:number; end:number; reason:string; step:string; retryable:boolean
  limitation?:string; coverage?:string; note?:string
}
export const reasonLabels:Record<string,string>={
  no_progress:'等待有效输出超时', deadline:'达到单次调用时限', auth_error:'请在专用登录目录重新登录客户端',
  zip_name_ambiguous:'文件名编码有歧义，请重新上传并选择实际编码', zip_encoding_invalid:'所选编码无法解码全部路径',
  zip_path_invalid:'压缩包路径无效或重名', private_or_generated_path:'私有或生成文件',unsupported_type:'未支持的类型',
  assessment_incomplete:'初审材料不足',contract_invalid_evidence_reference:'复核引用超出本条材料或重复',contract_invalid_confidence_missing:'缺少复核置信度',contract_missing_observation:'缺少本条意见',scope_citation_changed:'快照引用已变化',work_units_incomplete:'部分片段未完成',
  cac_mount_missing:'未挂载 CodeAgent 登录目录',cac_permissions_invalid:'CodeAgent 登录目录权限不符',cac_empty_or_inaccessible:'登录目录为空或不可读',
  codeagent_timeout:'桥接响应超时，请核对调用记录',codeagent_unreachable:'客户端连接中断，检查桥接服务后恢复',
  codeagent_protocol:'桥接返回格式异常', contract_invalid_json:'回执 JSON 无效，纠正后仍无法解析',
  bridge_answer_limit:'回执超过客户端长度限制',low_storage:'数据盘剩余空间不足',
  rate_limited:'服务限流', call_budget_exhausted:'调用次数达到预算',time_budget_exhausted:'调用时间达到预算',
  codeagent_busy:'客户端忙，请稍后恢复',codeagent_connect_failed:'无法连接 CodeAgent',low_space:'可用磁盘不足',
  policy_resource_invalid:'规范资源不可用',policy_skill_section_missing:'规范章节不完整',policy_language_missing:'缺少语言规范',
  workflow_version_changed:'版本已变化，请恢复原版本处理', receipt_lost:'运行中断，检查点已保留',
}
export function explain(code?:string|null){return code ? (reasonLabels[code] ? reasonLabels[code]+' · '+code : code) : ''}
export const buckets:Record<string,string>={deviation:'证据支持',uncertain:'材料不足',disputed:'有反证',waiting:'正在等待复核',unfinished:'复核未完成',unknown:'状态待核对'}
export const deliveryNames:Record<string,string>={product:'产品代码',build:'CI / 构建',test:'测试 / 示例',unknown:'归属待核实'}
export const natures:Record<string,string>={candidate:'漏洞候选',standard:'规范偏差',functional:'功能问题',unknown:'性质待定',vulnerability:'人工确认漏洞'}
export const feedbacks:Record<string,string>={corrected:'纠正了初判',clarified:'补充了依据',unchanged:'无明显变化',unknown:'无法判断'}
