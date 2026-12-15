export const stages: Record<string, string> = {
  profile: '项目画像', boundaries: '信任边界', plan: '审阅计划', assess: '控制项审阅',
  challenge: '独立复核', reflection: '归并与反思', report: '报告',
}
export const states: Record<string, string> = {
  queued: '等待执行', running: '执行中', awaiting_scope: '等待指定范围', completed: '已完成',
  partial: '部分完成', failed: '执行失败', interrupted: '执行中断', cancelled: '已取消',
}
export const outcomes: Record<string, string> = {
  confirmed: '已确认', false_positive: '误报', needs_info: '需要补证', pending: '待人工审核',
  deviation: '明确偏差', conforms: '符合', uncertain: '待核实',
  unavailable: '未判读', simulated: '模拟结果',
}
export interface JobSummary {
  id: string; project: string; status: string; stage: string; simulation: boolean;
  created: number; updated: number; error: string | null;
}
export interface Span { path: string; start: number; end: number }
export interface Control { id: string; title: string; rule: string; requirement: string; scope: Span[] }
export interface ReviewedControl extends Control {
  disposition: string;
  assess_error?: string;
  challenge_error?: string;
  assessment?: { verdict: string; basis: string; limitation: string; recommendation: string; references: string[] };
  challenge?: { verdict: string; counterpoint: string; references: string[] };
  evidence?: Record<string, { path: string; line: number; sha256: string }>;
  history: { verdict: string; reviewer: string; note: string; created: number }[];
}
export interface JobDetail extends JobSummary {
  stages: string[];
  inventory?: { file_count: number; unpacked_bytes: number; extensions: Record<string, number> };
  documents: Record<string, Record<string, string | string[]>>;
  controls: ReviewedControl[];
  archive_sha256: string;
  receipts: number;
}
