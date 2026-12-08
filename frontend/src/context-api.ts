export interface CodeSymbol {
  id: string
  file_id: string
  file_path: string
  parent_id: string | null
  name: string
  qualified_name: string
  language: string
  kind: string
  signature: string
  line: number
  end_line: number
  column: number
  end_column: number
  start_byte: number
  end_byte: number
  parameters: string[]
  is_definition: boolean
}

export interface CodeRelation {
  id: string
  file_path: string
  source_id: string
  target_id: string | null
  target_name: string
  kind: string
  resolution: string
  candidates: string[]
  security_role: string | null
  security_category: string | null
  line: number
  column: number
  end_line: number
}

export interface DataFlow {
  id: string
  category: string
  symbol_id: string
  status: string
  precision: string
  source: CodeRelation
  sink: CodeRelation
  path: CodeRelation[]
  sanitizer_contexts: string[]
}

export interface RepositoryContext {
  text: string
  estimated_tokens: number
  token_budget: number
  estimator: string
  depth: number
  truncated: boolean
  snippets: {
    symbol_id: string
    qualified_name: string
    file_path: string
    line: number
    end_line: number
    sha256: string
    reason: string
    content: string
    truncated: boolean
  }[]
  relations: CodeRelation[]
  warnings: string[]
}

export const symbolKinds: Record<string, string> = {
  module: '模块', class: '类', struct: '结构体', interface: '接口',
  enum: '枚举', function: '函数', method: '方法',
}

export const resolutionLabels: Record<string, string> = {
  resolved: '已解析', entry_parameter: '路由输入参数', declared_type: '声明类型候选', ambiguous: '目标不唯一',
  external: '外部或未解析', dynamic: '动态表达式', shadowed: '名称被覆盖', local: '局部引用',
}
