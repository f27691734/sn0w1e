# Component Mapping

## Objective

建立仓库组件地图。

## Procedure

1. 分析目录结构。
2. 识别模块边界。
3. 识别包和服务。
4. 分析依赖声明。
5. 识别构建单元。
6. 识别模块之间的声明性依赖。

## Output

每个组件记录：

- component_id
- name
- path
- language
- framework
- responsibility
- dependencies
- build_unit
- evidence_sources

不要通过目录名称直接断言组件实际职责。
