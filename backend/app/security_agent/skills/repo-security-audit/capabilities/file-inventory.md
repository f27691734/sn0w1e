# File Inventory

## Objective

建立全量文件资产清单。

## Requirements

所有纳入范围的文件必须有稳定 File ID。

记录：

- file_id
- path
- language
- extension
- component_id
- file_type
- size
- content_hash
- supported
- inventory_status
- exclusion_reason

不得因低风险直接跳过文件。

第三方代码、生成代码和二进制文件可以根据范围策略分类，但必须记录。

## Output

完整 File Inventory。

不得仅返回文件数量。
