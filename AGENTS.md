---
description: AuditGuard Agent 项目全局默认工程规范与编码前架构门禁规则
---

# AuditGuard Agent 项目全局默认规则

本文件对 `auditguard-agent` 工作区及其所有子目录**全局默认生效（Always-On）**。

## 1. 默认编码前四步架构门禁（强制左移）

- **强制触发时机**：凡在本项目中进行**新项目/新里程碑立项、新功能/新 PR 启动、核心模块重构、或引入新的外部依赖**，**必须在编写/修改业务代码或下发编码指令之前**，先读取并严格执行项目技能 [`pre-code-arch-gate`](./.agents/skills/pre-code-arch-gate/SKILL.md)（其源规范与活文档位于 [`docs/architecture_checklist.md`](./docs/architecture_checklist.md)）。
- **必停裁决铁律**：
  1. 严禁“静默裁剪”任何成熟防线，严禁用静态模板替代针对当前代码上下文的动态推导；
  2. 必须先输出 **第一步（6 维架构体检）→ 第二步（双层事前验尸）→ 第三步（架构师显式裁决表）**，并**暂停等待用户拍板确认**后，方可进入编码与第四步（双层动态测试矩阵 + 活文档回归避坑库回写）。
- **豁免边界**：纯只读代码浏览与答疑、不改变代码行为的纯文档/注释错别字微调、或仅运行既有测试/评测命令时，无需启动门禁。

## 2. 项目虚拟环境（`.venv`）默认执行规范

- 本项目所有 Python 脚本执行、依赖检查、单元测试与评测运行，**默认必须使用本项目虚拟环境 `.venv`**：
  - Python 解释器：`.\.venv\Scripts\python.exe`
  - 代码规范门禁：`.\.venv\Scripts\ruff.exe check src/ tests/ evals/ scripts/`
  - 静态类型门禁：`.\.venv\Scripts\python.exe -m pyright src/`（`src/` 必须保持 0 errors；**严禁使用 `# type: ignore` 敷衍屏蔽类型错误**）
  - 单元测试门禁：`.\.venv\Scripts\python.exe -m pytest`
- 严禁调用系统全局 Python 安装包，未经编码前架构门禁（第六维：造轮子 vs. 成熟生态）对比与用户拍板，禁止向 `pyproject.toml` 或 `.venv` 新增第三方依赖。
