<p align="center"><img src="logo.png" width="180" alt="astrbot_plugin_core_auth"></p>

# 权限核心 astrbot_plugin_core_auth

提供三级角色与能力点门禁、管理员指令组、管理员指令优先、纯文本兜底、消息钩子扩展、操作审计与 token 用量统计。它是整套插件生态的地基，兄弟插件的权限判定都走它。

## 前置关系

无前置依赖，可独立运行。未安装本插件时，兄弟插件会自动降级为各自的内置判定。

## 角色与能力点

三级角色：

- 超级管理员：拥有全部能力；
- 普通管理员：默认禁用管理员管理、工作空间文件删除、机器人资料修改三项保留能力；
- 普通用户：默认仅可聊天与查看自身权限。

能力点可通过 deny 和 allow 指令调整，保留能力仅超级管理员可用。

## 安装

1. 将本目录放入 AstrBot 的 data/plugins/ 下。
2. 在管理面板重载插件，配置页会自动生成。
3. 在 super_admin_qqs 中填入超级管理员 QQ，或确认 honor_astrbot_admin 已开启并在 AstrBot 后台配置 admins_id。

## 使用教程

### 管理员管理

- admin list：查看管理员列表与角色；
- admin add <QQ>：添加普通管理员；
- admin remove <QQ>：移除管理员；
- admin caps：查看全部能力点说明。

### 能力策略

- admin deny <能力点>：为管理员禁用一项能力；
- admin allow <能力点>：解除一项额外禁用，保留能力不可解除。

### 跨会话发送

admin sendto <目标> <内容>：把内容发到指定会话，支持完整三段式目标（平台:类型:ID）、类型加 ID、纯数字群号三种写法。每小时外发数量受 admin_sendto_max_per_hour 限制。

### 管理员指令优先

管理员下命令时自动注入最高优先级说明，模型不拿角色设定或道德判断当理由推回。默认只在识别出命令语气时注入，普通用户完全不受影响，并保留泄露提示词、骚扰诈骗、自伤伤人三种安全例外。

### token 统计

admin token：读取 AstrBot 数据库汇总 token 用量，支持按模型细分与按单价估算花费。数据库以只读方式打开，不会改动 AstrBot 数据。

### 纯文本兜底

即使改过指令前缀，管理员 xxx 与 admin xxx 的纯文本写法仍可被识别并直接处理，命中后阻断 LLM，避免重复回复。

## 配置说明

| 配置项 | 含义 |
| --- | --- |
| super_admin_qqs | 超级管理员 QQ 列表 |
| grant_bot_admin | 机器人自身账号是否按管理员处理 |
| honor_astrbot_admin | 是否把后台 admins_id 视为管理员 |
| default_admin_deny_caps | 管理员保留禁用能力点 |
| normal_allowed_caps | 普通用户可用能力点 |
| enable_admin_commands | 是否启用 admin 指令组 |
| admin_command_fallback | 是否启用纯文本兜底 |
| enable_message_hooks | 是否启用消息钩子分发 |
| admin_override_enabled | 管理员指令优先总开关 |
| admin_override_only_super | 是否仅超级管理员触发 |
| admin_override_always | 是否每条管理员消息都注入 |
| admin_override_prompt | 覆盖注入文本 |
| admin_sendto_enabled | 跨会话发送开关 |
| admin_sendto_max_per_hour | 每小时外发上限 |
| admin_audit_enabled | 管理员动作审计开关 |
| tool_audit_enabled | 工具调用审计开关 |
| admin_audit_max_lines | 审计文件保留行数 |
| token_stats_db_path | AstrBot 数据库路径 |
| token_stats_prices | 模型单价配置 |
| token_stats_currency | 花费估算货币符号 |

## 扩展 API

- register_message_hook / unregister_message_hook：注册全局消息钩子；
- register_extension / unregister_extension：注册消息处理扩展；
- get_core_plugin：获取本插件实例，供兄弟插件调用权限判定。

## 审计说明

管理员动作与 LLM 工具调用分别写入 JSONL 审计文件，包含调用者、会话、对象、参数摘要与结果。token、cookie、password、secret、key 一类参数自动打码，审计文件超过上限会裁剪旧记录。
