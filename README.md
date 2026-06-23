# VT 样本监控机器人说明

这是一个单文件 Python 工具，用于定时或手动查询 VirusTotal 样本检测结果，并通过飞书机器人和邮箱发送告警。所有数据都通过本地 JSON 文件保存，不使用数据库。

> 重要说明：持续监测需要先将样本上传到 VirusTotal 平台，以便获得准确、完整的检测结果。

## 功能

- Web 管理界面
- 飞书机器人通知
- 邮箱通知
- 多收件邮箱配置
- 样本添加、删除、备注标记
- 手动检查样本
- 定时检查样本
- 本地保存最近一次检测结果
- 邮箱通知可按杀软厂商过滤

## 运行

默认启动：

```bash
python3 vt_monitor_bot.py
```

指定 Web 端口：

```bash
python3 vt_monitor_bot.py -port 8090
```

指定登录路由：

```bash
python3 vt_monitor_bot.py -port 8090 -login-path my-login
```

启动后会在命令行输出随机或指定的登录地址，例如：

```text
[*] Web UI listening: 0.0.0.0:8090
[*] Web login URL: http://127.0.0.1:8090/login-xxxx
[*] Remote login URL: http://<server-ip>:8090/login-xxxx
```

必须先访问登录地址，服务端会生成 Cookie。未登录时直接访问端口或 API 会返回空 `404`。

## 日志

重定向日志：

```bash
python3 vt_monitor_bot.py -port 8090 > output.log 2>&1
```

实时查看：

```bash
tail -f output.log
```

脚本已设置行缓冲，重定向到文件后日志也会及时刷新。

## Web 管理

Web 默认监听：

```text
0.0.0.0
```

如果 `config.json` 里配置了 `web.host`，则优先使用配置值。

Web 侧边栏包含：

- 首页
- 检测结果
- 全局配置
- 飞书机器人
- 邮箱通知

首页包含：

- 概览
- 样本管理

## 配置文件

主配置文件为：

```text
config.json
```

示例：

```json
{
  "vt_api_key": "",
  "web": {
    "enabled": true,
    "host": "0.0.0.0",
    "port": 8080
  },
  "scheduler": {
    "check_interval_hours": 6
  },
  "feishu": {
    "enabled": false,
    "app_id": "",
    "app_secret": ""
  },
  "email": {
    "enabled": true,
    "smtp_host": "smtp.qq.com",
    "smtp_port": 465,
    "use_ssl": true,
    "use_starttls": false,
    "verify_ssl": false,
    "username": "example@qq.com",
    "password": "邮箱授权码",
    "from_addr": "example@qq.com",
    "subject_prefix": "[VT告警]",
    "notify_engines": []
  }
}
```

## 数据文件

### 样本文件

样本保存在：

```text
samples.json
```

示例：

```json
[
  {
    "name": "loader.dll",
    "hash": "e00789b968d79e12a39a6616a0d5c347",
    "note": "客户A/高优先级",
    "added_at": "2026-06-23T10:00:00",
    "handled": false,
    "last_check": null,
    "last_detection": 0,
    "last_status": "pending",
    "last_error": null
  }
]
```

`note` 用于保存样本别名、来源、分组或其他标记。

### 检测结果文件

检测结果保存在：

```text
result.json
```

只保存检出的杀软厂商，不保存未检出的完整引擎列表。

示例：

```json
[
  {
    "name": "loader.dll",
    "hash": "e00789b968d79e12a39a6616a0d5c347",
    "note": "客户A/高优先级",
    "checked_at": "2026-06-23T10:30:00",
    "status": "detected",
    "malicious": 2,
    "total": 72,
    "stats": {
      "malicious": 2,
      "undetected": 70
    },
    "detections": [
      {
        "engine": "Sangfor Engine Zero",
        "engine_cn": "深信服 Engine Zero",
        "engine_display": "Sangfor Engine Zero [深信服 Engine Zero]",
        "category": "malicious",
        "result": "Trojan.Win32.Save.a"
      }
    ],
    "not_found": false,
    "error": null
  }
]
```

### 飞书通知目标

飞书通知目标保存在：

```text
notify_targets.json
```

机器人在私聊、群聊订阅时会自动记录通知目标。

### 邮箱收件人

收件邮箱保存在：

```text
emails.json
```

示例：

```json
[
  {
    "address": "soc@example.com",
    "name": "SOC",
    "enabled": true,
    "created_at": "2026-06-23T10:00:00"
  }
]
```

## 定时检查

检查间隔在 Web 的 `全局配置` 中配置，单位为小时。

配置字段：

```json
{
  "scheduler": {
    "check_interval_hours": 6
  }
}
```

保存后无需重启，调度线程会自动读取新间隔。

## 邮箱通知

邮箱通过 SMTP 发送，不需要自己拥有域名。推荐使用邮箱服务商提供的 SMTP 授权码。

QQ 邮箱常用配置：

```json
{
  "smtp_host": "smtp.qq.com",
  "smtp_port": 465,
  "use_ssl": true,
  "use_starttls": false,
  "verify_ssl": false,
  "username": "example@qq.com",
  "password": "邮箱授权码",
  "from_addr": "example@qq.com"
}
```

如果使用 587 端口：

```json
{
  "smtp_host": "smtp.qq.com",
  "smtp_port": 587,
  "use_ssl": false,
  "use_starttls": true,
  "verify_ssl": false
}
```

### 厂商过滤

`email.notify_engines` 用于配置哪些杀软厂商检出后才发送邮件。

不选择厂商：

```json
"notify_engines": []
```

表示任意厂商检出都会发送邮件。

选择厂商：

```json
"notify_engines": [
  "Sangfor Engine Zero",
  "Microsoft"
]
```

表示只有这些厂商检出时才发送邮件。

推送内容只包含检出的厂商，并会突出显示配置中选中的重点厂商：

```text
重点关注厂商: Sangfor Engine Zero [深信服 Engine Zero]
命中重点厂商: 1 个

恶意检出详情:
- [重点] Sangfor Engine Zero [深信服 Engine Zero]: Trojan.Win32.Save.a
```

## 飞书机器人

如果需要启用飞书机器人，需要安装飞书 SDK：

```bash
pip install lark-oapi
```

然后在 Web 的 `飞书机器人` 页面配置：

- App ID
- App Secret
- 开启飞书机器人通知

飞书聊天命令：

```text
list
add 名称 哈希 [备注]
del 哈希
check
notify
subscribe
help
```

示例：

```text
add loader.dll e00789b968d79e12a39a6616a0d5c347 客户A/高优先级
```

## 手动检查

Web 首页可以：

- 检查所有样本
- 检查单个样本

如果手动检查发现检出：

- 会更新 `samples.json`
- 会写入 `result.json`
- 如果邮箱通知开启且命中厂商过滤，会发送邮件
- Web 会显示邮件发送成功、失败、过滤跳过数量

## 常见问题

### 直接访问端口没有响应

这是正常行为。必须访问启动日志里打印的登录 URL，例如：

```text
http://127.0.0.1:8090/login-xxxx
```

未登录直接访问 `/` 或 `/api/state` 会返回空 `404`。

### SMTP 证书验证失败

如果出现：

```text
CERTIFICATE_VERIFY_FAILED
```

可能是代理、安全网关或安全软件做了 TLS 拦截。可以在邮箱配置中关闭：

```json
"verify_ssl": false
```

### DH_KEY_TOO_SMALL

如果出现：

```text
DH_KEY_TOO_SMALL
```

脚本在关闭 `verify_ssl` 时会启用兼容 TLS 参数。如果仍失败，建议：

- 检查代理或安全软件
- 改用 `587 + STARTTLS`
- 换一个 SMTP 网络环境测试

## 文件清单

```text
vt_monitor_bot.py      主程序
config.json            主配置
samples.json           样本配置与状态
result.json            最近一次检测出的结果
notify_targets.json    飞书通知目标
emails.json            邮箱收件人
```
