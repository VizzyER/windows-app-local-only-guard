# Windows App Local-Only Guard

一个基于 Windows Filtering Platform（WFP）的轻量命令行工具。它可以把**指定的单个可执行文件**限制为仅访问本机回环地址，同时阻止该程序直接连接外网。

## 特点

- 仅作用于指定 EXE，不修改 Windows 全局防火墙配置。
- 同时覆盖 IPv4 / IPv6 的出站连接与出站传输层。
- 保留 `127.0.0.1` 和 `::1` 本机通信。
- 规则持久化，支持状态校验和完整移除。
- 使用确定性规则 ID，重复执行不会重复创建规则。
- 普通用户可读取状态，但添加和移除规则需要管理员权限。

## 环境要求

- Windows 10 / 11
- Windows PowerShell 5.1 或 PowerShell 7+
- 管理员终端（添加、移除或运行集成测试时）

## 构建

```powershell
pwsh -NoProfile -File .\Build.ps1
```

构建产物位于 `bin\LocalOnlyGuard.exe`。

## 使用

```powershell
# 阻止指定程序直接访问非回环网络
.\bin\LocalOnlyGuard.exe add "C:\Path\To\Application.exe"

# 检查四条规则是否完整
.\bin\LocalOnlyGuard.exe status "C:\Path\To\Application.exe"

# 移除该程序的规则
.\bin\LocalOnlyGuard.exe remove "C:\Path\To\Application.exe"
```

`status` 成功时返回退出码 `0`，规则不完整时返回退出码 `3`。

## 集成测试

测试会复制一个隔离探针，依次验证：外网基线可达、加规则后外联被拒绝、本机回环仍可用、其他程序不受影响、移除规则后外联恢复、全局防火墙配置未变化。

```powershell
pwsh -NoProfile -File .\Test-NetworkGuard.ps1
```

测试结果写入本机的 `artifacts\network-guard-tests.json`，该目录不会提交到 Git。

## 边界

- 规则按可执行文件路径匹配，不自动覆盖它启动的其他子进程。
- 通过本机代理访问网络仍属于回环通信，不在本工具的阻断范围内。
- 程序升级或移动路径后，应先移除旧路径规则，再为新路径添加规则。

## 许可证

MIT

