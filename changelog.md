修复 ColorOS 17 系统导致的一些问题，并新增 SOTER 调用次数显示。

- 密钥证明：AAID 改由 injector 在 keystore2 进程内解析后随请求传给 KeyMint，修复 ColorOS 17 / Android 17 上生成带 attestation challenge 的密钥报 SYSTEM_ERROR 的问题；获取失败时改为返回可重试的 GET_ATTESTATION_APPLICATION_ID_FAILED。
- 诊断：Binder 服务查找失败不再被折叠成 NameNotFound，日志保留真实原因。
- 隐藏 StrongBox：「重启设备」由软重启改为整机重启，Magisk 环境下也能正常执行。
- 应用页：每个应用行显示 SOTER 调用次数（HAL / 服务两条路径，按调用方 UID 累计，跨 keymint 重启保留）。
- 应用页：「自动添加新应用包名」从更多菜单移到列表顶部，改为常驻开关。
- 其它：修正 KEY_ID 改为有符号 64 位后遗留的过期单测，并按新版 clippy 调整上游遗留写法。

安装：Magisk / KernelSU / APatch 直接刷入本 zip，重启生效。arm64-v8a。
