修复接管已在系统侧建立 Keystore 数据的应用后无法打开的问题（#28）。

- 按别名定位的请求（`get_key_entry` / `update_subcomponent` / `delete_key` / `grant` / `ungrant`）在拦截前先判定归属：OMK 没有该别名时不再阻断系统调用，改为保留 keystore2 的应答。接管前创建的系统密钥因此仍然可用，接管后新建的密钥仍由 OMK 提供。
- 无 scope 的 SOTER 查询恢复在解析失败时保留原 HAL 路径，不再把畸形缓冲变成 EINVAL。

已在 OnePlus（Android 15）上用 MyLink / 中银香港 / 八達通 验证：接管后三款应用均能通过 Application.onCreate，修复前 MyLink 报 AEADBadTagException、八達通报 UnrecoverableKeyException。已存在损坏现场的应用仍需用自身流程重置数据。
