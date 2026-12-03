修复 SOTER 在重启后首次扫描时未接管本地身份的问题。

- 开机后主动拉起 SOTER host（deviceidle 白名单 + start-service，必要时经 su 域），客户端首次调用前 payload 已注入。
- 未注入完成前使用更短的轮询间隔，注入完成后恢复常态，避免常驻开销。
- Binder 线程首个无 scope 事务中的 hasAsk/hasAuth 查询按请求携带的调用方 uid 本地应答，其余事务仍走原厂 HAL。
