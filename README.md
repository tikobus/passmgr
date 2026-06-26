# passmgr — 主机绑定的密码管理器

用 Go 实现的命令行密码管理器。加密密钥由三部分派生，使密文**绑定主机**：换一台机器后旧密文无法解密。

## 核心安全模型

加密密钥三要素（缺一不可）：

1. **userid** — 调用方传入
2. **本机特征** — macOS `IOPlatformUUID` / Linux `/etc/machine-id` / Windows `MachineGuid`
3. **固定 salt** — 编译进程序的常量

派生流程（双层密钥 KEK/DEK）：

```
machineKey = SHA-256(本机特征)
masterKey  = Argon2id(userid || machineKey, fixedSalt)   ← 绑定主机
DEK        = 随机 32 字节                                  ← 真正加密数据
DEK_local  = AES-256-GCM(masterKey, DEK)                  ← 落盘
```

- 换主机 → `本机特征` 变 → `masterKey` 变 → 解不开 `DEK_local` → **数据不可用**。
- **machine-id 为空/无效（全零、过短）→ 拒绝初始化，系统不可用。**

## 导出 / 恢复（唯一跨机通道）

```
DEK_recovery = AES-256-GCM(recoveryKey, DEK)
recoveryKey  = Argon2id(SHA-512(恢复密钥文件), 随机salt)
```

- 恢复密钥是**文件**，长度强制 **≥ 4096 字符**（`--gen-recovery-key` 自动生成约 5464 字符）。
- 恢复时校验新主机 machine-id，用新主机 `masterKey` 重新封装 DEK。

## 用法

```bash
go build -o passmgr ./cmd/passmgr

passmgr init    --userid alice
passmgr gen     --userid alice --site https://github.com --keyword git --user me [--mode derived|random] [--len 20] [--no-symbols]
passmgr query   --userid alice --term git
passmgr update  --userid alice --id <entryID>
passmgr export  --userid alice --out backup.json --gen-recovery-key recovery.key
passmgr restore --in backup.json --recovery-key-file recovery.key
```

vault 默认路径：`~/.passmgr/vault.json`（权限 0600）。

## 两种密码模式

- `derived`（默认）：密码由 `DEK + 站点 + 关键字 + 版本号` 确定性派生，不落盘密文；`update` 递增版本号即得新密码。
- `random`：随机生成，以 AES-GCM 密文存储。

## 已知权衡

- 备份/库文件中**密码均为密文**，但站点/关键字/账号等**元数据为明文**（便于查询）。如需元数据加密可后续增强。
- 恢复密钥文件丢失 → 换机后数据**永久不可恢复**，务必离线多副本保管。
- 固定 salt 可被逆向，安全性主要依赖 userid + 本机特征。

## 测试

```bash
go test ./...
```

覆盖：machine-id 为空拒绝初始化、换主机解密失败、4095 字符恢复密钥被拒、跨机导出→恢复成功、错误恢复密钥失败、确定性派生一致性等。
