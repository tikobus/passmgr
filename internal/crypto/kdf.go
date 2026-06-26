package crypto

import (
	"crypto/sha256"
	"crypto/sha512"

	"golang.org/x/crypto/argon2"
)

// Argon2id 参数。提高 memory/time 可增强抗暴力破解能力。
const (
	argonTime    = 3
	argonMemory  = 64 * 1024 // 64 MB
	argonThreads = 4
	keyLen       = 32 // AES-256
)

// fixedSalt 是编译进程序的固定 salt（密钥三要素之一）。
// 注意：salt 可被逆向获取，安全性主要依赖 userid + 本机特征，salt 仅作辅助熵。
var fixedSalt = []byte("passmgr/v1/fixed-salt/3f9a1c2e-d4b7-4e8a-9f10-7c6b5a4d3e2f")

// DeriveMasterKey 用三要素派生主机绑定的 masterKey：
//  1. 传入的 userID
//  2. 本机特征（machineKey）
//  3. 固定 salt
//
// 任一要素变化都会导致 masterKey 改变；换主机后第 2 项变化，旧密文无法解密。
// 若本机特征不可用，返回 ErrMachineIDUnavailable。
func DeriveMasterKey(userID string) ([]byte, error) {
	feat, err := GetMachineFeature()
	if err != nil {
		return nil, err
	}
	mk := sha256.Sum256([]byte(feat))

	// password = userID || machineKey
	pw := make([]byte, 0, len(userID)+len(mk))
	pw = append(pw, []byte(userID)...)
	pw = append(pw, mk[:]...)

	key := argon2.IDKey(pw, fixedSalt, argonTime, argonMemory, argonThreads, keyLen)
	Zero(pw)
	return key, nil
}

// deriveFromRecoveryKey 由恢复密钥文件内容派生 recoveryKey。
// 先用 SHA-512 归一化为定长，再喂给 Argon2id，使 KDF 输入定长、性能稳定。
func deriveFromRecoveryKey(recoveryKeyContent, salt []byte) []byte {
	h := sha512.Sum512(recoveryKeyContent)
	key := argon2.IDKey(h[:], salt, argonTime, argonMemory, argonThreads, keyLen)
	return key
}

// Zero 将切片内容清零，用于擦除内存中的敏感数据。
func Zero(b []byte) {
	for i := range b {
		b[i] = 0
	}
}
