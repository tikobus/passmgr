package crypto

import (
	"crypto/rand"
	"encoding/base64"
	"fmt"
	"strings"
	"unicode/utf8"
)

// MinRecoveryKeyLen 是恢复密钥的最小字符数（硬性门槛，不足一律拒绝）。
// 该长度意味着恢复密钥是“密钥文件”而非人工记忆口令。
const MinRecoveryKeyLen = 4096

// recoveryKeyRawBytes 生成恢复密钥时使用的随机字节数。
// 4096 字节经 base64 编码约为 5462 字符，远超 MinRecoveryKeyLen。
const recoveryKeyRawBytes = 4096

// GenerateRecoveryKey 生成一份高熵恢复密钥（≥ MinRecoveryKeyLen 字符）。
func GenerateRecoveryKey() ([]byte, error) {
	raw := make([]byte, recoveryKeyRawBytes)
	if _, err := rand.Read(raw); err != nil {
		return nil, fmt.Errorf("生成恢复密钥失败: %w", err)
	}
	encoded := base64.StdEncoding.EncodeToString(raw)
	return []byte(encoded), nil
}

// ValidateRecoveryKey 校验恢复密钥长度。按字符（rune）计数，长度不足返回错误。
func ValidateRecoveryKey(k []byte) error {
	s := strings.TrimSpace(string(k))
	n := utf8.RuneCountInString(s)
	if n < MinRecoveryKeyLen {
		return fmt.Errorf("恢复密钥长度不足：需 ≥ %d 字符，当前 %d", MinRecoveryKeyLen, n)
	}
	return nil
}

// DeriveRecoveryKey 由恢复密钥文件内容 + salt 派生用于封装 DEK 的密钥。
// 调用前应先 ValidateRecoveryKey。
func DeriveRecoveryKey(recoveryKeyContent, salt []byte) []byte {
	trimmed := []byte(strings.TrimSpace(string(recoveryKeyContent)))
	return deriveFromRecoveryKey(trimmed, salt)
}
