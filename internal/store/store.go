// Package store 负责密码库（vault）的持久化。
//
// vault 以 JSON 文件保存，内容包含：
//   - 本机封装的 DEK（DEK_local = AES-GCM(masterKey, DEK)）
//   - 全部密码记录（ModeRandom 记录中的密码本身已是密文）
//
// 文件中不含任何明文密码，也不含本机特征。
package store

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"path/filepath"

	"passmgr/internal/model"
)

// Vault 是持久化的顶层结构。
type Vault struct {
	Version        int           `json:"version"`
	UserID         string        `json:"user_id"`
	DEKLocalCipher []byte        `json:"dek_local_cipher"` // AES-GCM(masterKey, DEK)
	DEKLocalNonce  []byte        `json:"dek_local_nonce"`
	Entries        []model.Entry `json:"entries"`
}

// ErrVaultNotFound 表示 vault 文件不存在。
var ErrVaultNotFound = errors.New("密码库不存在，请先执行 `passmgr init`")

// Exists 报告指定路径的 vault 是否存在。
func Exists(path string) bool {
	_, err := os.Stat(path)
	return err == nil
}

// Load 从磁盘读取 vault。
func Load(path string) (*Vault, error) {
	b, err := os.ReadFile(path)
	if err != nil {
		if os.IsNotExist(err) {
			return nil, ErrVaultNotFound
		}
		return nil, err
	}
	var v Vault
	if err := json.Unmarshal(b, &v); err != nil {
		return nil, fmt.Errorf("解析密码库失败: %w", err)
	}
	return &v, nil
}

// Save 原子地写入 vault（先写临时文件再 rename），文件权限 0600。
func Save(path string, v *Vault) error {
	if err := os.MkdirAll(filepath.Dir(path), 0o700); err != nil {
		return err
	}
	b, err := json.MarshalIndent(v, "", "  ")
	if err != nil {
		return err
	}
	tmp := path + ".tmp"
	if err := os.WriteFile(tmp, b, 0o600); err != nil {
		return err
	}
	return os.Rename(tmp, path)
}

// DefaultPath 返回默认 vault 路径：~/.passmgr/vault.json。
func DefaultPath() (string, error) {
	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	return filepath.Join(home, ".passmgr", "vault.json"), nil
}
