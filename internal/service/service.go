// Package service 编排密码管理器的业务逻辑：
// 初始化、生成、查询、更新，以及导出/恢复。
//
// 密钥分层（KEK/DEK）：
//   - DEK：随机 32 字节，真正用于加密数据/派生密码。
//   - masterKey（本机绑定）：由 userid + 本机特征 + 固定 salt 派生，平时用它封装 DEK（DEK_local）。
//   - recoveryKey（恢复密钥派生）：导出时用它再封装一份 DEK（DEK_recovery）写入备份。
//
// 换主机后 masterKey 变化 → 解不开 DEK_local → 数据不可用；
// 唯一的跨机通道是恢复密钥文件。
package service

import (
	"encoding/json"
	"errors"
	"fmt"
	"os"
	"strings"
	"time"

	"passmgr/internal/crypto"
	"passmgr/internal/generator"
	"passmgr/internal/model"
	"passmgr/internal/store"
)

// Service 持有 vault 路径与当前会话解出的 DEK。
type Service struct {
	path string
	dek  []byte // 解锁后的数据加密密钥；用毕调用 Close 清零
	v    *store.Vault
}

// Backup 是导出文件的结构，其中不含明文密码与本机特征。
type Backup struct {
	Version       int           `json:"version"`
	UserID        string        `json:"user_id"`
	RecoverySalt  []byte        `json:"recovery_salt"`  // 派生 recoveryKey 的随机 salt
	DEKRecovery   []byte        `json:"dek_recovery"`   // AES-GCM(recoveryKey, DEK)
	DEKRecNonce   []byte        `json:"dek_rec_nonce"`  //
	Entries       []model.Entry `json:"entries"`        //
}

// ErrAlreadyInit 表示 vault 已存在。
var ErrAlreadyInit = errors.New("密码库已存在，无需重复初始化")

// Init 创建新 vault：校验本机 machine-id，生成随机 DEK，并用 masterKey 封装后落盘。
// 若 machine-id 不可用，直接返回错误（系统不可用）。
func Init(path, userID string) error {
	if store.Exists(path) {
		return ErrAlreadyInit
	}
	// 强校验本机标识——任何加解密前的第一道门。
	masterKey, err := crypto.DeriveMasterKey(userID)
	if err != nil {
		return err
	}
	defer crypto.Zero(masterKey)

	dek, err := crypto.RandomBytes(32)
	if err != nil {
		return err
	}
	defer crypto.Zero(dek)

	cipherDEK, nonce, err := crypto.Encrypt(masterKey, dek)
	if err != nil {
		return err
	}
	v := &store.Vault{
		Version:        1,
		UserID:         userID,
		DEKLocalCipher: cipherDEK,
		DEKLocalNonce:  nonce,
		Entries:        []model.Entry{},
	}
	return store.Save(path, v)
}

// Open 加载并解锁 vault：用本机 masterKey 解出 DEK。
// 若在错误的主机上打开，解密失败（crypto.ErrDecrypt），系统不可用。
func Open(path, userID string) (*Service, error) {
	v, err := store.Load(path)
	if err != nil {
		return nil, err
	}
	masterKey, err := crypto.DeriveMasterKey(userID)
	if err != nil {
		return nil, err
	}
	defer crypto.Zero(masterKey)

	dek, err := crypto.Decrypt(masterKey, v.DEKLocalCipher, v.DEKLocalNonce)
	if err != nil {
		// 换主机后会走到这里。
		return nil, fmt.Errorf("无法解锁密码库（当前主机无权解密或 userid 不符）: %w", err)
	}
	return &Service{path: path, dek: dek, v: v}, nil
}

// Close 清零内存中的 DEK。
func (s *Service) Close() {
	if s.dek != nil {
		crypto.Zero(s.dek)
		s.dek = nil
	}
}

// Generate 新建一条密码记录并返回密码。
func (s *Service) Generate(site, keyword, username string, mode model.Mode, rules model.PwRules) (model.Entry, string, error) {
	now := time.Now()
	e := model.Entry{
		ID:        newID(site, keyword, now),
		Site:      site,
		Keyword:   keyword,
		Username:  username,
		Version:   1,
		Mode:      mode,
		Rules:     rules,
		CreatedAt: now,
		UpdatedAt: now,
	}
	pw, err := s.materialize(&e)
	if err != nil {
		return model.Entry{}, "", err
	}
	s.v.Entries = append(s.v.Entries, e)
	if err := store.Save(s.path, s.v); err != nil {
		return model.Entry{}, "", err
	}
	return e, pw, nil
}

// Query 按站点或关键字（子串，忽略大小写）查找记录，并返回对应密码。
func (s *Service) Query(term string) ([]Result, error) {
	term = strings.ToLower(strings.TrimSpace(term))
	var res []Result
	for i := range s.v.Entries {
		e := s.v.Entries[i]
		if term != "" &&
			!strings.Contains(strings.ToLower(e.Site), term) &&
			!strings.Contains(strings.ToLower(e.Keyword), term) {
			continue
		}
		pw, err := s.reveal(&e)
		if err != nil {
			return nil, err
		}
		res = append(res, Result{Entry: e, Password: pw})
	}
	return res, nil
}

// Update 递增版本号并生成新密码（按 ID 定位记录）。
func (s *Service) Update(id string) (model.Entry, string, error) {
	for i := range s.v.Entries {
		if s.v.Entries[i].ID != id {
			continue
		}
		e := &s.v.Entries[i]
		e.Version++
		e.UpdatedAt = time.Now()
		pw, err := s.materialize(e)
		if err != nil {
			return model.Entry{}, "", err
		}
		if err := store.Save(s.path, s.v); err != nil {
			return model.Entry{}, "", err
		}
		return *e, pw, nil
	}
	return model.Entry{}, "", fmt.Errorf("未找到记录: %s", id)
}

// Result 是查询结果项。
type Result struct {
	Entry    model.Entry
	Password string
}

// materialize 生成密码并（随机模式下）写入密文，返回明文密码。
func (s *Service) materialize(e *model.Entry) (string, error) {
	switch e.Mode {
	case model.ModeDerived:
		return generator.Derive(s.dek, *e)
	case model.ModeRandom:
		pw, err := generator.Random(e.Rules)
		if err != nil {
			return "", err
		}
		c, n, err := crypto.Encrypt(s.dek, []byte(pw))
		if err != nil {
			return "", err
		}
		e.Cipher, e.Nonce = c, n
		return pw, nil
	default:
		return "", fmt.Errorf("未知模式: %s", e.Mode)
	}
}

// reveal 还原一条记录的密码（不修改记录）。
func (s *Service) reveal(e *model.Entry) (string, error) {
	switch e.Mode {
	case model.ModeDerived:
		return generator.Derive(s.dek, *e)
	case model.ModeRandom:
		plain, err := crypto.Decrypt(s.dek, e.Cipher, e.Nonce)
		if err != nil {
			return "", err
		}
		return string(plain), nil
	default:
		return "", fmt.Errorf("未知模式: %s", e.Mode)
	}
}

// BuildBackup 在内存中生成加密备份：用恢复密钥再封装一份 DEK，连同记录返回。
// recoveryKeyContent 必须 ≥ MinRecoveryKeyLen。供 API 与 CLI 复用。
func (s *Service) BuildBackup(recoveryKeyContent []byte) (*Backup, error) {
	if err := crypto.ValidateRecoveryKey(recoveryKeyContent); err != nil {
		return nil, err
	}
	salt, err := crypto.RandomBytes(16)
	if err != nil {
		return nil, err
	}
	rk := crypto.DeriveRecoveryKey(recoveryKeyContent, salt)
	defer crypto.Zero(rk)

	cipherDEK, nonce, err := crypto.Encrypt(rk, s.dek)
	if err != nil {
		return nil, err
	}
	return &Backup{
		Version:      1,
		UserID:       s.v.UserID,
		RecoverySalt: salt,
		DEKRecovery:  cipherDEK,
		DEKRecNonce:  nonce,
		Entries:      s.v.Entries,
	}, nil
}

// Export 生成加密备份并写出备份文件（CLI 用）。
func (s *Service) Export(outPath string, recoveryKeyContent []byte) error {
	b, err := s.BuildBackup(recoveryKeyContent)
	if err != nil {
		return err
	}
	data, err := json.MarshalIndent(b, "", "  ")
	if err != nil {
		return err
	}
	return os.WriteFile(outPath, data, 0o600)
}

// RestoreBackup 从内存中的备份恢复到新主机 vault（API 与 CLI 复用）：
//  1. 校验恢复密钥长度与本机 machine-id；
//  2. 用恢复密钥解出 DEK；
//  3. 用「新主机」masterKey 重新封装 DEK，写出本机 vault。
func RestoreBackup(vaultPath string, b *Backup, recoveryKeyContent []byte) error {
	if err := crypto.ValidateRecoveryKey(recoveryKeyContent); err != nil {
		return err
	}
	// 用恢复密钥解出 DEK。
	rk := crypto.DeriveRecoveryKey(recoveryKeyContent, b.RecoverySalt)
	defer crypto.Zero(rk)
	dek, err := crypto.Decrypt(rk, b.DEKRecovery, b.DEKRecNonce)
	if err != nil {
		return fmt.Errorf("恢复密钥无法解开备份（密钥不符或文件损坏）: %w", err)
	}
	defer crypto.Zero(dek)

	// 用新主机 masterKey 重新封装 DEK——校验本机 machine-id 在此发生。
	masterKey, err := crypto.DeriveMasterKey(b.UserID)
	if err != nil {
		return err
	}
	defer crypto.Zero(masterKey)

	cipherDEK, nonce, err := crypto.Encrypt(masterKey, dek)
	if err != nil {
		return err
	}
	v := &store.Vault{
		Version:        1,
		UserID:         b.UserID,
		DEKLocalCipher: cipherDEK,
		DEKLocalNonce:  nonce,
		Entries:        b.Entries,
	}
	return store.Save(vaultPath, v)
}

// Restore 从备份文件恢复（CLI 用）。
func Restore(vaultPath, backupPath string, recoveryKeyContent []byte) error {
	data, err := os.ReadFile(backupPath)
	if err != nil {
		return err
	}
	var b Backup
	if err := json.Unmarshal(data, &b); err != nil {
		return fmt.Errorf("解析备份文件失败: %w", err)
	}
	return RestoreBackup(vaultPath, &b, recoveryKeyContent)
}

// newID 由站点/关键字/时间派生一个简短 ID。
func newID(site, keyword string, t time.Time) string {
	base := fmt.Sprintf("%s-%s-%d", site, keyword, t.UnixNano())
	return strings.NewReplacer(" ", "_", "/", "_", ":", "_").Replace(base)
}
