// Package model 定义密码管理器的核心数据结构。
package model

import "time"

// Mode 表示密码的生成模式。
type Mode string

const (
	// ModeDerived 确定性派生：密码由 DEK + 站点/关键字 + 版本号派生，不落盘密文。
	ModeDerived Mode = "derived"
	// ModeRandom 随机生成：密码随机产生，以密文形式存储。
	ModeRandom Mode = "random"
)

// PwRules 描述密码的生成规则。
type PwRules struct {
	Length  int  `json:"length"`
	Upper   bool `json:"upper"`
	Lower   bool `json:"lower"`
	Digits  bool `json:"digits"`
	Symbols bool `json:"symbols"`
}

// DefaultRules 返回一组安全的默认规则。
func DefaultRules() PwRules {
	return PwRules{Length: 20, Upper: true, Lower: true, Digits: true, Symbols: true}
}

// Entry 表示一条密码记录。
//
// 对于 ModeDerived，Cipher/Nonce 为空，密码按需派生；
// 对于 ModeRandom，密码以 AES-GCM 密文存放在 Cipher 中。
type Entry struct {
	ID        string    `json:"id"`
	Site      string    `json:"site"`     // 登录地址
	Keyword   string    `json:"keyword"`  // 关键字
	Username  string    `json:"username"` // 账号名
	Version   int       `json:"version"`  // 更新时递增，用于派生新密码
	Mode      Mode      `json:"mode"`
	Rules     PwRules   `json:"rules"`
	Cipher    []byte    `json:"cipher,omitempty"` // ModeRandom 下的密文
	Nonce     []byte    `json:"nonce,omitempty"`
	CreatedAt time.Time `json:"created_at"`
	UpdatedAt time.Time `json:"updated_at"`
}
