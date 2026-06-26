// Package generator 生成密码，支持确定性派生与随机两种模式。
package generator

import (
	"crypto/hmac"
	"crypto/rand"
	"crypto/sha256"
	"encoding/binary"
	"fmt"
	"math/big"
	"strings"

	"passmgr/internal/model"
)

const (
	upperChars  = "ABCDEFGHIJKLMNOPQRSTUVWXYZ"
	lowerChars  = "abcdefghijklmnopqrstuvwxyz"
	digitChars  = "0123456789"
	symbolChars = "!@#$%^&*()-_=+[]{};:,.?"
)

// charset 根据规则拼出可用字符集。
func charset(r model.PwRules) string {
	var sb strings.Builder
	if r.Upper {
		sb.WriteString(upperChars)
	}
	if r.Lower {
		sb.WriteString(lowerChars)
	}
	if r.Digits {
		sb.WriteString(digitChars)
	}
	if r.Symbols {
		sb.WriteString(symbolChars)
	}
	return sb.String()
}

// Derive 确定性地派生密码：相同的 (dek, site, keyword, version, rules) 总是得到相同密码。
//
// 使用 HMAC-SHA256(dek, site|keyword|version|counter) 作为熵流，逐位映射到字符集。
// 更新密码时只需递增 version 即可得到全新密码，无需改动密钥。
func Derive(dek []byte, e model.Entry) (string, error) {
	cs := charset(e.Rules)
	if cs == "" {
		return "", fmt.Errorf("密码规则未启用任何字符集")
	}
	if e.Rules.Length <= 0 {
		return "", fmt.Errorf("密码长度必须为正")
	}

	seed := fmt.Sprintf("%s|%s|v%d", e.Site, e.Keyword, e.Version)
	out := make([]byte, 0, e.Rules.Length)
	var counter uint32
	csLen := big.NewInt(int64(len(cs)))

	for len(out) < e.Rules.Length {
		mac := hmac.New(sha256.New, dek)
		var ctr [4]byte
		binary.BigEndian.PutUint32(ctr[:], counter)
		mac.Write([]byte(seed))
		mac.Write(ctr[:])
		block := mac.Sum(nil)

		// 把每个字节通过取模映射到字符集；为降低取模偏置，按 big.Int 处理整块熵。
		n := new(big.Int).SetBytes(block)
		for len(out) < e.Rules.Length && n.Sign() > 0 {
			idx := new(big.Int)
			n.DivMod(n, csLen, idx)
			out = append(out, cs[idx.Int64()])
		}
		counter++
	}
	return string(out[:e.Rules.Length]), nil
}

// Random 生成一段随机密码（无偏置，使用 crypto/rand）。
func Random(r model.PwRules) (string, error) {
	cs := charset(r)
	if cs == "" {
		return "", fmt.Errorf("密码规则未启用任何字符集")
	}
	if r.Length <= 0 {
		return "", fmt.Errorf("密码长度必须为正")
	}
	out := make([]byte, r.Length)
	csLen := big.NewInt(int64(len(cs)))
	for i := range out {
		idx, err := rand.Int(rand.Reader, csLen)
		if err != nil {
			return "", err
		}
		out[i] = cs[idx.Int64()]
	}
	return string(out), nil
}
