package crypto

import (
	"errors"
	"testing"
)

// machine-id 为空 / 无效时必须拒绝，返回 ErrMachineIDUnavailable。
func TestMachineFeature_RejectsInvalid(t *testing.T) {
	cases := map[string]string{
		"空串":   "",
		"空白":   "   ",
		"全零":   "00000000-0000-0000-0000-000000000000",
		"过短":   "abc123",
		"全相同字符": "ffffffffffffffffffffffffffffffff",
	}
	for name, val := range cases {
		t.Run(name, func(t *testing.T) {
			restore := SetFeatureReaderForTest(func() string { return val })
			defer restore()
			if _, err := GetMachineFeature(); !errors.Is(err, ErrMachineIDUnavailable) {
				t.Fatalf("期望 ErrMachineIDUnavailable，得到: %v", err)
			}
		})
	}
}

func TestMachineFeature_AcceptsValid(t *testing.T) {
	restore := SetFeatureReaderForTest(func() string {
		return "B1F2C3D4-1234-5678-9ABC-DEF012345678"
	})
	defer restore()
	feat, err := GetMachineFeature()
	if err != nil {
		t.Fatalf("期望成功，得到: %v", err)
	}
	if feat == "" {
		t.Fatal("特征不应为空")
	}
}

// 换主机后旧密文无法解密。
func TestMasterKey_HostBound(t *testing.T) {
	const userID = "alice"

	// 主机 A 派生 masterKey 并加密。
	restoreA := SetFeatureReaderForTest(func() string { return "HOST-AAAA-1111-2222-3333-444455556666" })
	keyA, err := DeriveMasterKey(userID)
	if err != nil {
		t.Fatal(err)
	}
	restoreA()
	secret := []byte("super-secret-DEK")
	ct, nonce, err := Encrypt(keyA, secret)
	if err != nil {
		t.Fatal(err)
	}

	// 主机 B：machine-id 不同，解密必须失败。
	restoreB := SetFeatureReaderForTest(func() string { return "HOST-BBBB-9999-8888-7777-666655554444" })
	keyB, err := DeriveMasterKey(userID)
	if err != nil {
		t.Fatal(err)
	}
	restoreB()
	if _, err := Decrypt(keyB, ct, nonce); !errors.Is(err, ErrDecrypt) {
		t.Fatalf("换主机后应解密失败，得到: %v", err)
	}

	// 同主机 A 仍可解密。
	if got, err := Decrypt(keyA, ct, nonce); err != nil || string(got) != string(secret) {
		t.Fatalf("同主机应能解密: got=%q err=%v", got, err)
	}
}

// 恢复密钥长度门槛：4095 拒绝，生成的 key 通过。
func TestRecoveryKey_LengthGate(t *testing.T) {
	short := make([]byte, MinRecoveryKeyLen-1)
	for i := range short {
		short[i] = 'a'
	}
	if err := ValidateRecoveryKey(short); err == nil {
		t.Fatal("4095 字符应被拒绝")
	}

	key, err := GenerateRecoveryKey()
	if err != nil {
		t.Fatal(err)
	}
	if err := ValidateRecoveryKey(key); err != nil {
		t.Fatalf("生成的恢复密钥应通过校验: %v", err)
	}
	if len(key) < MinRecoveryKeyLen {
		t.Fatalf("生成的恢复密钥长度不足: %d", len(key))
	}
}
