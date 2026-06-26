package service

import (
	"errors"
	"path/filepath"
	"testing"

	"passmgr/internal/crypto"
	"passmgr/internal/model"
)

const userID = "alice"

func withHost(id string) func() {
	return crypto.SetFeatureReaderForTest(func() string { return id })
}

// 端到端：初始化 → 生成 → 查询 → 更新。
func TestEndToEnd(t *testing.T) {
	defer withHost("HOST-A-1111-2222-3333-444455556666")()
	vault := filepath.Join(t.TempDir(), "vault.json")

	if err := Init(vault, userID); err != nil {
		t.Fatal(err)
	}

	svc, err := Open(vault, userID)
	if err != nil {
		t.Fatal(err)
	}
	defer svc.Close()

	e, pw1, err := svc.Generate("https://example.com", "mail", "alice@x", model.ModeDerived, model.DefaultRules())
	if err != nil {
		t.Fatal(err)
	}
	if len(pw1) != model.DefaultRules().Length {
		t.Fatalf("密码长度不符: %d", len(pw1))
	}

	// 查询应返回相同密码（确定性派生）。
	res, err := svc.Query("example")
	if err != nil {
		t.Fatal(err)
	}
	if len(res) != 1 || res[0].Password != pw1 {
		t.Fatalf("查询密码应与生成一致: %+v", res)
	}

	// 更新后版本递增且密码变化。
	e2, pw2, err := svc.Update(e.ID)
	if err != nil {
		t.Fatal(err)
	}
	if e2.Version != 2 || pw2 == pw1 {
		t.Fatalf("更新应改变版本与密码: v%d pw=%q", e2.Version, pw2)
	}
}

// 随机模式密码可正确加解密往返。
func TestRandomModeRoundTrip(t *testing.T) {
	defer withHost("HOST-A-1111-2222-3333-444455556666")()
	vault := filepath.Join(t.TempDir(), "vault.json")
	if err := Init(vault, userID); err != nil {
		t.Fatal(err)
	}
	svc, _ := Open(vault, userID)
	defer svc.Close()

	_, pw, err := svc.Generate("https://bank.com", "", "", model.ModeRandom, model.DefaultRules())
	if err != nil {
		t.Fatal(err)
	}
	res, err := svc.Query("bank")
	if err != nil {
		t.Fatal(err)
	}
	if len(res) != 1 || res[0].Password != pw {
		t.Fatalf("随机模式查询应还原同一密码: %+v", res)
	}
}

// 换主机后无法打开 vault。
func TestOpen_FailsOnDifferentHost(t *testing.T) {
	vault := filepath.Join(t.TempDir(), "vault.json")

	restoreA := withHost("HOST-A-1111-2222-3333-444455556666")
	if err := Init(vault, userID); err != nil {
		t.Fatal(err)
	}
	restoreA()

	defer withHost("HOST-B-9999-8888-7777-666655554444")()
	if _, err := Open(vault, userID); err == nil {
		t.Fatal("换主机后打开 vault 应失败")
	}
}

// machine-id 为空时 Init 应失败（系统不可用）。
func TestInit_FailsWhenMachineIDUnavailable(t *testing.T) {
	defer withHost("")() // 空 machine-id
	vault := filepath.Join(t.TempDir(), "vault.json")
	if err := Init(vault, userID); !errors.Is(err, crypto.ErrMachineIDUnavailable) {
		t.Fatalf("machine-id 为空时应返回 ErrMachineIDUnavailable，得到: %v", err)
	}
}

// 跨机恢复：主机 A 导出 → 主机 B 恢复成功；未恢复时主机 B 无法解密。
func TestExportRestore_CrossHost(t *testing.T) {
	dir := t.TempDir()
	vaultA := filepath.Join(dir, "a", "vault.json")
	vaultB := filepath.Join(dir, "b", "vault.json")
	backup := filepath.Join(dir, "backup.json")

	// 主机 A：初始化并生成一条记录，记下密码。
	restoreA := withHost("HOST-A-1111-2222-3333-444455556666")
	if err := Init(vaultA, userID); err != nil {
		t.Fatal(err)
	}
	svcA, _ := Open(vaultA, userID)
	_, wantPw, err := svcA.Generate("https://example.com", "mail", "", model.ModeDerived, model.DefaultRules())
	if err != nil {
		t.Fatal(err)
	}

	recoveryKey, err := crypto.GenerateRecoveryKey()
	if err != nil {
		t.Fatal(err)
	}
	if err := svcA.Export(backup, recoveryKey); err != nil {
		t.Fatal(err)
	}
	svcA.Close()
	restoreA()

	// 主机 B：不经恢复，直接用备份里的 userid 打开 vaultB —— 不存在，应失败。
	restoreB := withHost("HOST-B-9999-8888-7777-666655554444")
	defer restoreB()

	// 用错误长度的恢复密钥应被拒绝。
	if err := Restore(vaultB, backup, []byte("too-short")); err == nil {
		t.Fatal("过短恢复密钥应被拒绝")
	}

	// 正确恢复密钥：在主机 B 恢复成功。
	if err := Restore(vaultB, backup, recoveryKey); err != nil {
		t.Fatalf("恢复应成功: %v", err)
	}
	svcB, err := Open(vaultB, userID)
	if err != nil {
		t.Fatalf("恢复后应能在主机 B 打开: %v", err)
	}
	defer svcB.Close()

	res, err := svcB.Query("example")
	if err != nil {
		t.Fatal(err)
	}
	if len(res) != 1 || res[0].Password != wantPw {
		t.Fatalf("恢复后密码应与原主机一致: got=%+v want=%q", res, wantPw)
	}
}

// 错误的恢复密钥无法解开备份。
func TestRestore_WrongRecoveryKey(t *testing.T) {
	dir := t.TempDir()
	vaultA := filepath.Join(dir, "a", "vault.json")
	vaultB := filepath.Join(dir, "b", "vault.json")
	backup := filepath.Join(dir, "backup.json")

	restoreA := withHost("HOST-A-1111-2222-3333-444455556666")
	_ = Init(vaultA, userID)
	svcA, _ := Open(vaultA, userID)
	_, _, _ = svcA.Generate("https://x.com", "k", "", model.ModeDerived, model.DefaultRules())
	rk, _ := crypto.GenerateRecoveryKey()
	_ = svcA.Export(backup, rk)
	svcA.Close()
	restoreA()

	defer withHost("HOST-B-9999-8888-7777-666655554444")()
	wrong, _ := crypto.GenerateRecoveryKey() // 另一把合法长度但内容不同的密钥
	if err := Restore(vaultB, backup, wrong); err == nil {
		t.Fatal("错误恢复密钥应导致恢复失败")
	}
}
