package api

import (
	"bytes"
	"encoding/json"
	"net/http"
	"net/http/httptest"
	"path/filepath"
	"testing"

	"passmgr/internal/crypto"
	"passmgr/internal/service"
)

const (
	testToken = "test-token-123"
	testUser  = "alice"
)

func setupServer(t *testing.T) (*httptest.Server, string) {
	t.Helper()
	// 固定一个有效的本机标识。
	t.Cleanup(crypto.SetFeatureReaderForTest(func() string {
		return "HOST-A-1111-2222-3333-444455556666"
	}))
	vault := filepath.Join(t.TempDir(), "vault.json")
	ts := httptest.NewServer(New(testToken, vault).Handler())
	t.Cleanup(ts.Close)
	return ts, vault
}

// do 发送带认证头的请求，返回状态码与解码后的 map。
func do(t *testing.T, ts *httptest.Server, method, path string, body any, auth bool) (int, map[string]any) {
	t.Helper()
	var buf bytes.Buffer
	if body != nil {
		_ = json.NewEncoder(&buf).Encode(body)
	}
	req, err := http.NewRequest(method, ts.URL+path, &buf)
	if err != nil {
		t.Fatal(err)
	}
	if auth {
		req.Header.Set("Authorization", "Bearer "+testToken)
	}
	req.Header.Set("X-User-Id", testUser)
	resp, err := http.DefaultClient.Do(req)
	if err != nil {
		t.Fatal(err)
	}
	defer resp.Body.Close()
	var out map[string]any
	_ = json.NewDecoder(resp.Body).Decode(&out)
	return resp.StatusCode, out
}

// 无 token 应 401。
func TestAuth_Rejected(t *testing.T) {
	ts, _ := setupServer(t)
	code, _ := do(t, ts, "POST", "/api/v1/init", nil, false)
	if code != http.StatusUnauthorized {
		t.Fatalf("无 token 应 401，得到 %d", code)
	}
}

// health 无需认证。
func TestHealth(t *testing.T) {
	ts, _ := setupServer(t)
	resp, err := http.Get(ts.URL + "/api/v1/health")
	if err != nil {
		t.Fatal(err)
	}
	if resp.StatusCode != http.StatusOK {
		t.Fatalf("health 应 200，得到 %d", resp.StatusCode)
	}
}

// 端到端：init → generate → query → update。
func TestAPI_EndToEnd(t *testing.T) {
	ts, _ := setupServer(t)

	if code, _ := do(t, ts, "POST", "/api/v1/init", nil, true); code != http.StatusCreated {
		t.Fatalf("init 应 201，得到 %d", code)
	}

	// generate
	code, body := do(t, ts, "POST", "/api/v1/passwords", map[string]any{
		"site": "https://example.com", "keyword": "mail", "mode": "derived",
	}, true)
	if code != http.StatusCreated {
		t.Fatalf("generate 应 201，得到 %d (%v)", code, body)
	}
	id, _ := body["id"].(string)
	pw1, _ := body["password"].(string)
	if id == "" || pw1 == "" {
		t.Fatalf("生成响应缺字段: %v", body)
	}

	// query：确定性派生，密码应一致。
	code, qbody := do(t, ts, "GET", "/api/v1/passwords?term=example", nil, true)
	if code != http.StatusOK {
		t.Fatalf("query 应 200，得到 %d", code)
	}
	results, _ := qbody["results"].([]any)
	if len(results) != 1 {
		t.Fatalf("应有 1 条结果: %v", qbody)
	}
	first := results[0].(map[string]any)
	if first["password"] != pw1 {
		t.Fatalf("查询密码应与生成一致: %v vs %v", first["password"], pw1)
	}

	// update：版本递增、密码变化。
	code, ubody := do(t, ts, "PUT", "/api/v1/passwords/"+id, nil, true)
	if code != http.StatusOK {
		t.Fatalf("update 应 200，得到 %d (%v)", code, ubody)
	}
	if ubody["password"] == pw1 {
		t.Fatal("更新后密码应变化")
	}
}

// 导出经 API 往返：generate_recovery_key 返回备份与恢复密钥，可被 RestoreBackup 还原。
func TestAPI_ExportRestore(t *testing.T) {
	ts, _ := setupServer(t)
	do(t, ts, "POST", "/api/v1/init", nil, true)
	do(t, ts, "POST", "/api/v1/passwords", map[string]any{
		"site": "https://x.com", "keyword": "k", "mode": "derived",
	}, true)

	// 导出并自动生成恢复密钥。
	code, body := do(t, ts, "POST", "/api/v1/export", map[string]any{
		"generate_recovery_key": true,
	}, true)
	if code != http.StatusOK {
		t.Fatalf("export 应 200，得到 %d (%v)", code, body)
	}
	rk, _ := body["recovery_key"].(string)
	if err := crypto.ValidateRecoveryKey([]byte(rk)); err != nil {
		t.Fatalf("导出的恢复密钥应合法: %v", err)
	}
	if body["backup"] == nil {
		t.Fatal("export 应返回 backup")
	}

	// 把 backup 还原到「新主机」的新 vault。
	raw, _ := json.Marshal(body["backup"])
	var backup service.Backup
	if err := json.Unmarshal(raw, &backup); err != nil {
		t.Fatal(err)
	}
	defer crypto.SetFeatureReaderForTest(func() string {
		return "HOST-B-9999-8888-7777-666655554444"
	})()
	newVault := filepath.Join(t.TempDir(), "vault2.json")
	if err := service.RestoreBackup(newVault, &backup, []byte(rk)); err != nil {
		t.Fatalf("跨机恢复应成功: %v", err)
	}
}

// 过短恢复密钥导出应 400。
func TestAPI_Export_ShortRecoveryKey(t *testing.T) {
	ts, _ := setupServer(t)
	do(t, ts, "POST", "/api/v1/init", nil, true)
	code, _ := do(t, ts, "POST", "/api/v1/export", map[string]any{
		"recovery_key": "too-short",
	}, true)
	if code != http.StatusBadRequest {
		t.Fatalf("过短恢复密钥应 400，得到 %d", code)
	}
}
