// Package api 提供密码管理器的 RESTful HTTP 接口。
//
// 安全约定：
//   - 默认只监听 127.0.0.1，不对外暴露。
//   - 所有 /api/v1/* 端点（除 health）需 Authorization: Bearer <token>。
//   - 身份通过 X-User-Id 头提供，用于解锁绑定该 userid 的 vault；
//     无状态——每个请求按需派生 masterKey 解出 DEK，处理完即清零。
package api

import (
	"crypto/subtle"
	"encoding/json"
	"errors"
	"net/http"
	"strings"

	"passmgr/internal/crypto"
	"passmgr/internal/model"
	"passmgr/internal/service"
)

// Server 持有 API 运行所需状态。
type Server struct {
	token     string // Bearer token
	vaultPath string // 绑定的 vault 文件路径
}

// New 创建 Server。
func New(token, vaultPath string) *Server {
	return &Server{token: token, vaultPath: vaultPath}
}

// Handler 返回组装好的 http.Handler。
func (s *Server) Handler() http.Handler {
	mux := http.NewServeMux()
	mux.HandleFunc("GET /api/v1/health", s.handleHealth)
	mux.HandleFunc("POST /api/v1/init", s.auth(s.handleInit))
	mux.HandleFunc("POST /api/v1/passwords", s.auth(s.handleGenerate))
	mux.HandleFunc("GET /api/v1/passwords", s.auth(s.handleQuery))
	mux.HandleFunc("PUT /api/v1/passwords/{id}", s.auth(s.handleUpdate))
	mux.HandleFunc("POST /api/v1/export", s.auth(s.handleExport))
	mux.HandleFunc("POST /api/v1/restore", s.auth(s.handleRestore))
	return mux
}

// ---------- 中间件与辅助 ----------

// auth 校验 Bearer token（常数时间比较）。
func (s *Server) auth(next http.HandlerFunc) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		h := r.Header.Get("Authorization")
		got := strings.TrimPrefix(h, "Bearer ")
		if got == "" || subtle.ConstantTimeCompare([]byte(got), []byte(s.token)) != 1 {
			writeErr(w, http.StatusUnauthorized, "无效或缺失的 Bearer token")
			return
		}
		next(w, r)
	}
}

// openForUser 取 X-User-Id 并解锁 vault。
func (s *Server) openForUser(r *http.Request) (*service.Service, string, error) {
	userID := r.Header.Get("X-User-Id")
	if userID == "" {
		return nil, "", errBadUser
	}
	svc, err := service.Open(s.vaultPath, userID)
	return svc, userID, err
}

var errBadUser = errors.New("缺少 X-User-Id 头")

func writeJSON(w http.ResponseWriter, code int, v any) {
	w.Header().Set("Content-Type", "application/json; charset=utf-8")
	w.WriteHeader(code)
	_ = json.NewEncoder(w).Encode(v)
}

func writeErr(w http.ResponseWriter, code int, msg string) {
	writeJSON(w, code, map[string]string{"error": msg})
}

// mapErr 根据错误类型映射 HTTP 状态码。
func mapErr(w http.ResponseWriter, err error) {
	switch {
	case errors.Is(err, errBadUser):
		writeErr(w, http.StatusBadRequest, err.Error())
	case errors.Is(err, crypto.ErrMachineIDUnavailable):
		writeErr(w, http.StatusServiceUnavailable, err.Error())
	case errors.Is(err, service.ErrAlreadyInit):
		writeErr(w, http.StatusConflict, err.Error())
	case errors.Is(err, crypto.ErrDecrypt):
		// userid 不符或换主机：拒绝访问。
		writeErr(w, http.StatusForbidden, err.Error())
	default:
		writeErr(w, http.StatusBadRequest, err.Error())
	}
}

// ---------- DTO ----------

type entryResp struct {
	ID       string  `json:"id"`
	Site     string  `json:"site"`
	Keyword  string  `json:"keyword"`
	Username string  `json:"username"`
	Version  int     `json:"version"`
	Mode     string  `json:"mode"`
	Password string  `json:"password"`
}

func toEntryResp(e model.Entry, pw string) entryResp {
	return entryResp{
		ID: e.ID, Site: e.Site, Keyword: e.Keyword, Username: e.Username,
		Version: e.Version, Mode: string(e.Mode), Password: pw,
	}
}

type genReq struct {
	Site     string         `json:"site"`
	Keyword  string         `json:"keyword"`
	Username string         `json:"username"`
	Mode     string         `json:"mode"`  // derived|random，默认 derived
	Rules    *model.PwRules `json:"rules"` // 可选，缺省使用 DefaultRules
}

type exportReq struct {
	GenerateRecoveryKey bool   `json:"generate_recovery_key"`
	RecoveryKey         string `json:"recovery_key"`
}

type exportResp struct {
	Backup      *service.Backup `json:"backup"`
	RecoveryKey string          `json:"recovery_key,omitempty"` // 仅 generate_recovery_key 时返回
}

type restoreReq struct {
	Backup      *service.Backup `json:"backup"`
	RecoveryKey string          `json:"recovery_key"`
}

// ---------- handlers ----------

func (s *Server) handleHealth(w http.ResponseWriter, r *http.Request) {
	writeJSON(w, http.StatusOK, map[string]string{"status": "ok"})
}

func (s *Server) handleInit(w http.ResponseWriter, r *http.Request) {
	userID := r.Header.Get("X-User-Id")
	if userID == "" {
		mapErr(w, errBadUser)
		return
	}
	if err := service.Init(s.vaultPath, userID); err != nil {
		mapErr(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, map[string]string{"status": "initialized", "user_id": userID})
}

func (s *Server) handleGenerate(w http.ResponseWriter, r *http.Request) {
	var req genReq
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "请求体 JSON 解析失败")
		return
	}
	if req.Site == "" {
		writeErr(w, http.StatusBadRequest, "site 必填")
		return
	}
	svc, _, err := s.openForUser(r)
	if err != nil {
		mapErr(w, err)
		return
	}
	defer svc.Close()

	mode := model.Mode(req.Mode)
	if mode == "" {
		mode = model.ModeDerived
	}
	rules := model.DefaultRules()
	if req.Rules != nil {
		rules = *req.Rules
	}
	e, pw, err := svc.Generate(req.Site, req.Keyword, req.Username, mode, rules)
	if err != nil {
		mapErr(w, err)
		return
	}
	writeJSON(w, http.StatusCreated, toEntryResp(e, pw))
}

func (s *Server) handleQuery(w http.ResponseWriter, r *http.Request) {
	svc, _, err := s.openForUser(r)
	if err != nil {
		mapErr(w, err)
		return
	}
	defer svc.Close()

	res, err := svc.Query(r.URL.Query().Get("term"))
	if err != nil {
		mapErr(w, err)
		return
	}
	out := make([]entryResp, 0, len(res))
	for _, x := range res {
		out = append(out, toEntryResp(x.Entry, x.Password))
	}
	writeJSON(w, http.StatusOK, map[string]any{"results": out})
}

func (s *Server) handleUpdate(w http.ResponseWriter, r *http.Request) {
	id := r.PathValue("id")
	if id == "" {
		writeErr(w, http.StatusBadRequest, "缺少记录 id")
		return
	}
	svc, _, err := s.openForUser(r)
	if err != nil {
		mapErr(w, err)
		return
	}
	defer svc.Close()

	e, pw, err := svc.Update(id)
	if err != nil {
		mapErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, toEntryResp(e, pw))
}

func (s *Server) handleExport(w http.ResponseWriter, r *http.Request) {
	var req exportReq
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil && err.Error() != "EOF" {
		writeErr(w, http.StatusBadRequest, "请求体 JSON 解析失败")
		return
	}
	svc, _, err := s.openForUser(r)
	if err != nil {
		mapErr(w, err)
		return
	}
	defer svc.Close()

	var recoveryKey []byte
	var generated string
	if req.GenerateRecoveryKey {
		recoveryKey, err = crypto.GenerateRecoveryKey()
		if err != nil {
			mapErr(w, err)
			return
		}
		generated = string(recoveryKey)
	} else {
		recoveryKey = []byte(req.RecoveryKey)
	}
	if err := crypto.ValidateRecoveryKey(recoveryKey); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	backup, err := svc.BuildBackup(recoveryKey)
	if err != nil {
		mapErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, exportResp{Backup: backup, RecoveryKey: generated})
}

func (s *Server) handleRestore(w http.ResponseWriter, r *http.Request) {
	var req restoreReq
	if err := json.NewDecoder(r.Body).Decode(&req); err != nil {
		writeErr(w, http.StatusBadRequest, "请求体 JSON 解析失败")
		return
	}
	if req.Backup == nil {
		writeErr(w, http.StatusBadRequest, "backup 必填")
		return
	}
	if err := crypto.ValidateRecoveryKey([]byte(req.RecoveryKey)); err != nil {
		writeErr(w, http.StatusBadRequest, err.Error())
		return
	}
	if err := service.RestoreBackup(s.vaultPath, req.Backup, []byte(req.RecoveryKey)); err != nil {
		mapErr(w, err)
		return
	}
	writeJSON(w, http.StatusOK, map[string]string{"status": "restored", "user_id": req.Backup.UserID})
}
