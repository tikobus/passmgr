// Command passmgr 是密码管理器的命令行入口。
//
// 子命令：
//
//	passmgr init    --userid <id>
//	passmgr gen     --userid <id> --site <url> [--keyword k] [--user u] [--mode derived|random] [--len N]
//	passmgr query   --userid <id> [--term keyword]
//	passmgr update  --userid <id> --id <entryID>
//	passmgr export  --userid <id> --out backup.json [--gen-recovery-key recovery.key | --recovery-key-file f]
//	passmgr restore --in backup.json --recovery-key-file recovery.key
package main

import (
	"encoding/base64"
	"flag"
	"fmt"
	"net/http"
	"os"
	"path/filepath"

	"passmgr/internal/api"
	"passmgr/internal/crypto"
	"passmgr/internal/model"
	"passmgr/internal/service"
	"passmgr/internal/store"
)

func main() {
	if len(os.Args) < 2 {
		usage()
		os.Exit(2)
	}
	cmd := os.Args[1]
	args := os.Args[2:]

	var err error
	switch cmd {
	case "init":
		err = cmdInit(args)
	case "gen":
		err = cmdGen(args)
	case "query":
		err = cmdQuery(args)
	case "update":
		err = cmdUpdate(args)
	case "export":
		err = cmdExport(args)
	case "restore":
		err = cmdRestore(args)
	case "serve":
		err = cmdServe(args)
	case "-h", "--help", "help":
		usage()
		return
	default:
		fmt.Fprintf(os.Stderr, "未知命令: %s\n\n", cmd)
		usage()
		os.Exit(2)
	}

	if err != nil {
		fmt.Fprintf(os.Stderr, "错误: %v\n", err)
		os.Exit(1)
	}
}

func usage() {
	fmt.Fprint(os.Stderr, `passmgr — 主机绑定的密码管理器

用法:
  passmgr init    --userid <id>
  passmgr gen     --userid <id> --site <url> [--keyword k] [--user u] [--mode derived|random] [--len N]
  passmgr query   --userid <id> [--term <关键字>]
  passmgr update  --userid <id> --id <entryID>
  passmgr export  --userid <id> --out <backup.json> --gen-recovery-key <recovery.key>
  passmgr export  --userid <id> --out <backup.json> --recovery-key-file <recovery.key>
  passmgr restore --in <backup.json> --recovery-key-file <recovery.key>
  passmgr serve   [--addr 127.0.0.1:8080] [--token <t> | 环境变量 PASSMGR_API_TOKEN]

说明:
  - 加密密钥由 userid + 本机特征 + 固定salt 派生，换主机后旧库无法解密。
  - machine-id 不可用时系统不可用；跨机迁移请使用 export/restore + 恢复密钥文件。
  - 恢复密钥文件长度必须 ≥ 4096 字符（建议用 --gen-recovery-key 自动生成）。
  - serve 仅监听本机，需 Authorization: Bearer <token> 与 X-User-Id 头。
`)
}

func vaultPath() string {
	p, err := store.DefaultPath()
	if err != nil {
		fmt.Fprintf(os.Stderr, "无法确定密码库路径: %v\n", err)
		os.Exit(1)
	}
	return p
}

func cmdInit(args []string) error {
	fs := flag.NewFlagSet("init", flag.ExitOnError)
	userID := fs.String("userid", "", "用户标识（必填）")
	fs.Parse(args)
	if *userID == "" {
		return fmt.Errorf("--userid 必填")
	}
	if err := service.Init(vaultPath(), *userID); err != nil {
		return err
	}
	fmt.Printf("已初始化密码库: %s\n", vaultPath())
	return nil
}

func cmdGen(args []string) error {
	fs := flag.NewFlagSet("gen", flag.ExitOnError)
	userID := fs.String("userid", "", "用户标识（必填）")
	site := fs.String("site", "", "登录地址（必填）")
	keyword := fs.String("keyword", "", "关键字")
	user := fs.String("user", "", "账号名")
	mode := fs.String("mode", "derived", "模式: derived|random")
	length := fs.Int("len", 20, "密码长度")
	noSymbols := fs.Bool("no-symbols", false, "不使用符号")
	fs.Parse(args)
	if *userID == "" || *site == "" {
		return fmt.Errorf("--userid 与 --site 必填")
	}

	svc, err := service.Open(vaultPath(), *userID)
	if err != nil {
		return err
	}
	defer svc.Close()

	rules := model.DefaultRules()
	rules.Length = *length
	if *noSymbols {
		rules.Symbols = false
	}

	e, pw, err := svc.Generate(*site, *keyword, *user, model.Mode(*mode), rules)
	if err != nil {
		return err
	}
	fmt.Printf("ID:   %s\n站点: %s\n密码: %s\n", e.ID, e.Site, pw)
	return nil
}

func cmdQuery(args []string) error {
	fs := flag.NewFlagSet("query", flag.ExitOnError)
	userID := fs.String("userid", "", "用户标识（必填）")
	term := fs.String("term", "", "按站点/关键字过滤")
	fs.Parse(args)
	if *userID == "" {
		return fmt.Errorf("--userid 必填")
	}

	svc, err := service.Open(vaultPath(), *userID)
	if err != nil {
		return err
	}
	defer svc.Close()

	res, err := svc.Query(*term)
	if err != nil {
		return err
	}
	if len(res) == 0 {
		fmt.Println("无匹配记录")
		return nil
	}
	for _, r := range res {
		fmt.Printf("ID:%s  站点:%s  关键字:%s  账号:%s  v%d  密码:%s\n",
			r.Entry.ID, r.Entry.Site, r.Entry.Keyword, r.Entry.Username, r.Entry.Version, r.Password)
	}
	return nil
}

func cmdUpdate(args []string) error {
	fs := flag.NewFlagSet("update", flag.ExitOnError)
	userID := fs.String("userid", "", "用户标识（必填）")
	id := fs.String("id", "", "记录 ID（必填）")
	fs.Parse(args)
	if *userID == "" || *id == "" {
		return fmt.Errorf("--userid 与 --id 必填")
	}

	svc, err := service.Open(vaultPath(), *userID)
	if err != nil {
		return err
	}
	defer svc.Close()

	e, pw, err := svc.Update(*id)
	if err != nil {
		return err
	}
	fmt.Printf("已更新 ID:%s 到 v%d\n新密码: %s\n", e.ID, e.Version, pw)
	return nil
}

func cmdExport(args []string) error {
	fs := flag.NewFlagSet("export", flag.ExitOnError)
	userID := fs.String("userid", "", "用户标识（必填）")
	out := fs.String("out", "", "备份文件输出路径（必填）")
	genKey := fs.String("gen-recovery-key", "", "生成恢复密钥并写入此路径")
	keyFile := fs.String("recovery-key-file", "", "使用已有恢复密钥文件")
	fs.Parse(args)
	if *userID == "" || *out == "" {
		return fmt.Errorf("--userid 与 --out 必填")
	}
	if *genKey == "" && *keyFile == "" {
		return fmt.Errorf("需指定 --gen-recovery-key 或 --recovery-key-file")
	}

	var recoveryKey []byte
	var err error
	if *genKey != "" {
		recoveryKey, err = crypto.GenerateRecoveryKey()
		if err != nil {
			return err
		}
		if err := os.WriteFile(*genKey, recoveryKey, 0o600); err != nil {
			return err
		}
		fmt.Printf("已生成恢复密钥文件: %s（请离线妥善保管，丢失将无法跨机恢复）\n", *genKey)
	} else {
		recoveryKey, err = os.ReadFile(*keyFile)
		if err != nil {
			return err
		}
	}
	if err := crypto.ValidateRecoveryKey(recoveryKey); err != nil {
		return err
	}

	svc, err := service.Open(vaultPath(), *userID)
	if err != nil {
		return err
	}
	defer svc.Close()

	if err := svc.Export(*out, recoveryKey); err != nil {
		return err
	}
	fmt.Printf("已导出加密备份: %s\n", *out)
	return nil
}

func cmdRestore(args []string) error {
	fs := flag.NewFlagSet("restore", flag.ExitOnError)
	in := fs.String("in", "", "备份文件路径（必填）")
	keyFile := fs.String("recovery-key-file", "", "恢复密钥文件（必填）")
	fs.Parse(args)
	if *in == "" || *keyFile == "" {
		return fmt.Errorf("--in 与 --recovery-key-file 必填")
	}

	recoveryKey, err := os.ReadFile(*keyFile)
	if err != nil {
		return err
	}
	if err := crypto.ValidateRecoveryKey(recoveryKey); err != nil {
		return err
	}
	if err := service.Restore(vaultPath(), *in, recoveryKey); err != nil {
		return err
	}
	fmt.Printf("已在本机恢复密码库: %s\n", vaultPath())
	return nil
}

func cmdServe(args []string) error {
	fs := flag.NewFlagSet("serve", flag.ExitOnError)
	addr := fs.String("addr", "127.0.0.1:8080", "监听地址（默认仅本机）")
	token := fs.String("token", "", "Bearer token（缺省则用环境变量或自动生成）")
	vault := fs.String("vault", "", "vault 路径（缺省用默认路径）")
	fs.Parse(args)

	vp := *vault
	if vp == "" {
		vp = vaultPath()
	}
	tok, err := resolveToken(*token)
	if err != nil {
		return err
	}

	srv := api.New(tok, vp)
	httpSrv := &http.Server{Addr: *addr, Handler: srv.Handler()}

	fmt.Printf("passmgr REST API 监听于 http://%s\n", *addr)
	fmt.Printf("Bearer token: %s\n", tok)
	fmt.Printf("vault: %s\n", vp)
	fmt.Println("提示: 请求需带 'Authorization: Bearer <token>' 与 'X-User-Id: <userid>'")
	return httpSrv.ListenAndServe()
}

// resolveToken 按优先级确定 token：参数 > 环境变量 > token 文件 > 自动生成并写入文件。
func resolveToken(flagToken string) (string, error) {
	if flagToken != "" {
		return flagToken, nil
	}
	if env := os.Getenv("PASSMGR_API_TOKEN"); env != "" {
		return env, nil
	}
	home, err := os.UserHomeDir()
	if err != nil {
		return "", err
	}
	tokenPath := filepath.Join(home, ".passmgr", "api_token")
	if b, err := os.ReadFile(tokenPath); err == nil && len(b) > 0 {
		return string(b), nil
	}
	// 自动生成 32 字节随机 token 并写入文件（0600）。
	raw, err := crypto.RandomBytes(32)
	if err != nil {
		return "", err
	}
	tok := base64.RawURLEncoding.EncodeToString(raw)
	if err := os.MkdirAll(filepath.Dir(tokenPath), 0o700); err != nil {
		return "", err
	}
	if err := os.WriteFile(tokenPath, []byte(tok), 0o600); err != nil {
		return "", err
	}
	fmt.Printf("已生成 API token 并写入: %s\n", tokenPath)
	return tok, nil
}
