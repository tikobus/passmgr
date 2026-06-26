package crypto

import (
	"errors"
	"os"
	"os/exec"
	"regexp"
	"runtime"
	"strings"
)

// ErrMachineIDUnavailable 表示无法获取有效的本机唯一标识。
// 一旦返回此错误，系统视为不可用，调用方必须终止初始化。
var ErrMachineIDUnavailable = errors.New(
	"无法获取本机唯一标识(machine-id)，系统不可用：" +
		"请确认运行环境是否受支持，或使用 `passmgr restore` 从备份恢复")

// minFeatureLen 是本机特征的最小有效长度（十六进制字符数下限）。
const minFeatureLen = 16

// featureReader 是本机标识的读取源，可在测试中替换以模拟不同主机或空值。
var featureReader = readPlatformID

// SetFeatureReaderForTest 替换本机标识读取源，仅供测试使用。返回恢复函数。
func SetFeatureReaderForTest(fn func() string) (restore func()) {
	prev := featureReader
	featureReader = fn
	return func() { featureReader = prev }
}

// GetMachineFeature 读取并校验本机唯一标识。
//
// 这是“密文绑定主机”安全模型的根基：换主机后该值变化，
// 派生出的 masterKey 随之变化，旧密文无法解密。
//
// 校验规则：空、全零/全相同字符、长度过短 → 一律拒绝，返回 ErrMachineIDUnavailable。
func GetMachineFeature() (string, error) {
	raw := featureReader()
	feat := normalize(raw)
	if !isValidFeature(feat) {
		return "", ErrMachineIDUnavailable
	}
	return feat, nil
}

// normalize 统一为去空白、小写的形式。
func normalize(s string) string {
	s = strings.TrimSpace(s)
	s = strings.ReplaceAll(s, "-", "")
	s = strings.ReplaceAll(s, "{", "")
	s = strings.ReplaceAll(s, "}", "")
	return strings.ToLower(s)
}

// isValidFeature 判定特征是否有效。
func isValidFeature(feat string) bool {
	if len(feat) < minFeatureLen {
		return false
	}
	if isAllSameRune(feat) { // 全 0 / 全相同，多见于虚拟机默认值
		return false
	}
	return true
}

func isAllSameRune(s string) bool {
	if s == "" {
		return true
	}
	first := s[0]
	for i := 0; i < len(s); i++ {
		if s[i] != first {
			return false
		}
	}
	return true
}

// readPlatformID 按平台读取原始标识，失败时返回空串（交由上层判定为不可用）。
func readPlatformID() string {
	switch runtime.GOOS {
	case "darwin":
		return readDarwinUUID()
	case "linux":
		return readLinuxMachineID()
	case "windows":
		return readWindowsMachineGUID()
	default:
		return ""
	}
}

// readDarwinUUID 通过 ioreg 读取硬件 IOPlatformUUID。
func readDarwinUUID() string {
	out, err := exec.Command("ioreg", "-rd1", "-c", "IOPlatformExpertDevice").Output()
	if err != nil {
		return ""
	}
	re := regexp.MustCompile(`"IOPlatformUUID"\s*=\s*"([^"]+)"`)
	m := re.FindSubmatch(out)
	if len(m) < 2 {
		return ""
	}
	return string(m[1])
}

// readLinuxMachineID 读取 /etc/machine-id，回退到 dbus 的 machine-id。
func readLinuxMachineID() string {
	for _, p := range []string{"/etc/machine-id", "/var/lib/dbus/machine-id"} {
		if b, err := os.ReadFile(p); err == nil {
			if s := strings.TrimSpace(string(b)); s != "" {
				return s
			}
		}
	}
	return ""
}

// readWindowsMachineGUID 通过 reg 命令读取 MachineGuid，避免引入额外依赖。
func readWindowsMachineGUID() string {
	out, err := exec.Command("reg", "query",
		`HKLM\SOFTWARE\Microsoft\Cryptography`, "/v", "MachineGuid").Output()
	if err != nil {
		return ""
	}
	re := regexp.MustCompile(`MachineGuid\s+REG_SZ\s+([0-9A-Fa-f\-]+)`)
	m := re.FindSubmatch(out)
	if len(m) < 2 {
		return ""
	}
	return string(m[1])
}
