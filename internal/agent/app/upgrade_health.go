//go:build windows
// +build windows

// 本文件是探针自升级的"健康自愈"层（2026-11-25，升级健康自愈轮）：
//
//  1. 换装前冒烟（smokeTestUpgradeBinary）：新二进制必须能跑且自报版本
//     与清单一致才允许换装。只验 sha256 不够——hash 正确的坏包（错架构/
//     依赖缺失/打包拿错文件）换上去就是全舰队崩溃循环，而那时本地回滚
//     源也已随 .old 清理消失；
//  2. 启动计数自动回滚（finalizeUpgradeBoot）：.old 备份在新版本"稳定
//     过窗"前不再删除；新版本连续 ≤3 次启动失败（与 SCM 恢复预算对齐）
//     则启动期自动把 .old 换回，下一轮重启即旧版本。对标 Red Hat
//     greenboot 的"启动健康窗 + N 次失败自动回滚"与 Trident 的
//     TargetBootFailed 语义（查阅日期 2026-11-25）；
//  3. 计划任务看门狗（ArmUpgradeWatchdog）：服务模式下升级退出同样消耗
//     SCM 恢复预算（5s/10s/30s 三级、ResetPeriod 1 天），24h 内第 4 次
//     异常终止后 SCM 不再拉起——同类产品实测事故（kanadehq/kanade #652，
//     2026-06）。退出前挂一次性计划任务，~90s 后服务仍停止则拉起并自删，
//     与 SCM 恢复互补、不依赖其预算。
package agentapp

import (
	"context"
	"encoding/json"
	"fmt"
	"log/slog"
	"os"
	"os/exec"
	"path/filepath"
	"strings"
	"syscall"
	"time"
)

const (
	// upgradeBootName 是新版本启动计数文件（数据目录）。
	upgradeBootName = "upgrade.boots.json"
	// upgradeBadSuffix 是自动回滚时被换下的失败镜像后缀（下次启动清理）。
	upgradeBadSuffix = ".bad"

	// upgradeMaxBadBoots 与 SCM 恢复预算（service_recovery.go 的
	// 5s/10s/30s 三级动作）对齐：超过这个次数 SCM 已无动作可用，
	// 回滚必须在此之前完成，绝不比它更晚止损。
	upgradeMaxBadBoots = 3

	// upgradeWatchdogTask 是升级兜底计划任务名。
	upgradeWatchdogTask = "ZEDRAgent-upgrade-watchdog"
)

// upgradeHealthyDelay 是新版本"稳定过窗"的观察时长：进程起来跑过这个
// 窗口即视为健康，清理 .old 与计数。取 60s——覆盖启动期崩溃（greenboot
// 同量级）；更长的运行时问题由服务端波次判定（版本翻转 + 稳定在线）兜住。
var upgradeHealthyDelay = 60 * time.Second

// bootRecord 是启动计数文件的形态。
type bootRecord struct {
	Boots int       `json:"boots"`
	At    time.Time `json:"at,omitempty"` // 本次启动时刻（用于"上次活过了健康窗"判定）
}

// ---------------------------------------------------------------- 换装前冒烟

// smokeTestUpgradeBinary 换装前的最后一道闸：执行新二进制的 -version
// 子命令（cmd/agent 在任何采集组件创建之前就返回，无副作用），10s 超时
// 防挂死。执行失败/输出无法解析/版本与清单不一致都拒绝换装。
func smokeTestUpgradeBinary(path, wantVersion string) error {
	ctx, cancel := context.WithTimeout(context.Background(), 10*time.Second)
	defer cancel()
	cmd := exec.CommandContext(ctx, path, "-version")
	// 用 CREATE_NO_WINDOW 而不是 DETACHED_PROCESS：后者会静默杀掉部分
	// 控制台程序（drill 轮实测），前者只隐藏窗口、执行语义正常
	cmd.SysProcAttr = &syscall.SysProcAttr{CreationFlags: 0x08000000}
	out, err := cmd.CombinedOutput()
	text := strings.TrimSpace(string(out))
	if err != nil {
		return fmt.Errorf("无法执行新二进制: %w（输出: %s）", err, text)
	}
	got := parseAgentVersion(text)
	if got == "" {
		return fmt.Errorf("新二进制未报告版本号（输出: %s）", text)
	}
	if compareVersions(got, wantVersion) != 0 {
		return fmt.Errorf("新二进制自报版本 %s 与清单 %s 不一致，拒装", got, wantVersion)
	}
	return nil
}

// parseAgentVersion 从 -version 输出（"zedr-agent 0.9.15"）里取版本号。
func parseAgentVersion(out string) string {
	for _, line := range strings.Split(out, "\n") {
		f := strings.Fields(strings.TrimSpace(line))
		if len(f) == 2 && f[0] == "zedr-agent" {
			return f[1]
		}
	}
	return ""
}

// ---------------------------------------------------------------- 启动计数

func readBootRecord(path string) bootRecord {
	var rec bootRecord
	raw, err := os.ReadFile(path)
	if err != nil {
		return rec
	}
	_ = json.Unmarshal(raw, &rec)
	return rec
}

func writeBootRecord(path string, rec bootRecord) {
	raw, err := json.Marshal(rec)
	if err != nil {
		return
	}
	_ = os.WriteFile(path, raw, 0o600)
}

// finalizeUpgradeBoot 在 applyPendingUpgrade 之后运行：维护"新版本未健康"
// 状态机。
//
//   - 上次启动活过了健康窗（At 距今 ≥ upgradeHealthyDelay）→ 计数清零：
//     重启原因不是新版本自身（计划重启/断电），不能把账算在它头上；
//   - 计数超过 upgradeMaxBadBoots → 判定新版本启动不健康，自动回滚：
//     当前 target（新版本）改名为 .bad，.old 备份（上一版本）就位为
//     target。当前进程仍是失败镜像（Windows 无法替换运行中镜像），
//     但**下一次重启必然拿到旧版本**——由 SCM 恢复或计划任务看门狗保证
//     那次重启发生；
//   - 否则计数 +1 并保留 .old，等 upgradeHealthyLoop 过窗后清理。
func finalizeUpgradeBoot(cfg *Config, log *slog.Logger) {
	exe, err := os.Executable()
	if err != nil {
		return
	}
	finalizeUpgradeBootAt(exe, cfg.Path(upgradeBootName), log)
}

// finalizeUpgradeBootAt 是 finalizeUpgradeBoot 的可测试核心（显式路径）。
func finalizeUpgradeBootAt(exe, counterPath string, log *slog.Logger) {
	if !fileExists(exe + upgradeOldSuffix) {
		// 没有换装备份 = 没有待确认的新版本；顺手清掉可能残留的计数
		_ = os.Remove(counterPath)
		return
	}

	rec := readBootRecord(counterPath)
	if !rec.At.IsZero() && time.Since(rec.At) >= upgradeHealthyDelay {
		rec.Boots = 0
	}
	rec.Boots++
	rec.At = time.Now()

	if rec.Boots > upgradeMaxBadBoots {
		bad := exe + upgradeBadSuffix
		_ = os.Remove(bad) // 上一轮回滚的失败镜像已无人持有
		if err := os.Rename(exe, bad); err != nil {
			// 连改名都失败：保留现场，计数继续累积（下次启动再试）
			log.Warn("self_upgrade_revert_failed", "stage", "rename_current", "err", err)
			writeBootRecord(counterPath, rec)
			return
		}
		if err := os.Rename(exe+upgradeOldSuffix, exe); err != nil {
			// 回滚源不可用：尽力还原，绝不留下没有二进制的目标路径
			_ = os.Rename(bad, exe)
			log.Warn("self_upgrade_revert_failed", "stage", "restore_old", "err", err,
				"hint", "旧版本备份无法就位，需人工检查安装目录")
			writeBootRecord(counterPath, rec)
			return
		}
		_ = os.Remove(counterPath)
		log.Warn("self_upgrade_auto_reverted", "bad", filepath.Base(bad),
			"boots", rec.Boots,
			"note", "新版本连续启动失败，已自动回滚到上一版本；当前进程仍是失败镜像，下次重启生效")
		return
	}

	writeBootRecord(counterPath, rec)
	log.Warn("self_upgrade_boot_pending", "boots", rec.Boots, "max", upgradeMaxBadBoots,
		"hint", "新版本待健康确认（稳定运行后自动清理旧版本备份）")
}

// upgradeHealthyLoop 后台等待健康窗：进程稳定跑过 upgradeHealthyDelay
// 即删除 .old 与计数，把"新版本健康"事实落定。删除 .old 失败（异常锁）
// 时保留计数，下次启动会重新计数——宁可多看几次，也不留"半健康"状态。
func upgradeHealthyLoop(cfg *Config, log *slog.Logger) {
	time.Sleep(upgradeHealthyDelay)
	exe, err := os.Executable()
	if err != nil {
		return
	}
	upgradeHealthyCleanupAt(exe, cfg.Path(upgradeBootName), log)
}

// upgradeHealthyCleanupAt 是健康清理的可测试核心（显式路径）。
func upgradeHealthyCleanupAt(exe, counterPath string, log *slog.Logger) {
	old := exe + upgradeOldSuffix
	if !fileExists(old) {
		_ = os.Remove(counterPath)
		return
	}
	if err := os.Remove(old); err != nil {
		log.Warn("self_upgrade_healthy_cleanup_failed", "err", err,
			"hint", "旧版本备份删除失败，保留计数待下次启动重试")
		return
	}
	_ = os.Remove(counterPath)
	log.Info("self_upgrade_healthy", "note", "新版本已稳定运行，旧版本备份已清理")
}

// ---------------------------------------------------------------- 计划任务看门狗

// ArmUpgradeWatchdog 注册一次性计划任务：~90s 后执行 `exe -watchdog`。
// 服务模式下升级退出会消耗 SCM 恢复预算（3 次），预算耗尽后 SCM 不再
// 拉起——看门狗是进程外兜底（同类产品事故的直接教训）。失败只告警：
// SCM 恢复仍是主路径。
func ArmUpgradeWatchdog(exe string, log *slog.Logger) {
	when := time.Now().Add(90 * time.Second)
	// 跨午夜时 /ST 的 HH:mm 会落到"今天已过去"的时刻，schtasks 拒绝；
	// 放弃挂载（SCM 主路径仍在），而不是给一个错误时间。
	if when.Day() != time.Now().Day() {
		log.Warn("self_upgrade_watchdog_skip", "hint", "临近午夜，跳过看门狗挂载（SCM 恢复仍生效）")
		return
	}
	tr := fmt.Sprintf(`"%s" -watchdog`, exe)
	args := []string{"/Create", "/F", "/TN", upgradeWatchdogTask, "/TR", tr,
		"/SC", "ONCE", "/ST", when.Format("15:04")}
	out, err := runSchtasks(args...)
	if err != nil {
		// /SD 的日期格式随系统区域（MM/DD/YYYY vs YYYY/MM/DD）。首次不带
		// /SD（默认今天）已是最稳形态；失败再按两种格式各试一次。
		for _, date := range []string{when.Format("01/02/2006"), when.Format("2006/01/02")} {
			if out, err = runSchtasks(append(args, "/SD", date)...); err == nil {
				break
			}
		}
	}
	if err != nil {
		log.Warn("self_upgrade_watchdog_arm_failed", "err", err,
			"out", strings.TrimSpace(out))
		return
	}
	log.Warn("self_upgrade_watchdog_armed", "at", when.Format("15:04:05"),
		"note", "SCM 预算耗尽时由计划任务兜底拉起服务")
}

// CleanupUpgradeWatchdogTask 清理上一轮升级遗留的一次性任务（启动时调用；
// 任务本身跑完也会自删，这里只是兜底，并不在意"任务不存在"的错误）。
func CleanupUpgradeWatchdogTask(log *slog.Logger) {
	out, err := runSchtasks("/Delete", "/F", "/TN", upgradeWatchdogTask)
	_ = out
	if err != nil {
		return // 任务不存在是常态（绝大多数启动不是升级后的重启）
	}
	if log != nil {
		log.Info("self_upgrade_watchdog_task_cleaned")
	}
}

// runSchtasks 统一以隐藏窗口执行 schtasks（服务进程无控制台，绝不能让
// 子进程弹窗）。
func runSchtasks(args ...string) (string, error) {
	cmd := exec.Command("schtasks", args...)
	cmd.SysProcAttr = &syscall.SysProcAttr{CreationFlags: 0x08000000}
	out, err := cmd.CombinedOutput()
	return string(out), err
}
