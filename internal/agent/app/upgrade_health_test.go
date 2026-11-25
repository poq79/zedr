//go:build windows
// +build windows

package agentapp

// 升级健康自愈层的单测：冒烟解析、启动计数/自动回滚、健康清理。
// 真实二进制冒烟（-version 执行成功路径）由 E2E 覆盖——单测里测试进程
// 自身不是 zedr-agent，只能覆盖失败/解析路径。

import (
	"io"
	"log/slog"
	"os"
	"path/filepath"
	"testing"
	"time"
)

func testLog() *slog.Logger { return slog.New(slog.NewTextHandler(io.Discard, nil)) }

func TestParseAgentVersion(t *testing.T) {
	cases := map[string]string{
		"zedr-agent 0.9.15\n":       "0.9.15",
		"noise\nzedr-agent 1.0.0\n": "1.0.0",
		"zedr-agent\n":              "",
		"":                          "",
		"zedr-agent 0.9.15 extra":   "",
	}
	for in, want := range cases {
		if got := parseAgentVersion(in); got != want {
			t.Fatalf("parseAgentVersion(%q)=%q, want %q", in, got, want)
		}
	}
}

func TestSmokeRejectsMissingBinary(t *testing.T) {
	if err := smokeTestUpgradeBinary(filepath.Join(t.TempDir(), "nope.exe"), "1.0.0"); err == nil {
		t.Fatal("不存在的二进制应冒烟失败")
	}
}

func TestFinalizeBootCountsAndAutoReverts(t *testing.T) {
	dir := t.TempDir()
	exe := filepath.Join(dir, "zedr-agent.exe")
	old := exe + upgradeOldSuffix
	counter := filepath.Join(dir, "upgrade.boots.json")
	bad := exe + upgradeBadSuffix

	if err := os.WriteFile(exe, []byte("NEW-BINARY"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(old, []byte("OLD-BINARY"), 0o644); err != nil {
		t.Fatal(err)
	}
	log := testLog()

	// 前 3 次启动：只计数，.old 保留
	for i := 1; i <= upgradeMaxBadBoots; i++ {
		finalizeUpgradeBootAt(exe, counter, log)
		if _, err := os.Stat(old); err != nil {
			t.Fatalf("第 %d 次启动后 .old 不应被删除: %v", i, err)
		}
		rec := readBootRecord(counter)
		if rec.Boots != i {
			t.Fatalf("第 %d 次启动后计数应为 %d，实际 %d", i, i, rec.Boots)
		}
	}

	// 第 4 次：自动回滚——target 变回旧内容，失败镜像进 .bad，计数清除
	finalizeUpgradeBootAt(exe, counter, log)
	got, err := os.ReadFile(exe)
	if err != nil {
		t.Fatal(err)
	}
	if string(got) != "OLD-BINARY" {
		t.Fatalf("回滚后 target 应为旧版本内容，实际 %q", string(got))
	}
	if _, err := os.Stat(bad); err != nil {
		t.Fatalf(".bad 失败镜像应保留: %v", err)
	}
	if _, err := os.Stat(old); err == nil {
		t.Fatal("回滚后 .old 应已消耗")
	}
	if _, err := os.Stat(counter); err == nil {
		t.Fatal("回滚后计数应清除")
	}
}

func TestFinalizeBootResetsAfterHealthyWindow(t *testing.T) {
	dir := t.TempDir()
	exe := filepath.Join(dir, "zedr-agent.exe")
	counter := filepath.Join(dir, "upgrade.boots.json")
	if err := os.WriteFile(exe, []byte("NEW"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(exe+upgradeOldSuffix, []byte("OLD"), 0o644); err != nil {
		t.Fatal(err)
	}
	// 上次启动时刻停在健康窗之外：说明那次启动活过了健康窗，重启原因
	// 不是新版本（计划重启/断电），计数必须清零而不是继续累积
	writeBootRecord(counter, bootRecord{Boots: 99, At: time.Now().Add(-2 * upgradeHealthyDelay)})
	finalizeUpgradeBootAt(exe, counter, testLog())
	rec := readBootRecord(counter)
	if rec.Boots != 1 {
		t.Fatalf("活过健康窗的上一轮启动后计数应重置为 1，实际 %d", rec.Boots)
	}
}

func TestHealthyCleanup(t *testing.T) {
	dir := t.TempDir()
	exe := filepath.Join(dir, "zedr-agent.exe")
	counter := filepath.Join(dir, "upgrade.boots.json")
	if err := os.WriteFile(exe, []byte("NEW"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(exe+upgradeOldSuffix, []byte("OLD"), 0o644); err != nil {
		t.Fatal(err)
	}
	if err := os.WriteFile(counter, []byte(`{"boots":1}`), 0o644); err != nil {
		t.Fatal(err)
	}
	upgradeHealthyCleanupAt(exe, counter, testLog())
	if _, err := os.Stat(exe + upgradeOldSuffix); err == nil {
		t.Fatal("健康清理后 .old 应删除")
	}
	if _, err := os.Stat(counter); err == nil {
		t.Fatal("健康清理后计数应删除")
	}
}
