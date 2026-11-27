package service

// 批量升级编排的状态机单测：真实临时 SQLite + 直接驱动仓储模拟探针行为
// （心跳=版本翻转，Complete=指令回执）。波次参数在测试里调小（pollEvery
// 10ms / waveTimeout 2s）换取可接受的运行时长，语义与生产值完全一致。

import (
	"encoding/json"
	"context"
	"io"
	"log/slog"
	"path/filepath"
	"strings"
	"testing"
	"time"

	"zedr/internal/server/repository"

	"zedr/internal/server/domain"
	"zedr/internal/server/repository/sqlite"
)

// fleetHarness 是一套最小装配：AgentService 作为指令面 + 调小节奏的编排器。
type fleetHarness struct {
	svc  *UpgradeService
	ups  func(ctx context.Context, id, version string) error // 模拟心跳（版本翻转）
	fail func(ctx context.Context, cmdID, detail string) error // 模拟失败回执
}

func newFleetHarness(t *testing.T, waveSize int, timeout time.Duration) (*fleetHarness, func(ctx context.Context) []domain.AgentCommand) {
	return newFleetHarnessCfg(t, waveSize, timeout, 0, false)
}

// newFleetHarnessCfg 额外放开 soak 与批次持久化（11-25 增强用例）。
func newFleetHarnessCfg(t *testing.T, waveSize int, timeout, soak time.Duration, persist bool) (*fleetHarness, func(ctx context.Context) []domain.AgentCommand) {
	t.Helper()
	ctx := context.Background()
	store, repos, err := sqlite.Open(ctx, filepath.Join(t.TempDir(), "fleet.db"))
	if err != nil {
		t.Fatal(err)
	}
	t.Cleanup(func() { _ = store.Close() })
	log := slog.New(slog.NewTextHandler(io.Discard, nil))

	agent := &AgentService{repos: repos, cfg: Config{UpgradeEnabled: true}, log: log}
	svc := NewUpgradeService(repos, Config{
		UpgradeWaveSize: waveSize, UpgradeWaveTimeout: timeout,
		UpgradeWaveSoak: soak, UpgradeBatchPersist: persist,
	}, agent, log)
	svc.pollEvery = 10 * time.Millisecond

	return &fleetHarness{
		svc: svc,
		ups: func(_ context.Context, id, version string) error {
			return repos.Agents.UpdateHeartbeat(ctx, id, repository.HeartbeatStats{At: time.Now(), ProcCount: 10, CPUPercent: 1.0, MemMB: 2.0, IP: "10.0.0.1", Version: version})
		},
		fail: func(_ context.Context, cmdID, detail string) error {
			return repos.Commands.Complete(ctx, cmdID, "failed", detail, time.Now())
		},
	}, func(_ context.Context) []domain.AgentCommand {
		cmds, err := repos.Commands.ListRecent(ctx, 100)
		if err != nil {
			t.Fatal(err)
		}
		return cmds
	}
}

// seedAgent 直接经仓储造一台在线探针（版本 version）。
func (h *fleetHarness) seedAgent(t *testing.T, id, version string) {
	t.Helper()
	a := &domain.Agent{ID: id, Hostname: "h-" + id, OSVersion: "Windows Test", Version: version,
		MachineID: "m-" + id, Status: domain.AgentOnline,
		EnrolledAt: time.Now(), LastSeenAt: time.Now()}
	if err := h.svc.repos.Agents.Upsert(context.Background(), a); err != nil {
		t.Fatal(err)
	}
}

// persistedBatch 读取当前落盘批次（测试用：断言"波收口已持久化"）。
func (h *fleetHarness) persistedBatch() *persistedBatch {
	raw, ok, err := h.svc.repos.AIConfig.GetSetting(context.Background(), upgradeBatchKey)
	if err != nil || !ok || raw == "" {
		return nil
	}
	var pb persistedBatch
	if json.Unmarshal([]byte(raw), &pb) != nil {
		return nil
	}
	return &pb
}

// waitTerminal 轮询到批次离开 running/paused 活跃态（或超时）。
func waitTerminal(t *testing.T, svc *UpgradeService) *FleetSnapshot {
	t.Helper()
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		snap := svc.Snapshot()
		if snap != nil && snap.State != "running" && snap.State != "paused" {
			return snap
		}
		time.Sleep(5 * time.Millisecond)
	}
	t.Fatal("批次 10s 内未收口")
	return nil
}

// simulateSuccess 轮询快照，对所有 pending 且已拿到指令 ID 的主机模拟
// 探针行为（版本翻转）。跨越多波时自动跟进新波。
func (h *fleetHarness) simulateSuccess() {
	deadline := time.Now().Add(10 * time.Second)
	for time.Now().Before(deadline) {
		s := h.svc.Snapshot()
		if s == nil {
			time.Sleep(5 * time.Millisecond)
			continue
		}
		for _, w := range s.Waves {
			for _, e := range w.Hosts {
				if e.CommandID != "" && e.Status == "pending" {
					h.ups(context.Background(), e.AgentID, s.TargetVersion)
				}
			}
		}
		if s.State != "running" && s.State != "paused" {
			return
		}
		time.Sleep(5 * time.Millisecond)
	}
}

// TestFleetWaveProgression 3 台、每波 2 台：波 1 两台版本翻转 → 波 2 一台
// → done，三台全部 success，共 3 条 self_upgrade 指令。
func TestFleetWaveProgression(t *testing.T) {
	h, listCmds := newFleetHarness(t, 2, 3*time.Second)
	for _, id := range []string{"a1", "a2", "a3"} {
		h.seedAgent(t, id, "1.0.0")
	}

	snap, err := h.svc.StartFleet(context.Background(), nil, "2.0.0", "admin", false)
	if err != nil {
		t.Fatal(err)
	}
	if snap.QueueRemain != 3 {
		t.Fatalf("发起快照不对: queue=%d", snap.QueueRemain)
	}

	// 探针模拟器：跨波持续把 pending 主机升到目标版本
	go h.simulateSuccess()
	final := waitTerminal(t, h.svc)
	if final.State != "done" {
		t.Fatalf("批次应 done，实际 %s（%+v）", final.State, final.Summary)
	}
	for id, e := range final.Hosts {
		if e.Status != "success" {
			t.Fatalf("主机 %s 应 success，实际 %s（%s）", id, e.Status, e.Detail)
		}
	}
	if got := len(listCmds(context.Background())); got != 3 {
		t.Fatalf("应下发 3 条指令，实际 %d", got)
	}
}

// TestFleetPauseOnFailures 4 台、每波 2 台：波 1 双双失败 → 熔断 paused；
// resume 后波 2 成功 → done。失败计数只含 failed/timed_out。
func TestFleetPauseOnFailures(t *testing.T) {
	h, _ := newFleetHarness(t, 2, 3*time.Second)
	for _, id := range []string{"a1", "a2", "a3", "a4"} {
		h.seedAgent(t, id, "1.0.0")
	}

	if _, err := h.svc.StartFleet(context.Background(), nil, "2.0.0", "admin", false); err != nil {
		t.Fatal(err)
	}

	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		s := h.svc.Snapshot()
		if s == nil {
			time.Sleep(5 * time.Millisecond)
			continue
		}
		// 波 1 主机拿到指令后立即模拟失败回执
		for _, w := range s.Waves {
			for _, e := range w.Hosts {
				if e.CommandID != "" && e.Status == "pending" {
					h.fail(context.Background(), e.CommandID, "下载升级包失败: x")
				}
			}
		}
		if s.State == "paused" {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	snap := h.svc.Snapshot()
	if snap.State != "paused" {
		t.Fatalf("波 1 双失败应熔断 paused，实际 %s", snap.State)
	}
	for _, e := range snap.Waves[0].Hosts {
		if e.Status != "failed" {
			t.Fatalf("波 1 主机应 failed，实际 %s（%s）", e.Status, e.Detail)
		}
	}

	// 人工放行：波 2 两台由模拟器推向成功
	resumed, err := h.svc.Resume()
	if err != nil {
		t.Fatal(err)
	}
	if resumed.State != "running" {
		t.Fatalf("resume 后应 running，实际 %s", resumed.State)
	}
	go h.simulateSuccess()
	final := waitTerminal(t, h.svc)
	if final.State != "done" {
		t.Fatalf("resume 后应推到 done，实际 %s", final.State)
	}
}

// TestFleetAbort 波进行中中止：批次转 aborted，波内 pending 如实保留，
// 后续主机不再发起（queue 不清空也不跳过——aborted 就是冻结现场）。
func TestFleetAbort(t *testing.T) {
	h, _ := newFleetHarness(t, 1, 3*time.Second)
	for _, id := range []string{"a1", "a2", "a3"} {
		h.seedAgent(t, id, "1.0.0")
	}

	snap, err := h.svc.StartFleet(context.Background(), nil, "2.0.0", "admin", false)
	if err != nil {
		t.Fatal(err)
	}
	_ = snap

	// 等波 1 挂起（指令已入队、等待回执中）再中止：断言 pending 如实保留
	deadline := time.Now().Add(2 * time.Second)
	for time.Now().Before(deadline) {
		if s := h.svc.Snapshot(); s != nil && len(s.Waves) > 0 && s.Waves[0].Hosts[0].CommandID != "" {
			break
		}
		time.Sleep(5 * time.Millisecond)
	}
	// 不给波 1 回执（保持 pending 等待中），直接中止
	aborted, err := h.svc.Abort()
	if err != nil {
		t.Fatal(err)
	}
	if aborted.State != "aborted" {
		t.Fatalf("应 aborted，实际 %s", aborted.State)
	}
	w1 := aborted.Waves[0]
	if len(w1.Hosts) != 1 || w1.Hosts[0].Status != "pending" {
		t.Fatalf("波 1 应保留 pending，实际 %+v", w1.Hosts)
	}
	if aborted.QueueRemain != 2 {
		t.Fatalf("中止后剩余队列应保留 2 台，实际 %d", aborted.QueueRemain)
	}
	_ = snap

	// 中止后再发起 → 上一批次已结束，可以重新发起
	if _, err := h.svc.StartFleet(context.Background(), nil, "2.0.0", "admin", false); err != nil {
		t.Fatalf("aborted 后应可重新发起: %v", err)
	}
	if _, err := h.svc.Abort(); err != nil {
		t.Fatal(err)
	}
}

// TestFleetOfflineSkip 离线主机不预排队指令：1 在线 1 离线，在线的升级
// 成功，离线的在宽限窗后记 skipped_offline 收尾（宽限窗=测试调小的
// waveTimeout）。
func TestFleetOfflineSkip(t *testing.T) {
	h, listCmds := newFleetHarness(t, 2, 400*time.Millisecond)
	h.seedAgent(t, "online1", "1.0.0")
	offline := &domain.Agent{ID: "offline1", Hostname: "h-off", OSVersion: "Windows Test",
		Version: "1.0.0", MachineID: "m-off", Status: domain.AgentOffline,
		EnrolledAt: time.Now(), LastSeenAt: time.Now().Add(-time.Hour)}
	if err := h.svc.repos.Agents.Upsert(context.Background(), offline); err != nil {
		t.Fatal(err)
	}

	final := func() *FleetSnapshot {
		if _, err := h.svc.StartFleet(context.Background(), nil, "2.0.0", "admin", false); err != nil {
			t.Fatal(err)
		}
		// 在线那台升级成功（快照拿到指令 ID 后立即回执+翻转）
		deadline := time.Now().Add(5 * time.Second)
		for time.Now().Before(deadline) {
			s := h.svc.Snapshot()
			if s == nil {
				break
			}
			for _, w := range s.Waves {
				for _, e := range w.Hosts {
					if e.AgentID == "online1" && e.CommandID != "" && e.Status == "pending" {
						h.ups(context.Background(), "online1", "2.0.0")
					}
				}
			}
			if s.State != "running" && s.State != "paused" {
				return s
			}
			time.Sleep(5 * time.Millisecond)
		}
		t.Fatal("批次未收口")
		return nil
	}()

	if final.State != "done" {
		t.Fatalf("应 done，实际 %s", final.State)
	}
	if final.Hosts["offline1"].Status != "skipped_offline" {
		t.Fatalf("离线主机应 skipped_offline，实际 %+v", final.Hosts["offline1"])
	}
	if final.Hosts["online1"].Status != "success" {
		t.Fatalf("在线主机应 success，实际 %+v", final.Hosts["online1"])
	}
	for _, c := range listCmds(context.Background()) {
		if c.AgentID == "offline1" {
			t.Fatalf("离线主机不应有指令下发")
		}
	}
}

// TestFleetStartFilters 发起时的分流：已是目标版本=already_latest（零指令）、
// 更新=skipped_newer、Linux=skipped_linux——三类都不占波次、不下指令。
func TestFleetStartFilters(t *testing.T) {
	h, listCmds := newFleetHarness(t, 10, 2*time.Second)
	h.seedAgent(t, "same", "2.0.0")
	h.seedAgent(t, "newer", "3.0.0")
	linux := &domain.Agent{ID: "linux1", Hostname: "h-lx", OSVersion: "Linux 6.1 kali",
		Version: "1.0.0", MachineID: "m-lx", Status: domain.AgentOnline,
		EnrolledAt: time.Now(), LastSeenAt: time.Now()}
	if err := h.svc.repos.Agents.Upsert(context.Background(), linux); err != nil {
		t.Fatal(err)
	}

	if _, err := h.svc.StartFleet(context.Background(), nil, "2.0.0", "admin", false); err != nil {
		t.Fatal(err)
	}

	snap := waitTerminal(t, h.svc)
	if snap.State != "done" {
		t.Fatalf("全跳过批次应立即 done，实际 %s", snap.State)
	}
	if snap.Hosts["same"].Status != "already_latest" {
		t.Fatalf("同版本应 already_latest，实际 %+v", snap.Hosts["same"])
	}
	if snap.Hosts["newer"].Status != "skipped_newer" {
		t.Fatalf("更新版本应 skipped_newer，实际 %+v", snap.Hosts["newer"])
	}
	if snap.Hosts["linux1"].Status != "skipped_linux" {
		t.Fatalf("Linux 应 skipped_linux，实际 %+v", snap.Hosts["linux1"])
	}
	if got := len(listCmds(context.Background())); got != 0 {
		t.Fatalf("全跳过批次不应下发任何指令，实际 %d", got)
	}
}

// TestFleetSingleHostNoPause 单主机批次失败直接收尾（没有下一波可保护），
// 不进 paused 空转。
func TestFleetSingleHostNoPause(t *testing.T) {
	h, _ := newFleetHarness(t, 5, 2*time.Second)
	h.seedAgent(t, "solo", "1.0.0")

	if _, err := h.svc.StartFleet(context.Background(), nil, "2.0.0", "admin", false); err != nil {
		t.Fatal(err)
	}
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		s := h.svc.Snapshot()
		if s != nil {
			for _, w := range s.Waves {
				for _, e := range w.Hosts {
					if e.CommandID != "" && e.Status == "pending" {
						h.fail(context.Background(), e.CommandID, "拉取升级清单失败: x")
					}
				}
			}
			if s.State != "running" && s.State != "paused" {
				break
			}
		}
		time.Sleep(5 * time.Millisecond)
	}
	final := h.svc.Snapshot()
	if final.State != "done" {
		t.Fatalf("单主机失败应直接 done，实际 %s", final.State)
	}
	if final.Hosts["solo"].Status != "failed" {
		t.Fatalf("主机应 failed，实际 %+v", final.Hosts["solo"])
	}
}

// TestCompareVersionsNumeric 锁数值比较语义（VERSIONING §2）：0.10 > 0.9、
// 缺位补 0、v 前缀、预发布段退化字符串比较。
func TestCompareVersionsNumeric(t *testing.T) {
	cases := []struct {
		a, b string
		want int
	}{
		{"0.10", "0.9", 1}, {"0.9.14", "0.9.15", -1}, {"1.2", "1.2.0", 0},
		{"v2.0.0", "2.0.0", 0}, {"2.0.0", "2.0.1", -1},
		{"1.0.0-rc1", "1.0.0-rc2", -1},
	}
	for _, c := range cases {
		if got := compareVersions(c.a, c.b); got != c.want {
			t.Fatalf("compareVersions(%s,%s)=%d, want %d", c.a, c.b, got, c.want)
		}
	}
}

// ---------------------------------------------------------------- 11-25 增强用例

// TestFleetPersistFidelityAcrossRestart 持久化保真：波 1（canary 1 台）
// 成功后"重启"——新服务从 KV 恢复的是当前进度（波 1 结局 + 剩余队列），
// 不是起点快照。恢复为 paused，不自动推进。
func TestFleetPersistFidelityAcrossRestart(t *testing.T) {
	h, _ := newFleetHarnessCfg(t, 5, 30*time.Second, 0, true)
	for _, id := range []string{"a1", "a2", "a3"} {
		h.seedAgent(t, id, "1.0.0")
	}
	if _, err := h.svc.StartFleet(context.Background(), nil, "2.0.0", "admin", false); err != nil {
		t.Fatal(err)
	}

	// 波 1 是 canary 1 台：等它拿到指令并模拟成功；随后等"波收口落盘"
	// 真正发生（KV 里出现波 1 结局）——持久化以波为边界，测试不能抢跑。
	// 波 1 抽到哪台由 List 顺序决定，断言必须跟随实际主机 ID。
	var waveHost string
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		s := h.svc.Snapshot()
		if s != nil && len(s.Waves) >= 1 && len(s.Waves[0].Hosts) == 1 {
			waveHost = s.Waves[0].Hosts[0].AgentID
			if s.Waves[0].Hosts[0].CommandID != "" && s.Waves[0].Hosts[0].Status == "pending" {
				h.ups(context.Background(), waveHost, "2.0.0")
			}
			if persisted := h.persistedBatch(); persisted != nil &&
				len(persisted.Waves) >= 1 && persisted.Hosts[waveHost] != nil &&
				persisted.Hosts[waveHost].Status == "success" {
				break
			}
		}
		time.Sleep(10 * time.Millisecond)
	}
	if waveHost == "" {
		t.Fatal("波 1 未出现")
	}

	// "重启"：同一仓储上新建服务实例，按当前物料版本恢复
	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	svc2 := NewUpgradeService(h.svc.repos, Config{
		UpgradeWaveSize: 5, UpgradeWaveTimeout: 30 * time.Second, UpgradeBatchPersist: true,
	}, h.svc.enqueuer, log)
	svc2.pollEvery = 10 * time.Millisecond
	svc2.Restore("2.0.0")

	snap := svc2.Snapshot()
	if snap == nil {
		t.Fatal("持久化批次应可恢复")
	}
	if snap.State != "paused" {
		t.Fatalf("恢复后应为 paused（人工放行），实际 %s", snap.State)
	}
	if snap.StaleReason != "" {
		t.Fatalf("同版本恢复不应 stale: %s", snap.StaleReason)
	}
	if len(snap.Waves) < 1 || snap.Waves[0].Hosts[0].Status != "success" {
		t.Fatalf("波 1 结局应随批次恢复，实际 %+v", snap.Waves)
	}
	// 波 2 进行中重启：KV 里是"波 1 收口后"的状态（波 2 主机回到队列），
	// 恢复后剩余 2 台排队——Resume 会重新入队（重复指令对探针是无害的
	// no-op，报告口径正确优先于绝对去重）
	if snap.QueueRemain != 2 {
		t.Fatalf("恢复后队列应为剩余 2 台，实际 %d", snap.QueueRemain)
	}
	if snap.Hosts[waveHost].Status != "success" {
		t.Fatalf("波 1 主机应为 success，实际 %+v", snap.Hosts[waveHost])
	}
}

// TestFleetRestoreStaleVersion 恢复时目标版本漂移（运维在重启窗口换了
// 物料）：保持 paused 且标记 stale，Resume 被拒，要求 abort 重发。
func TestFleetRestoreStaleVersion(t *testing.T) {
	h, _ := newFleetHarnessCfg(t, 5, 30*time.Second, 0, true)
	for _, id := range []string{"a1", "a2"} {
		h.seedAgent(t, id, "1.0.0")
	}
	if _, err := h.svc.StartFleet(context.Background(), nil, "2.0.0", "admin", false); err != nil {
		t.Fatal(err)
	}

	log := slog.New(slog.NewTextHandler(io.Discard, nil))
	svc2 := NewUpgradeService(h.svc.repos, Config{
		UpgradeWaveSize: 5, UpgradeWaveTimeout: 30 * time.Second, UpgradeBatchPersist: true,
	}, h.svc.enqueuer, log)
	svc2.pollEvery = 10 * time.Millisecond
	svc2.Restore("3.0.0") // 物料已换到 3.0.0

	snap := svc2.Snapshot()
	if snap == nil || snap.StaleReason == "" {
		t.Fatalf("目标版本漂移应标记 stale，实际 %+v", snap)
	}
	if _, err := svc2.Resume(); err == nil {
		t.Fatal("stale 批次不允许 Resume")
	}
	// abort 后可正常重新发起
	if _, err := svc2.Abort(); err != nil {
		t.Fatalf("stale 批次应可 abort: %v", err)
	}
	if _, err := svc2.StartFleet(context.Background(), nil, "3.0.0", "admin", false); err != nil {
		t.Fatalf("abort 后应可按新版本重发: %v", err)
	}
	_, _ = svc2.Abort()
}

// TestFleetSuspectVersionGate 熔断暂停 → 版本记入可疑；同版本重发需 force。
func TestFleetSuspectVersionGate(t *testing.T) {
	h, _ := newFleetHarnessCfg(t, 5, 2*time.Second, 0, true)
	for _, id := range []string{"a1", "a2", "a3"} {
		h.seedAgent(t, id, "1.0.0")
	}
	if _, err := h.svc.StartFleet(context.Background(), nil, "2.0.0", "admin", false); err != nil {
		t.Fatal(err)
	}
	// canary 波唯一主机失败 → 熔断暂停
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		s := h.svc.Snapshot()
		if s != nil && len(s.Waves) >= 1 {
			for _, e := range s.Waves[0].Hosts {
				if e.CommandID != "" && e.Status == "pending" {
					h.fail(context.Background(), e.CommandID, "冒烟失败: bad package")
				}
			}
			if s.State == "paused" {
				break
			}
		}
		time.Sleep(10 * time.Millisecond)
	}
	if st := h.svc.Snapshot().State; st != "paused" {
		t.Fatalf("应熔断暂停，实际 %s", st)
	}
	if v, _ := h.svc.SuspectInfo(); v != "2.0.0" {
		t.Fatalf("可疑版本应为 2.0.0，实际 %q", v)
	}
	if _, err := h.svc.StartFleet(context.Background(), nil, "2.0.0", "admin", false); err == nil ||
		!strings.Contains(err.Error(), "force") {
		t.Fatalf("同版本无 force 应被拒，实际 err=%v", err)
	}
	if _, err := h.svc.Abort(); err != nil {
		t.Fatal(err)
	}
	// force 重发：放行并清除可疑标记
	if _, err := h.svc.StartFleet(context.Background(), nil, "2.0.0", "admin", true); err != nil {
		t.Fatalf("force 重发应放行: %v", err)
	}
	if v, _ := h.svc.SuspectInfo(); v != "" {
		t.Fatalf("force 后可疑版本应清除，实际 %q", v)
	}
	_, _ = h.svc.Abort()
}

// TestFleetGraceWindowOnlineNotDropped 回归：宽限窗内上线的主机不能被
// "点名"消费掉却永不入波（旧实现 pickOnline 会把它从队列摘走，批次
// 带病收尾、该主机永远 pending）。
func TestFleetGraceWindowOnlineNotDropped(t *testing.T) {
	h, _ := newFleetHarnessCfg(t, 5, 400*time.Millisecond, 0, false)
	h.seedAgent(t, "a1", "1.0.0")
	off := &domain.Agent{ID: "a2", Hostname: "h-a2", OSVersion: "Windows Test", Version: "1.0.0",
		MachineID: "m-a2", Status: domain.AgentOffline, EnrolledAt: time.Now(), LastSeenAt: time.Now()}
	if err := h.svc.repos.Agents.Upsert(context.Background(), off); err != nil {
		t.Fatal(err)
	}
	if _, err := h.svc.StartFleet(context.Background(), nil, "2.0.0", "admin", false); err != nil {
		t.Fatal(err)
	}

	// 后台：a1 拿指令即成功；宽限窗开始 ~80ms 后让 a2 上线
	go func() {
		deadline := time.Now().Add(5 * time.Second)
		flipped := false
		for time.Now().Before(deadline) {
			s := h.svc.Snapshot()
			if s != nil {
				for _, w := range s.Waves {
					for _, e := range w.Hosts {
						if e.CommandID != "" && e.Status == "pending" {
							h.ups(context.Background(), e.AgentID, "2.0.0")
						}
					}
				}
			}
			if !flipped && s != nil && len(s.Waves) >= 1 && s.Waves[0].Hosts[0].Status == "success" {
				time.Sleep(80 * time.Millisecond) // 进入宽限窗后再上线
				h.ups(context.Background(), "a2", "1.0.0")
				flipped = true
			}
			if s != nil && (s.State == "done" || s.State == "aborted") {
				return
			}
			time.Sleep(10 * time.Millisecond)
		}
	}()

	final := waitTerminal(t, h.svc)
	if final.State != "done" {
		t.Fatalf("应 done，实际 %s", final.State)
	}
	for id, e := range final.Hosts {
		if e.Status != "success" {
			t.Fatalf("主机 %s 应 success（宽限窗上线的不能被丢），实际 %+v", id, e)
		}
	}
}

// TestFleetSoakDelaysNextWave 波间 soak：成功波收口后必须等满观察窗才开
// 下一波。
func TestFleetSoakDelaysNextWave(t *testing.T) {
	h, _ := newFleetHarnessCfg(t, 5, 2*time.Second, 300*time.Millisecond, false)
	for _, id := range []string{"a1", "a2"} {
		h.seedAgent(t, id, "1.0.0")
	}
	if _, err := h.svc.StartFleet(context.Background(), nil, "2.0.0", "admin", false); err != nil {
		t.Fatal(err)
	}
	// 让波 1（canary a1）成功
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		s := h.svc.Snapshot()
		if s != nil && len(s.Waves) >= 1 {
			for _, e := range s.Waves[0].Hosts {
				if e.CommandID != "" && e.Status == "pending" {
					h.ups(context.Background(), e.AgentID, "2.0.0")
				}
			}
			if s.Waves[0].Hosts[0].Status == "success" {
				break
			}
		}
		time.Sleep(10 * time.Millisecond)
	}
	t0 := time.Now()
	time.Sleep(120 * time.Millisecond)
	if n := len(h.svc.Snapshot().Waves); n != 1 {
		t.Fatalf("soak 窗内不应开新波，实际 %d 波", n)
	}
	for time.Now().Before(t0.Add(2 * time.Second)) {
		if n := len(h.svc.Snapshot().Waves); n >= 2 {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if gap := time.Since(t0); gap < 250*time.Millisecond {
		t.Fatalf("波 2 在 soak 窗内就开了（间隔 %v）", gap)
	}
	// 收尾：把波 2 推成功
	go h.simulateSuccess()
	final := waitTerminal(t, h.svc)
	if final.State != "done" {
		t.Fatalf("应 done，实际 %s", final.State)
	}
}

// TestFleetHistoryAfterDone 完成批次写历史（摘要），批次 KV 清空但历史留存。
func TestFleetHistoryAfterDone(t *testing.T) {
	h, _ := newFleetHarnessCfg(t, 5, 2*time.Second, 0, true)
	for _, id := range []string{"a1", "a2"} {
		h.seedAgent(t, id, "1.0.0")
	}
	if _, err := h.svc.StartFleet(context.Background(), nil, "2.0.0", "admin", false); err != nil {
		t.Fatal(err)
	}
	go h.simulateSuccess()
	final := waitTerminal(t, h.svc)
	if final.State != "done" {
		t.Fatalf("应 done，实际 %s", final.State)
	}
	// 历史摘要是 done 状态之后异步落库的：全包并行跑时直接读会偶发读空。
	// 等它出现（最多 2s），而不是把调度延迟当成产品缺陷。
	var items []HistoryItem
	deadline := time.Now().Add(2 * time.Second)
	for {
		items = h.svc.History()
		if len(items) == 1 || time.Now().After(deadline) {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	if len(items) != 1 {
		t.Fatalf("历史应有 1 条，实际 %d", len(items))
	}
	if items[0].State != "done" || items[0].Target != "2.0.0" || items[0].Total != 2 {
		t.Fatalf("历史摘要不对: %+v", items[0])
	}
}

// TestFleetCanaryTimeoutNotSuspect canary 单台 timed_out 是运维延迟而不是
// 包坏证据：熔断暂停但不隔离版本（11-25 E2E 实测：手动重启超过收口预算
// 把好版本打成可疑）。failed 回执（冒烟/下载失败）才是包坏证据。
func TestFleetCanaryTimeoutNotSuspect(t *testing.T) {
	h, _ := newFleetHarnessCfg(t, 5, 120*time.Millisecond, 0, true)
	for _, id := range []string{"a1", "a2", "a3"} {
		h.seedAgent(t, id, "1.0.0")
	}
	if _, err := h.svc.StartFleet(context.Background(), nil, "2.0.0", "admin", false); err != nil {
		t.Fatal(err)
	}
	// 不给任何回执：canary 单台在 120ms 波预算内必然 timed_out
	deadline := time.Now().Add(5 * time.Second)
	for time.Now().Before(deadline) {
		if s := h.svc.Snapshot(); s != nil && s.State == "paused" {
			break
		}
		time.Sleep(10 * time.Millisecond)
	}
	snap := h.svc.Snapshot()
	if snap.State != "paused" {
		t.Fatalf("canary 超时应熔断暂停，实际 %s", snap.State)
	}
	if v, _ := h.svc.SuspectInfo(); v != "" {
		t.Fatalf("canary timed_out 不应隔离版本，实际 suspect=%q", v)
	}
	_, _ = h.svc.Abort()
}
