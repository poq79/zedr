package service

import (
	"strings"
	"testing"
)

// 简报文本是 IM 推送的最终形态：值班在手机上看的就是这段字。
// 锁三件事——关键数字都出现、空窗口有诚实话术、无模型依赖（确定性渲染）。
func TestDailyBriefingText(t *testing.T) {
	b := &DailyBriefing{
		WindowHours:  24,
		AlertsNew:    42,
		CriticalNew:  3,
		EventsOpen:   2,
		ChainHits:    1,
		OpsPending:   5,
		HostsOffline: 1,
		TopRules:     []BriefRule{{RuleID: "HG-001", Count: 12}, {RuleID: "CHAIN-DROP-EXEC-C2", Count: 1}},
		RecentCrit: []BriefAlert{
			{ID: "a1", Title: "测试标题", Hostname: "host-a", Score: 95},
		},
	}
	text := b.Text()
	for _, want := range []string{
		"近 24h", "42", "critical 3", "值班队列待审 5", "失联主机 1",
		"HG-001×12", "CHAIN-DROP-EXEC-C2×1", "[95] 测试标题 @ host-a",
	} {
		if !strings.Contains(text, want) {
			t.Fatalf("简报文本缺 %q\n%s", want, text)
		}
	}
	if strings.Contains(text, "无新增告警") {
		t.Fatal("非空窗口不应出现空窗口话术")
	}
}

func TestDailyBriefingTextEmpty(t *testing.T) {
	b := &DailyBriefing{WindowHours: 24}
	text := b.Text()
	if !strings.Contains(text, "无新增告警") {
		t.Fatalf("空窗口应出现诚实话术\n%s", text)
	}
}

// 待审建议摘要（主动面 #3）：简报正文必须点名"在等你处理的建议"，
// 不只报数字——这是"建议送不到人面前"断点的另一半修补。
func TestDailyBriefingTextOpsTop(t *testing.T) {
	b := &DailyBriefing{
		WindowHours: 24,
		OpsPending:  2,
		OpsTop: []BriefOps{
			{ID: "o1", Title: "可疑横向移动", Hostname: "host-a", Severity: "critical",
				Verdict: "malicious", Confidence: 0.92, Actions: []string{"isolate_host 10.1.2.3", "terminate 4242"}},
			{ID: "o2", Title: "计划任务持久化", Hostname: "host-b", Severity: "high"},
		},
	}
	text := b.Text()
	for _, want := range []string{"待审建议", "可疑横向移动 @ host-a", "isolate_host 10.1.2.3 / terminate 4242", "计划任务持久化 @ host-b"} {
		if !strings.Contains(text, want) {
			t.Fatalf("简报缺建议段内容 %q\n%s", want, text)
		}
	}
}
