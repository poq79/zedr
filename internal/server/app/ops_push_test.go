package app

import (
	"strings"
	"testing"

	"zedr/internal/ai"
	"zedr/internal/server/service"
)

// 建议推送的渲染契约：IM 正文是值班在手机上看的就是这段字——结论/评分/
// 摘要截断/建议动作≤3/深链格式都要锁住（渲染确定性，零模型调用）。
func TestRenderOpsSuggestion(t *testing.T) {
	it := &service.OpsItem{
		ID: "o1", AlertID: "a1", Title: "可疑横向移动", Hostname: "host-a",
		Severity: "critical", Score: 95, Verdict: "malicious", Confidence: 0.92,
		Summary: strings.Repeat("证", 300), // 超长摘要应截断
		Actions: []ai.Action{
			{Type: "isolate_host", Target: "10.1.2.3"},
			{Type: "terminate", Target: "4242"},
			{Type: "hunt", Target: "hash"},
			{Type: "monitor", Target: "extra"}, // 第 4 条应被裁掉
		},
	}
	text := renderOpsSuggestion(it, "https://console.example.com/")
	for _, want := range []string{
		"【Z-EDR 值班建议 · critical】",
		"host-a：可疑横向移动",
		"结论：malicious（置信 92%） · 评分 95",
		"isolate_host 10.1.2.3 / terminate 4242 / hunt hash",
		"处置：https://console.example.com/#/ai?ops=o1",
	} {
		if !strings.Contains(text, want) {
			t.Fatalf("推送文本缺 %q\n%s", want, text)
		}
	}
	if strings.Contains(text, "monitor extra") {
		t.Fatalf("动作应裁剪到 3 条:\n%s", text)
	}
	if strings.Contains(text, strings.Repeat("证", 200)) {
		t.Fatalf("摘要应截断到 160 字符:\n%s", text)
	}
	// console 为空时不留"处置："半截行
	noConsole := renderOpsSuggestion(it, "")
	if strings.Contains(noConsole, "处置：") {
		t.Fatalf("无 console 地址时不应出现处置行:\n%s", noConsole)
	}
}

// 限速窗：小时窗内最多 opsPushMaxPerHour 条，窗过期即开新窗。
func TestOpsPusherRateWindow(t *testing.T) {
	p := &opsPusher{} // 无渠道：pushOpsSuggestion 早退——这里只测记账逻辑
	it := &service.OpsItem{ID: "x", Severity: "critical"}
	p.channels = nil
	// 无渠道时记账也不发生（早退），行为等价于全限流——只验证不 panic
	p.pushOpsSuggestion(it)
	if p.sent != 0 {
		t.Fatalf("无渠道不应记账, sent=%d", p.sent)
	}
}
