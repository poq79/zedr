package app

import (
	"fmt"
	"strings"
	"sync"
	"time"

	"zedr/internal/server/notify"
	"zedr/internal/server/service"
)

// ops_push.go —— AI 值班建议入队即推送（2026-12-05，AI 主动面补齐 #1）。
//
// 设计口径：建议"生成"了却只在队列页等人来看 = 触达断点（业界 agentic
// SOC 的核心跳就是"高风险建议即时升级给人"）。本推送把新建议经既有 IM
// 文本通道（notify.TextSender，S10 简报同款）推给值班，正文=结论+建议
// 动作+深链直达队列条目。
//
// 纪律（与告警通知同构）：
//   - 旁路：推送失败只记日志，绝不反压调查/入库主链路（回调在 service
//     侧锁外触发，且 panic 被 recover）；
//   - 默认关（HG_SERVER_OPS_PUSH）：主动推手机的消息一律显式打开；
//   - 限速窗：每小时 opsPushMaxPerHour 条上限——入队本身已过 zero-click
//     三道闸与爆发聚合，这里只是防配置失误后的轰炸（对齐 IM 渠道自己的
//     30 条/小时语义，阈值更保守因为建议比告警更"重"）。

const opsPushMaxPerHour = 20

type opsPusher struct {
	channels []notify.Channel
	console  string // 管理台基址（深链前缀；空=不带链接）
	mu       sync.Mutex
	winStart time.Time
	sent     int
}

// pushOpsSuggestion 渲染并推送一条新建议。限速窗按小时整窗截断
// （与 IM 渠道 rate window 同口径：窗口过期即开新窗）。
func (p *opsPusher) pushOpsSuggestion(it *service.OpsItem) {
	if it == nil || len(p.channels) == 0 {
		return
	}
	p.mu.Lock()
	now := time.Now()
	if p.winStart.IsZero() || now.Sub(p.winStart) >= time.Hour {
		p.winStart = now
		p.sent = 0
	}
	if p.sent >= opsPushMaxPerHour {
		p.mu.Unlock()
		return // 限速窗内静默丢弃（队列页永远是最新事实源）
	}
	p.sent++
	p.mu.Unlock()

	text := renderOpsSuggestion(it, p.console)
	for _, ch := range p.channels {
		ts, ok := ch.(notify.TextSender)
		if !ok {
			continue
		}
		_ = ts.SendText(text)
	}
}

// renderOpsSuggestion 把一条值班建议渲染成 IM 纯文本。
// 确定性渲染、零模型调用：IM 卡片是"要不要现在打开控制台"，细节去队列看。
func renderOpsSuggestion(it *service.OpsItem, console string) string {
	var sb strings.Builder
	sb.WriteString("【Z-EDR 值班建议 · " + it.Severity + "】\n")
	sb.WriteString(it.Hostname + "：" + it.Title + "\n")
	if it.Verdict != "" {
		sb.WriteString(fmt.Sprintf("结论：%s（置信 %d%%）", it.Verdict, int(it.Confidence*100)))
		if it.Score > 0 {
			sb.WriteString(fmt.Sprintf(" · 评分 %d", it.Score))
		}
		sb.WriteString("\n")
	}
	if sum := strings.TrimSpace(it.Summary); sum != "" {
		sb.WriteString("摘要：" + clipRunes(sum, 160) + "\n")
	}
	if len(it.Actions) > 0 {
		acts := make([]string, 0, len(it.Actions))
		for _, a := range it.Actions {
			s := a.Type
			if a.Target != "" {
				s += " " + clipRunes(a.Target, 60)
			}
			acts = append(acts, s)
		}
		if len(acts) > 3 {
			acts = acts[:3]
		}
		sb.WriteString("建议：" + strings.Join(acts, " / ") + "（需人工审批）\n")
	}
	if console != "" {
		sb.WriteString("处置：" + strings.TrimRight(console, "/") +
			"/#/ai?ops=" + it.ID)
	}
	return strings.TrimRight(sb.String(), "\n")
}

// clipRunes 按 rune 截断（中文不乱码）。
func clipRunes(s string, n int) string {
	r := []rune(s)
	if len(r) <= n {
		return s
	}
	return string(r[:n]) + "…"
}
