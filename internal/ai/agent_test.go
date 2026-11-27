package ai

import (
	"context"
	"encoding/json"
	"errors"
	"fmt"
	"net/http"
	"net/http/httptest"
	"strings"
	"testing"
	"time"
)

// fakeRawServer 起一个假模型服务：解码请求体交给 fn，返回 fn 的结果。
func fakeRawServer(t *testing.T, fn func(body map[string]any) map[string]any) string {
	t.Helper()
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		if r.URL.Path != "/v1/chat/completions" {
			http.NotFound(w, r)
			return
		}
		var body map[string]any
		_ = json.NewDecoder(r.Body).Decode(&body)
		w.Header().Set("Content-Type", "application/json")
		_ = json.NewEncoder(w).Encode(fn(body))
	}))
	t.Cleanup(srv.Close)
	return srv.URL
}

// fakeAgentModel 按脚本返回响应，并记录每一次请求体（用于断言回喂内容）。
type fakeAgentModel struct {
	responses []string // 依次返回的 assistant content（可为工具调用 JSON）
	requests  []map[string]any
}

func newAgentEngine(t *testing.T, fm *fakeAgentModel) *Engine {
	t.Helper()
	srv := fakeRawServer(t, func(body map[string]any) map[string]any {
		fm.requests = append(fm.requests, body)
		idx := len(fm.requests) - 1
		content := ""
		if idx < len(fm.responses) {
			content = fm.responses[idx]
		}
		msg := map[string]any{"content": content}
		if strings.HasPrefix(content, "TOOLCALL:") {
			// 格式：TOOLCALL:<id>:<name>:<args-json>
			parts := strings.SplitN(strings.TrimPrefix(content, "TOOLCALL:"), ":", 3)
			msg["content"] = ""
			msg["tool_calls"] = []map[string]any{{
				"id": parts[0], "type": "function",
				"function": map[string]any{"name": parts[1], "arguments": parts[2]},
			}}
		}
		return map[string]any{
			"choices": []map[string]any{{"message": msg, "finish_reason": "stop"}},
			"usage":   map[string]any{"total_tokens": 10},
		}
	})
	eng := NewEngine(Config{Slots: map[string]SlotConfig{
		SlotTriage: {Provider: "openai", BaseURL: srv, Model: "fake-model", Timeout: 5 * time.Second, Enabled: true},
	}}, testLogger())
	return eng
}

type recordingExecutor struct {
	calls  []string
	result string
	err    error
}

func (r *recordingExecutor) Execute(_ context.Context, name string, _ json.RawMessage) (string, error) {
	r.calls = append(r.calls, name)
	if r.err != nil {
		return "", r.err
	}
	return r.result, nil
}

func agentToolsForTest() []AgentTool {
	return []AgentTool{{Name: "host_recent_alerts", Description: "test", Parameters: json.RawMessage(`{"type":"object"}`)}}
}

const agentFinalJSON = `{"summary":"样本未扩散","verdict":"suspicious","confidence":0.7,` +
	`"findings":[{"text":"其他主机未检出同一样本","citations":["abc123"]}],` +
	`"actions":[{"type":"hunt","target":"EVAL","detail":"检索扩散","requires_approval":false}]}`

// 完整循环：工具调用 → 结果回喂 → 最终 JSON；引用/审批/引擎标注。
func TestAgentInvestigateLoop(t *testing.T) {
	fm := &fakeAgentModel{responses: []string{
		`TOOLCALL:call1:host_recent_alerts:{"limit":5}`,
		agentFinalJSON,
	}}
	eng := newAgentEngine(t, fm)
	// 工具结果里必须真实出现被引用的 ID：引用硬校验只认简报/工具结果里
	// 出现过的字符串（这是本轮新增的“编造引用剔除”契约）。
	ex := &recordingExecutor{result: `{"count":0,"alert_id":"abc123"}`}

	rep := eng.AgentInvestigate(context.Background(), "告警 X：测试", agentToolsForTest(), ex)
	if rep.Degraded {
		t.Fatalf("不应降级: %s", rep.DegradedReason)
	}
	if rep.Engine != "llm" || rep.Model != "openai-compatible:fake-model" {
		t.Fatalf("引擎标注不对: %s/%s", rep.Engine, rep.Model)
	}
	if len(ex.calls) != 1 || ex.calls[0] != "host_recent_alerts" {
		t.Fatalf("工具应被调用一次: %v", ex.calls)
	}
	if rep.ToolCalls != 1 || len(rep.Steps) != 1 {
		t.Fatalf("步数记录不对: calls=%d steps=%d", rep.ToolCalls, len(rep.Steps))
	}
	if rep.Verdict != "suspicious" || !rep.Grounded || rep.Uncited != 0 || rep.InvalidCitations != 0 {
		t.Fatalf("结论/引用不对: %+v", rep)
	}
	if rep.Steps[0].LatencyMs < 0 {
		t.Fatalf("每步延迟应被记录: %+v", rep.Steps[0])
	}
	if rep.TokensUsed == 0 || rep.TerminationReason != "model_text" {
		t.Fatalf("token/终止原因应被记录: tokens=%d reason=%s", rep.TokensUsed, rep.TerminationReason)
	}
	if len(rep.Actions) != 1 || !rep.Actions[0].RequiresApproval {
		t.Fatal("处置建议必须被强制人工确认")
	}
	// 第二次请求必须携带 tool 消息（工具结果回喂）
	if len(fm.requests) != 2 {
		t.Fatalf("应有两次模型调用，实际 %d", len(fm.requests))
	}
	msgs, _ := fm.requests[1]["messages"].([]any)
	foundTool := false
	for _, m := range msgs {
		if mm, ok := m.(map[string]any); ok && mm["role"] == "tool" {
			foundTool = true
		}
	}
	if !foundTool {
		t.Fatal("工具结果没有回喂给模型")
	}
}

// 未知工具：不执行、错误作为结果回喂，模型仍能收尾。
func TestAgentRejectsUnknownTool(t *testing.T) {
	fm := &fakeAgentModel{responses: []string{
		`TOOLCALL:call1:delete_everything:{}`,
		agentFinalJSON,
	}}
	eng := newAgentEngine(t, fm)
	ex := &recordingExecutor{result: "ok"}
	rep := eng.AgentInvestigate(context.Background(), "brief", agentToolsForTest(), ex)
	if len(ex.calls) != 0 {
		t.Fatalf("未知工具绝不能被执行: %v", ex.calls)
	}
	if len(rep.Steps) != 1 || !strings.Contains(rep.Steps[0].Err, "未知工具") {
		t.Fatalf("应记录未知工具错误: %+v", rep.Steps)
	}
	if rep.Degraded {
		t.Fatal("模型收尾成功时不应降级")
	}
}

// 步数硬顶：模型一直要工具 → 到上限强制收尾并标注；不无限循环。
func TestAgentStepLimit(t *testing.T) {
	seq := make([]string, agentMaxSteps)
	for i := range seq {
		// 参数必须逐步不同：否则会先触发新增的重复指纹治理，
		// 测到的就不是“步数硬顶”了。
		seq[i] = fmt.Sprintf(`TOOLCALL:c%d:host_recent_alerts:{"limit":%d}`, i, i+1)
	}
	fm := &fakeAgentModel{responses: seq}
	eng := newAgentEngine(t, fm)
	rep := eng.AgentInvestigate(context.Background(), "brief", agentToolsForTest(), &recordingExecutor{result: `{"count":1}`})
	if len(fm.requests) != agentMaxSteps {
		t.Fatalf("模型调用次数应等于步数上限 %d，实际 %d", agentMaxSteps, len(fm.requests))
	}
	if !rep.StepsLimitReached {
		t.Fatal("应标注触顶")
	}
	if !rep.Degraded || !strings.Contains(rep.DegradedReason, "未给出结论") {
		t.Fatalf("触顶无结论时应降级并说明: %+v", rep)
	}
	// 最后一次调用必须带 tool_choice:none（收尾调用）
	last := fm.requests[len(fm.requests)-1]
	if last["tool_choice"] != "none" {
		t.Fatalf("收尾调用应 tool_choice=none，实际 %v", last["tool_choice"])
	}
}

// 重复工具调用治理：同一 (tool,args) 第 3 次跳过、第 4 次强制收尾；
// 被跳过的调用仍要有 tool 消息（协议要求每个 tool_call_id 都有回应）。
func TestAgentDuplicateToolCallGuard(t *testing.T) {
	call := `TOOLCALL:c:host_recent_alerts:{"limit":5}`
	fm := &fakeAgentModel{responses: []string{call, call, call, call, agentFinalJSON}}
	eng := newAgentEngine(t, fm)
	ex := &recordingExecutor{result: `{"count":0,"alert_id":"abc123"}`}

	rep := eng.AgentInvestigate(context.Background(), "告警 X：测试", agentToolsForTest(), ex)
	if len(ex.calls) != 2 {
		t.Fatalf("第 3/4 次重复不应执行，实际执行 %d 次: %v", len(ex.calls), ex.calls)
	}
	if rep.TerminationReason != "duplicate_loop" {
		t.Fatalf("终止原因应为 duplicate_loop，实际 %q", rep.TerminationReason)
	}
	var skipped int
	for _, s := range rep.Steps {
		if s.Skipped {
			skipped++
		}
	}
	if skipped != 2 {
		t.Fatalf("应有 2 条跳过记录，实际 %d: %+v", skipped, rep.Steps)
	}
	// 最后一步（强制收尾）之前必须已有跳过说明回喂给模型
	last := fm.requests[len(fm.requests)-1]
	if last["tool_choice"] != "none" {
		t.Fatalf("重复失控后应 tool_choice=none 收尾，实际 %v", last["tool_choice"])
	}
}

// 引用硬校验：编造的引用被剔除并计数，不能算 grounded。
func TestAgentRejectsFabricatedCitations(t *testing.T) {
	fm := &fakeAgentModel{responses: []string{
		`TOOLCALL:c1:host_recent_alerts:{"limit":5}`,
		`{"summary":"编造引用","verdict":"suspicious","confidence":0.6,` +
			`"findings":[{"text":"不存在的证据","citations":["E99","deadbeef"]}],"actions":[]}`,
	}}
	eng := newAgentEngine(t, fm)
	ex := &recordingExecutor{result: `{"count":0,"alert_id":"abc123"}`}

	rep := eng.AgentInvestigate(context.Background(), "告警 X：测试", agentToolsForTest(), ex)
	if rep.InvalidCitations != 2 || len(rep.RejectedCitations) != 2 {
		t.Fatalf("应剔除 2 条编造引用: %+v", rep)
	}
	if rep.Grounded || rep.Uncited != 1 {
		t.Fatalf("无有效引用时不得 grounded: %+v", rep)
	}
	if len(rep.Findings[0].Citations) != 0 {
		t.Fatalf("findings 中不应残留编造引用: %+v", rep.Findings[0])
	}
}

// 工具错误回喂：错误文本进入 tool 消息，模型可据此调整。
func TestAgentToolErrorFedBack(t *testing.T) {
	fm := &fakeAgentModel{responses: []string{
		`TOOLCALL:c1:host_recent_alerts:{}`,
		agentFinalJSON,
	}}
	eng := newAgentEngine(t, fm)
	ex := &recordingExecutor{err: errors.New("查询超时")}
	rep := eng.AgentInvestigate(context.Background(), "brief", agentToolsForTest(), ex)
	if len(rep.Steps) != 1 || !strings.Contains(rep.Steps[0].Err, "查询超时") {
		t.Fatalf("步骤应记录错误: %+v", rep.Steps)
	}
	msgs, _ := fm.requests[1]["messages"].([]any)
	found := false
	for _, m := range msgs {
		if mm, ok := m.(map[string]any); ok && mm["role"] == "tool" && strings.Contains(mm["content"].(string), "工具错误") {
			found = true
		}
	}
	if !found {
		t.Fatal("工具错误应作为结果回喂")
	}
}

// 结果截断：10KB 结果回喂时保留头尾并标注截断。
func TestAgentToolResultTruncated(t *testing.T) {
	fm := &fakeAgentModel{responses: []string{
		`TOOLCALL:c1:host_recent_alerts:{}`,
		agentFinalJSON,
	}}
	eng := newAgentEngine(t, fm)
	big := strings.Repeat("A", 5000) + strings.Repeat("B", 5000)
	ex := &recordingExecutor{result: big}
	rep := eng.AgentInvestigate(context.Background(), "brief", agentToolsForTest(), ex)
	if rep.Steps[0].ResultBytes != 10000 {
		t.Fatalf("应记录原始大小 10000，实际 %d", rep.Steps[0].ResultBytes)
	}
	msgs, _ := fm.requests[1]["messages"].([]any)
	for _, m := range msgs {
		if mm, ok := m.(map[string]any); ok && mm["role"] == "tool" {
			content := mm["content"].(string)
			if len(content) > agentToolResultCap+200 {
				t.Fatalf("回喂内容未截断: %d 字节", len(content))
			}
			if !strings.Contains(content, "已截断") {
				t.Fatal("截断应带标注")
			}
			if !strings.HasPrefix(content, "AAAA") || !strings.HasSuffix(content, "BBBB") {
				t.Fatal("截断应保留头尾")
			}
		}
	}
}

// 未配置模型：直接降级（服务层据此回退确定性六步）。
func TestAgentWithoutModelDegrades(t *testing.T) {
	eng := NewEngine(Config{Provider: "none"}, testLogger())
	rep := eng.AgentInvestigate(context.Background(), "brief", agentToolsForTest(), &recordingExecutor{})
	if !rep.Degraded || !strings.Contains(rep.DegradedReason, "未配置") {
		t.Fatalf("应降级并说明原因: %+v", rep)
	}
	if eng.AgentAvailable() {
		t.Fatal("无模型时 AgentAvailable 应为 false")
	}
}

// Agent Chat：历史传入 + 工具调用 + 最终 answer 解析；历史条数与长度被钳制。
func TestAgentChatLoop(t *testing.T) {
	fm := &fakeAgentModel{responses: []string{
		`TOOLCALL:c1:host_recent_alerts:{"limit":5}`,
		`{"answer":"最近 24 小时有 0 条未签名告警（引用：无）。"}`,
	}}
	eng := newAgentEngine(t, fm)
	ex := &recordingExecutor{result: `{"count":0}`}
	hist := []ChatTurn{
		{Role: "user", Content: strings.Repeat("旧问题", 2000)},
		{Role: "assistant", Content: "旧回答"},
	}
	rep := eng.AgentChat(context.Background(), "最近有没有未签名告警？", hist, agentToolsForTest(), ex)
	if rep.Degraded {
		t.Fatalf("不应降级: %s", rep.DegradedReason)
	}
	if !strings.Contains(rep.Answer, "未签名") || rep.ToolCalls != 1 {
		t.Fatalf("回答/工具调用不对: %+v", rep)
	}
	// 第一次请求的 messages：system + 钳制后的历史 + 当前问题
	msgs, _ := fm.requests[0]["messages"].([]any)
	if len(msgs) != 4 { // system + user(hist) + assistant(hist) + user(question)
		t.Fatalf("历史消息数不对: %d", len(msgs))
	}
	last := msgs[len(msgs)-1].(map[string]any)
	if last["role"] != "user" || !strings.Contains(last["content"].(string), "未签名") {
		t.Fatalf("最后一条应是当前问题: %v", last)
	}
}

// 未配置模型：chat 诚实降级，不抛出错误。
func TestAgentChatWithoutModel(t *testing.T) {
	eng := NewEngine(Config{Provider: "none"}, testLogger())
	rep := eng.AgentChat(context.Background(), "帮我查最近告警", nil, agentToolsForTest(), &recordingExecutor{})
	if !rep.Degraded || !strings.Contains(rep.DegradedReason, "未配置") {
		t.Fatalf("应降级并说明原因: %+v", rep)
	}
	if rep.Answer != "" {
		t.Fatal("降级时不应编造回答")
	}
}

// TestSanitizeDSML 锁死真实泄漏样本的清理行为。
// 2026-11-09 样本：ASCII 管道块；2026-11-19 样本：全角管道 ｜（U+FF5C）
// 混排——单一块正则被非规整边界漏掉后才改行集合算法，两组都要过。
func TestSanitizeDSML(t *testing.T) {
	asciiBlock := "<|DSML|invoke name=\"query_alerts\"><|DSML|parameter name=\"limit\">20<|/|DSML|>"
	fullWidth := "我先核实平台当前数据，再给出优先级判断。<｜｜DSML｜｜ calls>\n" +
		"<｜｜DSML｜｜ invoke name=\"get_alert\">\n" +
		"<｜｜DSML｜｜ parameter name=\"id\" string=\"true\">c5336e503233d56bae97eab4<｜｜DSML｜｜ parameter>\n" +
		"<｜｜DSML｜｜ invoke name=\"query_alerts\">\n" +
		"<｜｜DSML｜｜ parameter name=\"limit\" string=\"false\">15<｜｜DSML｜｜ parameter>\n" +
		"优先级：1. 隔离主机。"
	cases := []struct{ name, in, want string }{
		{"ASCII 纯块", asciiBlock, ""},
		{"全角管道混排（真实样本）", fullWidth, "我先核实平台当前数据，再给出优先级判断。\n优先级：1. 隔离主机。"},
		{"正常正文不动", "结论：建议人工复核告警 ffd563d0。", "结论：建议人工复核告警 ffd563d0。"},
	}
	for _, c := range cases {
		if got := sanitizeDSML(c.in); got != c.want {
			t.Errorf("%s:\n got %q\nwant %q", c.name, got, c.want)
		}
	}
}
