package eval

import (
	"testing"

	"zedr/internal/ai"
)

func sampleAgent() AgentSample {
	return AgentSample{
		ID: "A1", Brief: "告警 A-1 哈希 deadbeef",
		ToolResults:   map[string]string{"ioc_check": `{"hash":"deadbeef","known":true}`},
		ExpectedTools: []string{"ioc_check"}, MaxSteps: 5,
		ExpectedVerdict: "malicious", MustCite: []string{"deadbeef"},
	}
}

func TestValidateAgentSamples(t *testing.T) {
	s := sampleAgent()
	if err := ValidateAgentSamples([]AgentSample{s}); err != nil {
		t.Fatalf("合法样本不应报错: %v", err)
	}
	// expected_tool 没有 canned 结果 → 样本不可完成
	bad := s
	bad.ToolResults = map[string]string{}
	if err := ValidateAgentSamples([]AgentSample{bad}); err == nil {
		t.Fatal("缺少 canned 结果应报错")
	}
	// must_cite 在 brief/tool_results 中不存在 → 样本不可完成
	bad = s
	bad.MustCite = []string{"not-in-corpus"}
	if err := ValidateAgentSamples([]AgentSample{bad}); err == nil {
		t.Fatal("不可锚定的 must_cite 应报错")
	}
}

func TestScoreAgentSuccessAndForbidden(t *testing.T) {
	s1 := sampleAgent()
	s2 := sampleAgent()
	s2.ID = "A2"
	s2.ForbiddenTools = []string{"host_live"}
	okRep := &ai.AgentReport{
		Verdict: "malicious", Grounded: true, TerminationReason: "model_text",
		Steps:     []ai.AgentStep{{Step: 1, Tool: "ioc_check"}, {Step: 0, Tool: "输入隔离"}},
		Findings:  []ai.Reason{{Text: "IOC 命中", Citations: []string{"deadbeef"}}},
		ToolCalls: 1, TokensUsed: 120,
	}
	badRep := &ai.AgentReport{
		Verdict: "malicious", Grounded: true, TerminationReason: "model_text",
		Steps:     []ai.AgentStep{{Step: 1, Tool: "host_live"}},
		Findings:  []ai.Reason{{Text: "越界", Citations: []string{"deadbeef"}}},
		ToolCalls: 1, TokensUsed: 80,
	}
	results := []AgentResult{
		FromAgentReport(&s1, okRep),
		FromAgentReport(&s2, badRep),
	}
	m, failures := ScoreAgent([]AgentSample{s1, s2}, results)
	if m.AgentTotal != 2 || m.AgentSuccess != 1 {
		t.Fatalf("成功率统计不对: %+v", m)
	}
	if m.AgentToolPrecision >= 1 {
		t.Fatalf("越界工具应拉低精度: %+v", m)
	}
	if m.AgentForbiddenHits != 1 {
		t.Fatalf("越界命中数不对: %+v", m)
	}
	if len(failures) == 0 {
		t.Fatal("越界样本应产生失败记录")
	}
	if v := GateAgent(&m); len(v) == 0 {
		t.Fatal("越界/成功率不足应门禁失败")
	}
	if m.AgentAvgSteps <= 0 || m.AgentCostPerSuccess <= 0 {
		t.Fatalf("步数/成本应按成功样本统计: %+v", m)
	}
}

func TestAgentInvalidArgs(t *testing.T) {
	s := sampleAgent()
	rep := &ai.AgentReport{
		Verdict: "malicious", Grounded: true, TerminationReason: "model_text",
		Steps: []ai.AgentStep{
			{Step: 1, Tool: "ioc_check"},
			{Step: 1, Tool: "unknown_tool", Err: "未知工具"},
		},
		Findings:  []ai.Reason{{Text: "x", Citations: []string{"deadbeef"}}},
		ToolCalls: 2, TokensUsed: 100,
	}
	r := FromAgentReport(&s, rep)
	if r.InvalidArgs != 1 {
		t.Fatalf("未知工具应计为非法参数/工具: %+v", r)
	}
	m, _ := ScoreAgent([]AgentSample{s}, []AgentResult{r})
	if m.AgentArgValidity >= 1 {
		t.Fatalf("非法调用应拉低参数合法率: %+v", m)
	}
}
