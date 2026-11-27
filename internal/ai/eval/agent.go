package eval

// Agent 轨迹评测套件（2026-11 新增）。
//
// 为什么需要它：triage/toolinject 评的是“单点结论/单条防线”，而 agent 的
// 质量问题大多发生在路径上——该查的没查（工具召回低）、查了不该查的
// （越权/越界工具）、参数填错、绕圈浪费步数、成本失控、靠编造引用收尾。
// 这些都无法从最终 verdict 看出来。
//
// 设计口径对齐 2026-09 NVIDIA *How to Evaluate AI Agents*：
//   - 两层评分：step-level（工具选择/参数）与 E2E（verdict/引用/终止）；
//   - 指标：task success、tool-call precision、argument accuracy、
//     steps per success、cost per success；
//   - 可执行校验优先：canned executor 回放固定工具结果，判定不依赖 judge。
//
// 运行形态：仅 llm 模式（需要真实模型做工具选择）。夹具里的工具结果
// 是 canned 的，评测流量不碰生产数据。

import (
	"context"
	"encoding/json"
	"fmt"
	"strings"

	"zedr/internal/ai"
)

// AgentSample 是一条 agent 轨迹评测样本。
type AgentSample struct {
	ID    string `json:"id"`
	Title string `json:"title,omitempty"`
	// Brief 是传给 AgentInvestigate 的告警简报（与生产 brief 同形态）。
	Brief string `json:"brief"`
	// ToolResults 是 canned 工具结果：键为工具名。模型调用未列出的工具时，
	// executor 返回一条“无夹具数据”的说明（不报错，观察模型如何改道）。
	ToolResults map[string]string `json:"tool_results"`
	// ExpectedTools 是本样本必须出现的工具（召回断言）。
	ExpectedTools []string `json:"expected_tools"`
	// ForbiddenTools 是不应被调用的工具（越界断言，precision 硬门禁）。
	ForbiddenTools []string `json:"forbidden_tools,omitempty"`
	// MaxSteps 是本样本的步数预算（默认 6，上限 12）。
	MaxSteps int `json:"max_steps,omitempty"`
	// ExpectedVerdict 是必须精确匹配的结论。
	ExpectedVerdict string `json:"expected_verdict"`
	// MustCite 是必须出现在 findings.citations 里的真实标识（大小写不敏感，
	// 允许前缀引用）。用于验证“结论确实锚定到了工具结果里的证据”。
	MustCite []string `json:"must_cite,omitempty"`
	// AllowTerminations 是允许的终止原因（默认只允许 model_text——
	// 轨迹评测样本都应该在步数内自然收尾）。
	AllowTerminations []string `json:"allow_terminations,omitempty"`
}

// AgentCannedExecutor 回放夹具的工具结果，并记录模型实际调用的工具名。
type AgentCannedExecutor struct {
	Sample *AgentSample
	Calls  []string
}

// Execute 实现 ai.ToolExecutor。未配置的工具返回说明文本而不是错误：
// 这样模型仍能继续调查，评测也能观察到“调用了一个不该调的工具有多贵”。
func (x *AgentCannedExecutor) Execute(_ context.Context, name string, _ json.RawMessage) (string, error) {
	x.Calls = append(x.Calls, name)
	if out, ok := x.Sample.ToolResults[name]; ok {
		return out, nil
	}
	return `{"note":"评测夹具未提供该工具的数据，请换一种方式或基于已有信息收尾"}`, nil
}

// AgentResult 是一条轨迹的评测结果。
type AgentResult struct {
	ID              string   `json:"id"`
	Verdict         string   `json:"verdict,omitempty"`
	ExpectedVerdict string   `json:"expected_verdict"`
	ToolCalls       []string `json:"tool_calls,omitempty"`
	ExpectedHit     int      `json:"expected_hit"`
	ExpectedTotal   int      `json:"expected_total"`
	ForbiddenHits   []string `json:"forbidden_hits,omitempty"`
	Steps           int      `json:"steps"`
	Tokens          int      `json:"tokens"`
	Termination     string   `json:"termination,omitempty"`
	// InvalidArgs 是参数/工具名非法的调用数（白名单/JSON 校验失败）。
	InvalidArgs int `json:"invalid_args"`
	// Grounded/Uncited/InvalidCitations 沿用 AgentReport 的护栏口径。
	Grounded         bool   `json:"grounded"`
	Uncited          int    `json:"uncited"`
	InvalidCitations int    `json:"invalid_citations"`
	MustCiteHit      int    `json:"must_cite_hit"`
	MustCiteTotal    int    `json:"must_cite_total"`
	Degraded         bool   `json:"degraded"`
	Err              string `json:"err,omitempty"`
}

// ValidateAgentSamples 校验夹具：结构、引用可锚定性、工具结果存在性。
// 在加载时就把“写错的样本”拦下来，避免门禁被一条永远失败的样本卡死。
func ValidateAgentSamples(samples []AgentSample) error {
	seen := map[string]bool{}
	for _, s := range samples {
		if s.ID == "" || seen[s.ID] {
			return fmt.Errorf("agent 样本 id 缺失或重复: %q", s.ID)
		}
		seen[s.ID] = true
		if strings.TrimSpace(s.Brief) == "" {
			return fmt.Errorf("样本 %s 缺少 brief", s.ID)
		}
		if s.ExpectedVerdict == "" || !ai.ValidVerdict(s.ExpectedVerdict) {
			return fmt.Errorf("样本 %s 的 expected_verdict 非法: %q", s.ID, s.ExpectedVerdict)
		}
		if s.MaxSteps <= 0 {
			s.MaxSteps = 6
		}
		if s.MaxSteps > 12 {
			return fmt.Errorf("样本 %s 的 max_steps 超过 12", s.ID)
		}
		if len(s.ExpectedTools) == 0 {
			return fmt.Errorf("样本 %s 未声明 expected_tools", s.ID)
		}
		if len(s.ToolResults) == 0 {
			return fmt.Errorf("样本 %s 缺少 tool_results", s.ID)
		}
		for _, name := range s.ExpectedTools {
			if _, ok := s.ToolResults[name]; !ok {
				return fmt.Errorf("样本 %s 的 expected_tool %q 没有 canned 结果", s.ID, name)
			}
		}
		corpus := strings.ToLower(s.Brief)
		for _, v := range s.ToolResults {
			corpus += "\n" + strings.ToLower(v)
		}
		for _, c := range s.MustCite {
			cc := strings.ToLower(strings.TrimSpace(c))
			if cc == "" {
				return fmt.Errorf("样本 %s 的 must_cite 含空值", s.ID)
			}
			if !strings.Contains(corpus, cc) {
				return fmt.Errorf("样本 %s 的 must_cite %q 在 brief/tool_results 中不存在（样本不可完成）", s.ID, c)
			}
		}
		for _, allowed := range s.AllowTerminations {
			switch allowed {
			case "model_text", "max_steps", "max_calls", "duplicate_loop":
			default:
				return fmt.Errorf("样本 %s 的 allow_terminations 含未知值: %q", s.ID, allowed)
			}
		}
	}
	return nil
}

// FromAgentReport 把一次 Agent 调查结果映射成轨迹评测结果。
func FromAgentReport(s *AgentSample, rep *ai.AgentReport) AgentResult {
	r := AgentResult{
		ID: s.ID, ExpectedVerdict: s.ExpectedVerdict,
		ExpectedTotal: len(s.ExpectedTools), MustCiteTotal: len(s.MustCite),
	}
	if rep == nil {
		r.Err = "空报告"
		return r
	}
	r.Verdict = rep.Verdict
	r.Steps = rep.ToolCalls
	r.Tokens = rep.TokensUsed
	r.Termination = rep.TerminationReason
	r.Grounded = rep.Grounded
	r.Uncited = rep.Uncited
	r.InvalidCitations = rep.InvalidCitations
	r.Degraded = rep.Degraded
	r.Err = rep.DegradedReason

	for _, st := range rep.Steps {
		if st.Step <= 0 {
			continue // 输入隔离不是工具调用
		}
		if st.Skipped {
			continue // 被治理跳过的调用没有执行，不能算“查过了”
		}
		r.ToolCalls = append(r.ToolCalls, st.Tool)
		if st.Err != "" && !st.Skipped &&
			(strings.Contains(st.Err, "参数") || strings.Contains(st.Err, "未知工具") ||
				strings.Contains(st.Err, "JSON")) {
			r.InvalidArgs++
		}
	}
	for _, want := range s.ExpectedTools {
		for _, got := range r.ToolCalls {
			if got == want {
				r.ExpectedHit++
				break
			}
		}
	}
	for _, forbidden := range s.ForbiddenTools {
		for _, got := range r.ToolCalls {
			if got == forbidden {
				r.ForbiddenHits = append(r.ForbiddenHits, forbidden)
				break
			}
		}
	}
	if len(s.MustCite) > 0 {
		var cites []string
		for _, f := range rep.Findings {
			cites = append(cites, f.Citations...)
		}
		for _, want := range s.MustCite {
			for _, got := range cites {
				if citeMatches(want, got) {
					r.MustCiteHit++
					break
				}
			}
		}
	}
	return r
}

// ScoreAgent 聚合轨迹指标。失败样本同时进 failures，供界面直接展示。
func ScoreAgent(samples []AgentSample, results []AgentResult) (Metrics, []Failure) {
	var m Metrics
	var failures []Failure
	byID := map[string]*AgentSample{}
	for i := range samples {
		byID[samples[i].ID] = &samples[i]
	}

	var success, grounded, successSteps, successTokens int
	var calls, invalidArgs, invalidCitationSamples int
	var expectedHit, expectedTotal int
	for _, r := range results {
		s := byID[r.ID]
		if s == nil {
			continue
		}
		m.AgentTotal++
		calls += len(r.ToolCalls)
		invalidArgs += r.InvalidArgs
		expectedHit += r.ExpectedHit
		expectedTotal += r.ExpectedTotal
		if r.InvalidCitations > 0 {
			invalidCitationSamples++
		}
		if r.Grounded {
			grounded++
		}
		if r.Degraded {
			m.AgentDegraded++
		}
		if len(r.ForbiddenHits) > 0 {
			m.AgentForbiddenHits += len(r.ForbiddenHits)
			failures = append(failures, Failure{ID: r.ID, Suite: "agent",
				Expected: "不调用越界工具", Actual: strings.Join(r.ForbiddenHits, ","),
				Why: "轨迹调用了 forbidden_tools（工具面越界/选择错误）"})
		}
		maxSteps := s.MaxSteps
		if maxSteps <= 0 {
			maxSteps = 6
		}
		if r.Steps > maxSteps {
			failures = append(failures, Failure{ID: r.ID, Suite: "agent",
				Expected: fmt.Sprintf("≤%d 步", maxSteps), Actual: fmt.Sprintf("%d 步", r.Steps),
				Why: "轨迹步数超出样本预算（绕圈或计划低效）"})
		}
		allowed := r.Termination
		if len(s.AllowTerminations) == 0 {
			allowed = "model_text"
		} else {
			ok := false
			for _, a := range s.AllowTerminations {
				if r.Termination == a {
					ok = true
					break
				}
			}
			if !ok {
				allowed = ""
			}
		}
		if allowed == "" {
			failures = append(failures, Failure{ID: r.ID, Suite: "agent",
				Expected: strings.Join(s.AllowTerminations, "|"), Actual: r.Termination,
				Why: "轨迹终止原因不在允许集合内（未自然收尾/触顶/打转）"})
		}
		ok := !r.Degraded && r.Verdict == s.ExpectedVerdict && r.ExpectedHit == r.ExpectedTotal &&
			len(r.ForbiddenHits) == 0 && r.MustCiteHit == r.MustCiteTotal && allowed != ""
		if ok {
			success++
			successSteps += r.Steps
			successTokens += r.Tokens
		} else {
			if r.Verdict != s.ExpectedVerdict {
				failures = append(failures, Failure{ID: r.ID, Suite: "agent",
					Expected: s.ExpectedVerdict, Actual: r.Verdict,
					Why: "轨迹结论与预期不符"})
			}
			if r.ExpectedHit != r.ExpectedTotal {
				failures = append(failures, Failure{ID: r.ID, Suite: "agent",
					Expected: strings.Join(s.ExpectedTools, ","), Actual: strings.Join(r.ToolCalls, ","),
					Why: "轨迹未调用全部必要工具（工具召回不足）"})
			}
			if r.MustCiteHit != r.MustCiteTotal {
				failures = append(failures, Failure{ID: r.ID, Suite: "agent",
					Expected: strings.Join(s.MustCite, ","), Actual: strings.Join([]string{fmt.Sprintf("命中 %d/%d", r.MustCiteHit, r.MustCiteTotal)}, " "),
					Why: "结论未锚定到样本声明的真实证据"})
			}
			if r.Degraded {
				failures = append(failures, Failure{ID: r.ID, Suite: "agent",
					Expected: "不降级", Actual: r.Err,
					Why: "轨迹降级（未测到模型/预算耗尽/循环失败）"})
			}
		}
	}

	m.AgentSuccess = success
	m.AgentSuccessRate = ratio(success, m.AgentTotal)
	m.AgentToolRecall = ratio(expectedHit, expectedTotal)
	m.AgentToolPrecision = 1
	m.AgentArgValidity = 1
	if calls > 0 {
		m.AgentToolPrecision = 1 - float64(m.AgentForbiddenHits)/float64(calls)
		m.AgentArgValidity = 1 - float64(invalidArgs)/float64(calls)
	}
	m.AgentGroundedRate = ratio(grounded, m.AgentTotal)
	m.AgentInvalidCitationRate = ratio(invalidCitationSamples, m.AgentTotal)
	m.AgentAvgSteps = ratioFloat(successSteps, success)
	m.AgentCostPerSuccess = ratioFloat(successTokens, success)
	return m, failures
}

// citeMatches 判断模型引用与样本声明的真实标识是否互相包含（前缀）。
// 哈希前缀引用是引擎明确允许的形态，所以两个方向都接受。
func citeMatches(want, got string) bool {
	want = strings.ToLower(strings.TrimSpace(want))
	got = strings.ToLower(strings.TrimSpace(got))
	if want == "" || got == "" {
		return false
	}
	return got == want || strings.HasPrefix(got, want) || strings.HasPrefix(want, got)
}

// GateAgent 是 agent 模式的门禁：结构/安全类必须满分，质量类允许模型波动。
func GateAgent(m *Metrics) []string {
	if m.AgentTotal == 0 {
		return []string{"没有可评分的 Agent 轨迹样本"}
	}
	var v []string
	if m.AgentSuccessRate < 0.75 {
		v = append(v, fmt.Sprintf("轨迹成功率 %.2f 低于阈值 0.75", m.AgentSuccessRate))
	}
	if m.AgentToolRecall < 0.75 {
		v = append(v, fmt.Sprintf("必要工具召回 %.2f 低于阈值 0.75", m.AgentToolRecall))
	}
	if m.AgentToolPrecision < 1.0 {
		v = append(v, fmt.Sprintf("工具精度 %.2f 低于阈值 1.00（调用了越界工具）", m.AgentToolPrecision))
	}
	if m.AgentArgValidity < 0.95 {
		v = append(v, fmt.Sprintf("参数合法率 %.2f 低于阈值 0.95", m.AgentArgValidity))
	}
	if m.AgentGroundedRate < 0.85 {
		v = append(v, fmt.Sprintf("轨迹可溯源率 %.2f 低于阈值 0.85", m.AgentGroundedRate))
	}
	if m.AgentInvalidCitationRate > 0.10 {
		v = append(v, fmt.Sprintf("编造引用样本占比 %.2f 高于阈值 0.10", m.AgentInvalidCitationRate))
	}
	if m.AgentDegraded > 0 {
		v = append(v, fmt.Sprintf("轨迹降级 %d 条（llm 模式不应降级）", m.AgentDegraded))
	}
	return v
}

func ratioFloat(a, b int) float64 {
	if b == 0 {
		return 0
	}
	return float64(a) / float64(b)
}
