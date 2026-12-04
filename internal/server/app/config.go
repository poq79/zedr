// Package app 组装服务端运行时：配置 → 存储 → 服务 → 路由 → 后台任务。
package app

import (
	"encoding/hex"
	"fmt"
	"net/mail"
	"os"
	"path/filepath"
	"strings"
	"time"

	"zedr/internal/platform/config"
)

// Config 是服务端全部运行时配置（只来自环境变量）。
type Config struct {
	Env       string
	LogLevel  string
	LogFormat string

	Addr        string
	DBPath      string
	CORSOrigins []string
	RuleSignKey string // 规则包签名密钥；空则从 JWTSecret 派生

	// TLS 监听（PEM 证书对，配齐即 HTTPS）：探针上报与管理台访问共用同一
	// 监听口。规则/IOC/升级清单本就有 HMAC 签名，但指令通道（terminate/
	// quarantine 等）只依赖传输层机密性——明文 HTTP 下中间人可伪造服务端
	// 下发处置指令，这是引入 TLS 的直接动因（TRADEOFFS §3.5 的"先服务端
	// TLS"升级路径）。反向代理终结 TLS 的部署用 TLSTerminated 声明。
	TLSCertFile   string
	TLSKeyFile    string
	TLSTerminated bool

	// Webhook 告警推送：URL 为空表示不启用。
	WebhookURL     string
	WebhookSecret  string // HMAC-SHA256 签名密钥（X-ZEDR-Signature 头）
	WebhookTimeout time.Duration
	// WebhookMinSeverity 是全部通知渠道（webhook/syslog/飞书/钉钉/Slack/邮件）
	// 的统一严重度门槛：只推送不低于该严重度的告警（治理通知风暴）。
	// 刻意不设每渠道阈值——多套阈值会让"这台为什么没收通知"无法排查，
	// 也会让渠道之间的噪音治理口径漂移。
	WebhookMinSeverity string
	SyslogAddr         string // CEF over UDP；空则不启用

	// IM 卡片渠道与邮件通知：全部可选，对应 URL/Host 为空即禁用。
	FeishuWebhookURL   string // 飞书自定义机器人 webhook
	DingTalkWebhookURL string // 钉钉自定义机器人 webhook
	DingTalkSecret     string // 钉钉"加签"安全设置密钥；空=不加签
	SlackWebhookURL    string // Slack incoming webhook
	ConsoleURL         string // 管理台对外地址（卡片"前往处理"链接）；空=卡片只带告警 ID 占位
	SMTPHost           string
	SMTPPort           int // 默认 25
	SMTPUser           string
	SMTPPass           string
	SMTPFrom           string // 信封发件人（纯邮箱地址或 "Name <addr>"）
	AlertEmailTo       []string
	// NotifyFailWindows 是通知看门狗的判定窗口数：连续 N 个观测窗
	// （60s/窗）"有失败且无成功"才报 degraded——3 窗 ≈3 分钟，排除
	// 单次网络抖动；更敏感会拿瞬态抖动刷屏，更迟钝则偏离看门狗本意。
	NotifyFailWindows int
	// OpenAlertTTL 超期 open 告警自动归档时限；0=禁用（默认）
	OpenAlertTTL time.Duration
	// UpgradeFile/UpgradeVersion 探针自升级包路径与版本；空=升级端点不可用
	UpgradeFile    string
	UpgradeVersion string
	// UpgradeEnabled 是探针自升级的服务端总开关（HG_SERVER_UPGRADE_ENABLED，
	// 默认关）。升级会让探针进程退出重启（服务模式由 SCM 拉起新版本），且
	// 版本只升不降、方向不可逆——"包已就位但还没准备好放号"是真实运维状态
	// （先传包、验证、再开放），所以除物料外还需要显式的意图开关。
	UpgradeEnabled bool
	// UpgradeWaveSize/WaveTimeout/WaveSoak 是批量升级的波次参数（0=服务层
	// 默认 10 台/10min/关）：首波固定 1 台（canary），WaveSoak 是波间稳定
	// 观察窗——成功波收口后再等这么久才开下一波，防慢病整轮放行。
	UpgradeWaveSize    int
	UpgradeWaveTimeout time.Duration
	UpgradeWaveSoak    time.Duration
	// UpgradeBatchPersist 批次/历史/可疑版本落 settings KV（默认开）：
	// server 重启后批次恢复为暂停态等人工 resume，不静默丢进度（S6）。
	UpgradeBatchPersist bool
	// DeployPackage/DeployVersion 是"接入新主机"部署包（zip：探针+托盘+安装脚本）。
	// 与自升级包的区别：面向还没装探针的新机器，由管理台管理员经 JWT 下载；
	// 空=部署端点返回"未启用"，管理台据此隐藏下载入口。
	DeployPackage string
	DeployVersion string

	// 实时隧道/实时查询（只读调查面，docs/LIVE-TUNNEL.md）。
	// LiveQueryEnabled 默认开：只读 + JWT + 全程审计，风险面低于处置类，
	// 默认关会让"开箱可分析"落空；LiveQueryFileRead 默认关——文件内容预览
	// 是该体系里信息暴露面最大的端点，与处置类同纪律，现场显式开启；
	// LiveQueryCollect 同理默认关——取证打包是完整文件出站（≤128MB zip），
	// 暴露面比 512KB 内容预览更大。
	LiveQueryEnabled  bool
	LiveQueryFileRead bool
	LiveQueryCollect  bool

	// 下发给所有终端的运行策略（随规则包走，零值=不干预终端本地配置）
	AgentPolicyScanInterval time.Duration
	AgentPolicyCollector    string

	// AI 推理后端配置。Provider=none 时只用确定性启发式分析。
	// 后台配置中心保存过配置后，DB 配置优先于这里的引导值。
	AIProvider    string
	AIBaseURL     string
	AIAPIKey      string
	AIModel       string
	AITimeout     time.Duration
	AITokenBudget int
	// AI Agent 循环预算（零值 = 引擎内置默认 6 步/8 次/10s）：
	// 1M 上下文模型下可调大，配合 HG_AI_HOURLY_TOKEN_BUDGET 一起控成本。
	AIAgentMaxSteps    int
	AIAgentToolTimeout time.Duration
	// Zero-click：critical+malicious 告警自动触发 Agentic 调查（带实时
	// 取证），三道闸（指纹 30 分钟去重 / 每主机每小时上限 / token 预算）
	// 全过才跑，任何一道不过回落确定性六步。默认开（2026-11-10 裁决）。
	AIAutoTriage          bool
	AIZeroClick           bool
	AIZeroClickMaxPerHost int
	// SettingEncKey 是后台配置敏感字段（模型 API Key）的静态加密密钥，
	// 64 位 hex（32 字节）。空则从 JWTSecret 派生子密钥（与规则签名同策略）。
	SettingEncKey string
	// AuditSealKey 是审计防篡改链的 HMAC 密钥，至少 32 字节。
	// 空则从 JWTSecret 派生专用子密钥。换密钥会使旧封印无法校验（轮换需重封印，
	// 未提供工具），默认派生策略保证开箱即用且密钥不入库。
	AuditSealKey string
	// MCP 是对外 MCP 工具服务（只读，2026-11 方向 A）：默认关闭；
	// 启用需独立 Bearer Token（>=16 字符），与 JWT/探针凭证完全分离。
	MCPEnabled    bool
	MCPToken      string
	JWTSecret     string
	AccessTTL     time.Duration
	RefreshTTL    time.Duration
	CookieSecure  bool
	BootstrapUser string
	BootstrapPass string
	EnrollToken   string
	RateRPS       float64
	LoginRPS      float64
	LoginBurst    float64
	RateBurst     float64
	// Ingest 是终端告警上报的背压参数：每终端按"告警条数"限速，
	// 并有全局在途批次上限（保护 SQLite 单写者）。
	// RPS=0 关闭限速；MaxInflight 建议 4-16。
	IngestAlertRPS    float64
	IngestAlertBurst  float64
	IngestMaxInflight int
	KillEnabled       bool
	QuarantineEnabled bool
	DrillEnabled      bool // 检测演练指令总开关（HG_SERVER_DRILL_ENABLED，默认关）
	// IsolationEnabled 是主机网络隔离指令（isolate_host/release_host）
	// 的服务端总闸（R+3）：隔离会切断终端业务网络，方向高危且影响
	// 业务连续性，与 kill/quarantine 同纪律默认关 + 终端侧
	// HG_AGENT_ISOLATION_ENABLED 第二道闸；仅 admin 可发起并全程审计。
	// 不做自动隔离（产品宪法：响应动作不得自动处置）。
	IsolationEnabled bool
	// 传感器失联告警（SEN-OFFLINE）：默认开——这是"探针挂了没人知道"的
	// 闭环，属运营级信号不属处置类，无需双层开关；严重度默认 medium
	// （通知门槛默认 high，即默认只留档不外推，调 high 才推手机/SIEM）。
	SensorOfflineAlerts   bool
	SensorOfflineSeverity string
	// 每日值班简报定时推送（S10）：本地时区 BriefingHour 点把确定性统计
	// 简报经已启用的 IM 渠道（飞书/钉钉/Slack/邮件）推出。默认关——
	// 主动给手机推消息必须显式打开；webhook/syslog 无文本端点自动跳过。
	BriefingPush  bool
	BriefingHour  int
	// OpsPush 是 AI 值班建议入队即推送开关（#1，默认关）：新建议进队列时
	// 经同一组 IM 文本通道推"结论+建议动作+深链"。入队本身已过
	// zero-click 三道闸与爆发聚合，另有每小时 20 条限速窗（ops_push.go）。
	OpsPush       bool
	RetentionDays int
	// RetentionMaxMB 是库体积水位（0=不启用）：超水位时已处置告警的
	// 保留窗半衰收缩（见 app.go janitor 循环），防磁盘异常场景无限增长。
	RetentionMaxMB  int
	DupWindow       time.Duration // 同指纹告警聚合窗口
	HeartbeatSec    int
	ScanSec         int
	ShutdownTimeout time.Duration
}

// LoadConfig 读取并集中校验配置；任何非法项都会让进程启动即失败。
func LoadConfig() (*Config, error) {
	var l config.Loader
	c := &Config{}

	c.Env = l.Env("HG_ENV", "development")
	c.LogLevel = l.Env("HG_LOG_LEVEL", "info")
	c.LogFormat = l.Env("HG_LOG_FORMAT", "json")

	c.Addr = l.Env("HG_SERVER_ADDR", "0.0.0.0:8080")
	c.DBPath = l.Env("HG_SERVER_DB_PATH", "./data/zedr-server.db")
	c.TLSCertFile = l.Env("HG_SERVER_TLS_CERT", "")
	c.TLSKeyFile = l.Env("HG_SERVER_TLS_KEY", "")
	c.TLSTerminated = l.Bool("HG_SERVER_TLS_TERMINATED", false)
	c.CORSOrigins = l.CSV("HG_SERVER_CORS_ORIGINS", []string{"http://localhost:8080", "http://127.0.0.1:8080"})
	c.JWTSecret = l.Required("HG_SERVER_JWT_SECRET")
	c.RuleSignKey = l.Env("HG_SERVER_RULE_SIGN_KEY", "")

	c.WebhookURL = l.Env("HG_SERVER_WEBHOOK_URL", "")
	c.WebhookSecret = l.Env("HG_SERVER_WEBHOOK_SECRET", "")
	c.WebhookTimeout = l.Duration("HG_SERVER_WEBHOOK_TIMEOUT", 10*time.Second)
	c.WebhookMinSeverity = l.Env("HG_SERVER_WEBHOOK_MIN_SEVERITY", "high")
	c.SyslogAddr = l.Env("HG_SERVER_SYSLOG_ADDR", "")

	// IM 卡片渠道与邮件通知（全部可选；空=禁用）
	c.FeishuWebhookURL = l.Env("HG_SERVER_FEISHU_WEBHOOK_URL", "")
	c.DingTalkWebhookURL = l.Env("HG_SERVER_DINGTALK_WEBHOOK_URL", "")
	c.DingTalkSecret = l.Env("HG_SERVER_DINGTALK_SECRET", "")
	c.SlackWebhookURL = l.Env("HG_SERVER_SLACK_WEBHOOK_URL", "")
	c.ConsoleURL = l.Env("HG_SERVER_CONSOLE_URL", "")
	c.SMTPHost = l.Env("HG_SERVER_SMTP_HOST", "")
	c.SMTPPort = l.Int("HG_SERVER_SMTP_PORT", 25)
	c.SMTPUser = l.Env("HG_SERVER_SMTP_USER", "")
	c.SMTPPass = l.Env("HG_SERVER_SMTP_PASS", "")
	c.SMTPFrom = l.Env("HG_SERVER_SMTP_FROM", "")
	c.AlertEmailTo = l.CSV("HG_SERVER_ALERT_EMAIL_TO", nil)
	c.NotifyFailWindows = l.Int("HG_SERVER_NOTIFY_FAIL_WINDOWS", 3)
	c.OpenAlertTTL = l.Duration("HG_SERVER_OPEN_ALERT_TTL", 0)
	c.UpgradeFile = l.Env("HG_SERVER_UPGRADE_FILE", "")
	c.UpgradeVersion = l.Env("HG_SERVER_UPGRADE_VERSION", "")
	c.UpgradeEnabled = l.Bool("HG_SERVER_UPGRADE_ENABLED", false)
	c.UpgradeWaveSize = l.Int("HG_SERVER_UPGRADE_WAVE_SIZE", 10)
	// 批次状态持久化默认开：server 重启后批次恢复为暂停态等人工 resume，
	// 而不是静默丢进度（S6；关闭=重启即丢，只适合纯测试）
	c.UpgradeBatchPersist = l.Bool("HG_SERVER_UPGRADE_BATCH_PERSIST", true)
	c.UpgradeWaveTimeout = l.Duration("HG_SERVER_UPGRADE_WAVE_TIMEOUT", 10*time.Minute)
	c.UpgradeWaveSoak = l.Duration("HG_SERVER_UPGRADE_WAVE_SOAK", 0)
	c.DeployPackage = l.Env("HG_SERVER_DEPLOY_PACKAGE", "")
	c.DeployVersion = l.Env("HG_SERVER_DEPLOY_VERSION", "")
	c.LiveQueryEnabled = l.Bool("HG_SERVER_LIVEQUERY_ENABLED", true)
	c.LiveQueryFileRead = l.Bool("HG_SERVER_LIVEQUERY_FILEREAD", false)
	c.LiveQueryCollect = l.Bool("HG_SERVER_LIVEQUERY_COLLECT", false)

	c.AgentPolicyScanInterval = l.Duration("HG_AGENT_POLICY_SCAN_INTERVAL", 0)
	c.AgentPolicyCollector = l.Env("HG_AGENT_POLICY_COLLECTOR", "")
	l.Check(c.AgentPolicyCollector == "" || c.AgentPolicyCollector == "auto" ||
		c.AgentPolicyCollector == "ntquery" || c.AgentPolicyCollector == "toolhelp",
		"HG_AGENT_POLICY_COLLECTOR 只能是 auto/ntquery/toolhelp")

	c.AIProvider = l.Env("HG_AI_PROVIDER", "none")
	c.AIBaseURL = l.Env("HG_AI_BASE_URL", "")
	c.AIAPIKey = l.Env("HG_AI_API_KEY", "")
	c.AIModel = l.Env("HG_AI_MODEL", "")
	c.AIAgentMaxSteps = l.Int("HG_AI_AGENT_MAX_STEPS", 0)            // 0 = 引擎默认（6）
	c.AIAgentToolTimeout = l.Duration("HG_AI_AGENT_TOOL_TIMEOUT", 0) // 0 = 引擎默认（10s）
	c.AIZeroClick = l.Bool("HG_AI_ZEROCLICK", true)
	// 自动预研判默认关：覆盖全部 critical（而非 malicious 子集），量大于
	// zero-click，且每次都是一次模型调用——显式开启才花这份预算
	c.AIAutoTriage = l.Bool("HG_AI_AUTO_TRIAGE", false)
	c.AIZeroClickMaxPerHost = l.Int("HG_AI_ZEROCLICK_MAX_PER_HOST", 3)
	c.AITimeout = l.Duration("HG_AI_TIMEOUT", 45*time.Second)
	c.AITokenBudget = l.Int("HG_AI_HOURLY_TOKEN_BUDGET", 200000)
	c.SettingEncKey = l.Env("HG_SERVER_SETTING_ENC_KEY", "")
	c.AuditSealKey = l.Env("HG_SERVER_AUDIT_SEAL_KEY", "")
	c.MCPEnabled = l.Bool("HG_SERVER_MCP_ENABLED", false)
	c.MCPToken = l.Env("HG_SERVER_MCP_TOKEN", "")
	c.AccessTTL = l.Duration("HG_SERVER_ACCESS_TTL", 15*time.Minute)
	c.RefreshTTL = l.Duration("HG_SERVER_REFRESH_TTL", 168*time.Hour)
	c.CookieSecure = l.Bool("HG_SERVER_COOKIE_SECURE", false)
	c.BootstrapUser = l.Env("HG_SERVER_BOOTSTRAP_USER", "admin")
	c.BootstrapPass = l.Env("HG_SERVER_BOOTSTRAP_PASSWORD", "")
	c.EnrollToken = l.Env("HG_SERVER_ENROLL_TOKEN", "")
	c.RateRPS = l.Float("HG_SERVER_RATE_LIMIT_RPS", 20)
	c.RateBurst = l.Float("HG_SERVER_RATE_LIMIT_BURST", 60)
	c.LoginRPS = l.Float("HG_SERVER_LOGIN_RPS", 0.5) // 登录：约每 2 秒 1 次
	c.LoginBurst = float64(l.Int("HG_SERVER_LOGIN_BURST", 5))
	// 告警上报背压：默认允许单终端 200 条/秒、突发 1000 条（两批 500），
	// 全局最多 8 个批次同时写库。正常终端每秒远低于此，只有失控/被入侵
	// 的终端才会撞到闸门——撞到后端会保留 spool 重试，不会丢告警。
	c.IngestAlertRPS = l.Float("HG_SERVER_INGEST_ALERT_RPS", 200)
	c.IngestAlertBurst = l.Float("HG_SERVER_INGEST_ALERT_BURST", 1000)
	c.IngestMaxInflight = l.Int("HG_SERVER_INGEST_MAX_INFLIGHT", 8)
	l.Check(c.IngestAlertRPS >= 0, "HG_SERVER_INGEST_ALERT_RPS 不能为负数（0=关闭限速）")
	l.Check(c.IngestAlertBurst >= 1, "HG_SERVER_INGEST_ALERT_BURST 至少为 1")
	l.Check(c.IngestMaxInflight >= 1 && c.IngestMaxInflight <= 64,
		"HG_SERVER_INGEST_MAX_INFLIGHT 必须在 1-64 之间")
	c.KillEnabled = l.Bool("HG_SERVER_KILL_ENABLED", false)
	c.QuarantineEnabled = l.Bool("HG_SERVER_QUARANTINE_ENABLED", false)
	// 检测演练默认关：会让探针在目标机器跑受控自测，只在交付验收/
	// 升级回归场景显式打开（终端侧 HG_AGENT_DRILL_ENABLED 是第二道闸）
	c.DrillEnabled = l.Bool("HG_SERVER_DRILL_ENABLED", false)
	// 主机网络隔离默认关：切断终端业务网络是响应动作里业务影响最大的
	// 一类（kill 只影响单进程，隔离影响整台机器的对外通信）
	c.IsolationEnabled = l.Bool("HG_SERVER_ISOLATION_ENABLED", false)
	c.SensorOfflineAlerts = l.Bool("HG_SERVER_SENSOR_OFFLINE_ALERTS", true)
	c.SensorOfflineSeverity = l.Env("HG_SERVER_SENSOR_OFFLINE_SEVERITY", "medium")
	// 简报推送默认关（用户口径：小批量/本机测试零繁琐，主动推送类一律显式打开）
	c.BriefingPush = l.Bool("HG_SERVER_BRIEFING_PUSH", false)
	c.BriefingHour = l.Int("HG_SERVER_BRIEFING_HOUR", 8)
	// AI 值班建议推送（#1，默认关：主动推手机的消息一律显式打开）
	c.OpsPush = l.Bool("HG_SERVER_OPS_PUSH", false)
	// 默认 180 天（2026-11-18 用户裁决：网安法 6 个月口径，SCALE.md 的
	// "30 天 vs 6 个月"矛盾就此收口）。只清已处置（resolved/false_positive），
	// open 不受保留窗约束——未处置的证据先于人手到达的清理周期
	//（水位降级见 app.go 清理循环）。
	c.RetentionDays = l.Int("HG_SERVER_RETENTION_DAYS", 180)
	c.RetentionMaxMB = l.Int("HG_SERVER_RETENTION_MAX_MB", 4096)
	c.DupWindow = l.Duration("HG_SERVER_DUP_WINDOW", 5*time.Minute) // 同指纹告警聚合窗口
	c.HeartbeatSec = l.Int("HG_SERVER_HEARTBEAT_SEC", 30)
	c.ScanSec = l.Int("HG_SERVER_SCAN_SEC", 2)
	c.ShutdownTimeout = l.Duration("HG_SERVER_SHUTDOWN_TIMEOUT", 20*time.Second)

	// 校验
	l.Check(c.WebhookMinSeverity == "low" || c.WebhookMinSeverity == "medium" ||
		c.WebhookMinSeverity == "high" || c.WebhookMinSeverity == "critical",
		"HG_SERVER_WEBHOOK_MIN_SEVERITY 只能是 low/medium/high/critical")
	l.Check(c.SensorOfflineSeverity == "low" || c.SensorOfflineSeverity == "medium" ||
		c.SensorOfflineSeverity == "high",
		"HG_SERVER_SENSOR_OFFLINE_SEVERITY 只能是 low/medium/high")
	l.Check(c.BriefingHour >= 0 && c.BriefingHour <= 23,
		"HG_SERVER_BRIEFING_HOUR 必须在 0-23 之间（本地时区小时）")
	l.Check(c.NotifyFailWindows >= 1,
		"HG_SERVER_NOTIFY_FAIL_WINDOWS 至少为 1（连续失败窗数）")

	// 后台配置加密密钥：显式配置必须是 64 位 hex；空值合法（从 JWTSecret 派生）
	if ek := strings.TrimSpace(c.SettingEncKey); ek != "" {
		_, err := hex.DecodeString(ek)
		l.Check(err == nil && len(ek) == 64,
			"HG_SERVER_SETTING_ENC_KEY 必须是 64 个 hex 字符（32 字节）")
	}

	// 审计防篡改链密钥：显式配置至少 32 字节；空值合法（从 JWTSecret 派生）。
	// 换密钥会让旧封印无法校验——轮换需重封印工具，当前没有，别随手换。
	l.Check(len(strings.TrimSpace(c.AuditSealKey)) == 0 || len(c.AuditSealKey) >= 32,
		"HG_SERVER_AUDIT_SEAL_KEY 至少 32 字节")

	// MCP 对外工具服务：启用必须配独立 Token（只读端点，防裸奔）
	l.Check(!c.MCPEnabled || len(strings.TrimSpace(c.MCPToken)) >= 16,
		"启用 HG_SERVER_MCP_ENABLED 时必须配置 HG_SERVER_MCP_TOKEN（至少 16 字符）")

	// IM 卡片与邮件渠道校验
	l.Check(c.DingTalkSecret == "" || c.DingTalkWebhookURL != "",
		"HG_SERVER_DINGTALK_SECRET 需与 HG_SERVER_DINGTALK_WEBHOOK_URL 同时配置")
	l.Check(c.ConsoleURL == "" || strings.HasPrefix(c.ConsoleURL, "http://") ||
		strings.HasPrefix(c.ConsoleURL, "https://"),
		"HG_SERVER_CONSOLE_URL 必须以 http:// 或 https:// 开头")
	l.Check(c.SMTPPort >= 1 && c.SMTPPort <= 65535, "HG_SERVER_SMTP_PORT 需在 1-65535 之间")
	l.Check((c.SMTPUser == "") == (c.SMTPPass == ""),
		"HG_SERVER_SMTP_USER 与 HG_SERVER_SMTP_PASS 必须成对配置")
	l.Check(c.SMTPHost == "" || (len(c.AlertEmailTo) > 0 && c.SMTPFrom != ""),
		"启用邮件通知需同时配置 HG_SERVER_ALERT_EMAIL_TO 与 HG_SERVER_SMTP_FROM")
	fromOK := c.SMTPFrom == ""
	if !fromOK {
		if addr, perr := mail.ParseAddress(c.SMTPFrom); perr == nil && addr != nil {
			fromOK = true
		}
	}
	l.Check(fromOK, "HG_SERVER_SMTP_FROM 不是合法邮箱地址")
	badRcpt := ""
	for _, rcpt := range c.AlertEmailTo {
		if badRcpt != "" {
			continue
		}
		if _, err := mail.ParseAddress(rcpt); err != nil {
			badRcpt = rcpt
		}
	}
	l.Check(badRcpt == "", "HG_SERVER_ALERT_EMAIL_TO 含非法邮箱地址: "+badRcpt)
	l.Check(c.AIProvider == "none" || c.AIProvider == "openai",
		"HG_AI_PROVIDER 只能是 none 或 openai")
	l.Check(c.AITokenBudget >= 1000, "HG_AI_HOURLY_TOKEN_BUDGET 至少 1000")
	l.Check(len(c.JWTSecret) >= 32, "HG_SERVER_JWT_SECRET 长度必须 >= 32 字节（可用 openssl rand -hex 32 生成）")
	l.Check(c.RefreshTTL > c.AccessTTL, "HG_SERVER_REFRESH_TTL 必须大于 HG_SERVER_ACCESS_TTL")
	l.Check(c.AccessTTL <= 30*time.Minute, "HG_SERVER_ACCESS_TTL 建议不超过 30 分钟（短时效访问令牌）")
	l.Check(c.HeartbeatSec >= 5 && c.HeartbeatSec <= 600, "HG_SERVER_HEARTBEAT_SEC 需在 5-600 之间")
	l.Check(c.ScanSec >= 1 && c.ScanSec <= 300, "HG_SERVER_SCAN_SEC 需在 1-300 之间")
	l.Check(c.RetentionDays >= 1, "HG_SERVER_RETENTION_DAYS 至少为 1")
	l.Check(c.Addr != "", "HG_SERVER_ADDR 不能为空")
	l.Check((c.TLSCertFile == "") == (c.TLSKeyFile == ""),
		"HG_SERVER_TLS_CERT 与 HG_SERVER_TLS_KEY 必须成对配置（PEM 证书与私钥）")
	l.Check(!c.TLSTerminated || c.TLSCertFile == "",
		"HG_SERVER_TLS_TERMINATED 与 HG_SERVER_TLS_CERT 二选一：要么服务端自带 TLS，要么代理层终结")

	isProd := strings.EqualFold(c.Env, "production")
	if isProd {
		l.Check(c.CookieSecure, "生产环境必须开启 HG_SERVER_COOKIE_SECURE=true（需配合 HTTPS）")
		l.Check(len(c.CORSOrigins) > 0 && !containsWildcard(c.CORSOrigins),
			"生产环境 CORS 必须使用显式来源，禁止通配符 *")
		// 明文传输的实质风险不在"密码被看到"而在指令通道：规则/升级包有
		// HMAC 签名，terminate/quarantine 没有且永远不该有（指令需要人工
		// 下发，签名密钥已在 server 手里）——加密传输是唯一防线，所以
		// 这里用警告而非硬失败：已有反代部署不该被升级打断。
		l.SecurityWarning(c.TLSCertFile != "" || c.TLSTerminated,
			"生产环境既未配置服务端 TLS（HG_SERVER_TLS_CERT/KEY）也未声明代理终结（HG_SERVER_TLS_TERMINATED），管理台与探针通道为明文，指令可被中间人伪造")
		l.SecurityWarning(c.JWTSecret != "change-me-to-a-long-random-secret-at-least-32-bytes",
			"JWT 密钥仍是示例默认值，请更换为随机密钥")
		l.SecurityWarning(c.EnrollToken != "" && c.EnrollToken != "change-me-enroll-token",
			"终端注册令牌仍是示例默认值，请更换")
		l.SecurityWarning(!c.LiveQueryFileRead,
			"已启用实时文件内容预览（HG_SERVER_LIVEQUERY_FILEREAD），管理端可读取终端文件内容，请确认这是预期行为")
	}

	if err := l.Err(); err != nil {
		return nil, err
	}

	// 数据目录准备
	if dir := filepath.Dir(c.DBPath); dir != "" && dir != "." {
		if err := os.MkdirAll(dir, 0o750); err != nil {
			return nil, fmt.Errorf("创建数据目录 %s 失败: %w", dir, err)
		}
	}
	return c, nil
}

func containsWildcard(list []string) bool {
	for _, s := range list {
		if strings.TrimSpace(s) == "*" {
			return true
		}
	}
	return false
}
