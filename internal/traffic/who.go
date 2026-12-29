package traffic

import (
	"net/netip"
	"strings"
)

// Kinds of address. We know the name only, not what was in it.
const (
	Vendor  = "maker or model" // can carry statistics as well
	Stats   = "usage statistics"
	Errors  = "error reports and logs"
	Code    = "code and packages"
	Own     = "this machine or your network"
	Unknown = "not on our list"
)

var known = []struct{ kind, company, names string }{
	{Stats, "Statsig", "statsig.com statsigapi.net featuregates.org featureassets.org prodregistryv2.org statsig.anthropic.com"},
	{Stats, "Google", "play.googleapis.com google-analytics.com analytics.google.com"},
	{Stats, "PostHog", "posthog.com"},
	{Stats, "Segment", "segment.io segment.com"},
	{Stats, "Amplitude", "amplitude.com"},
	{Stats, "Mixpanel", "mixpanel.com"},
	{Stats, "GrowthBook", "growthbook.io"},
	{Stats, "LaunchDarkly", "launchdarkly.com"},
	{Errors, "Sentry", "sentry.io"},
	{Errors, "Datadog", "datadoghq.com datadoghq.eu"},
	{Errors, "Honeycomb", "honeycomb.io"},
	{Vendor, "Anthropic", "anthropic.com claude.ai claude.com"},
	{Vendor, "OpenAI", "openai.com chatgpt.com oaistatic.com"},
	{Vendor, "Google", "generativelanguage.googleapis.com cloudcode-pa.googleapis.com aiplatform.googleapis.com oauth2.googleapis.com"},
	{Vendor, "Alibaba", "qwen.ai dashscope.aliyuncs.com dashscope-intl.aliyuncs.com"},
	{Vendor, "OpenCode", "opencode.ai models.dev"},
	{Vendor, "Cursor", "cursor.sh cursor.com"},
	{Vendor, "OpenRouter", "openrouter.ai"},
	{Vendor, "Mistral", "mistral.ai"},
	{Vendor, "DeepSeek", "deepseek.com"},
	{Vendor, "xAI", "x.ai"},
	{Code, "GitHub", "github.com githubusercontent.com ghcr.io"},
	{Code, "npm", "npmjs.org npmjs.com"},
	{Code, "PyPI", "pypi.org pythonhosted.org"},
	{Code, "Go", "proxy.golang.org sum.golang.org"},
	{Code, "crates.io", "crates.io"},
	{Code, "Homebrew", "brew.sh"},
}

// Who says whose address it is. The longest name that fits wins.
func Who(host string) (company, kind string) {
	bare := strings.ToLower(host)
	if i := strings.LastIndexByte(bare, ':'); i > 0 && !strings.Contains(bare[:i], ":") {
		bare = bare[:i]
	}
	if a, err := netip.ParseAddr(strings.Trim(bare, "[]")); err == nil {
		if a.IsLoopback() || a.IsPrivate() || a.IsLinkLocalUnicast() {
			return "", Own
		}
		return "", Unknown
	}
	if bare == "localhost" || !strings.Contains(bare, ".") {
		return "", Own
	}
	kind = Unknown
	best := 0
	for _, k := range known {
		for _, n := range strings.Fields(k.names) {
			if len(n) > best && (bare == n || strings.HasSuffix(bare, "."+n)) {
				best, company, kind = len(n), k.company, k.kind
			}
		}
	}
	return company, kind
}
