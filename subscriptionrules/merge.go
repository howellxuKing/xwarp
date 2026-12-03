// Package subscriptionrules merges administrator rules without changing node credentials.
package subscriptionrules

import (
	"bytes"
	"crypto/sha256"
	"encoding/hex"
	"fmt"
	"strings"

	"gopkg.in/yaml.v3"
	"trojan-panel/model/constant"
)

// Compose protects local destinations, pins the Windows process direct rules,
// then inserts administrator manual website exceptions, then keeps the template.
// No overseas rule block is secretly prepended over administrator choices.
// Manual exceptions sit after the process rules and before rule-sets and MATCH,
// which is where the default template says they take effect. An empty custom
// list adds nothing.
func Compose(base, custom, local string) (string, error) {
	var err error
	base, err = NormalizeLegacyGroups(base)
	if err != nil {
		return "", err
	}
	if err := Validate(base); err != nil {
		return "", err
	}
	additions, err := parseCustomSequence(custom)
	if err != nil {
		return "", err
	}
	merged, err := Prepend(base, local)
	if err != nil {
		return "", err
	}
	var document yaml.Node
	if err := yaml.Unmarshal([]byte(merged), &document); err != nil {
		return "", err
	}
	fields := document.Content[0].Content
	for i := 0; i < len(fields); i += 2 {
		if fields[i].Value != "rules" {
			continue
		}
		dedupeRules(fields[i+1])
		pinProcessDirectRules(fields[i+1])
		insertManualRules(fields[i+1], additions)
		dedupeRules(fields[i+1])
	}
	// Validate the composed result, including provider references and terminal policy.
	if err := ValidatePolicyNode(&document); err != nil {
		return "", err
	}
	var output bytes.Buffer
	encoder := yaml.NewEncoder(&output)
	encoder.SetIndent(2)
	if err := encoder.Encode(&document); err != nil {
		return "", err
	}
	return output.String(), nil
}

// safety rules stay ahead of the Windows process direct rules. The IPv6 reject is
// included so those processes cannot bypass it and hang on a line without IPv6.
var safetyRuleSet = func() map[string]bool {
	var rules []string
	if err := yaml.Unmarshal([]byte(constant.ClashLocalRules), &rules); err != nil {
		panic("ClashLocalRules is not a YAML sequence: " + err.Error())
	}
	set := map[string]bool{
		constant.ClashIPv6NoEgressRule: true,
		constant.ClashIPv6LocalRule:    true,
	}
	for _, rule := range rules {
		set[rule] = true
	}
	return set
}()

func isPinnedProcessDirect(rule string) bool {
	parts := strings.Split(rule, ",")
	if len(parts) != 3 {
		return false
	}
	for i := range parts {
		parts[i] = strings.TrimSpace(parts[i])
	}
	if !strings.EqualFold(parts[0], "PROCESS-NAME") || !strings.EqualFold(parts[2], "DIRECT") {
		return false
	}
	switch strings.ToLower(parts[1]) {
	case "360chromex.exe", "wechat.exe", "weixin.exe":
		return true
	default:
		return false
	}
}

// pinProcessDirectRules inserts the three process direct rules once, immediately
// after the IPv6 reject when the template still has it, otherwise after the leading
// LAN/IPv6 local rules. Rules already above that reject stay above it. Manual
// website exceptions are inserted after this block so they do not outrank it.
// Other rules keep their relative order. Case and spacing variants of the same
// three direct rules collapse to the canonical text.
func pinProcessDirectRules(seq *yaml.Node) {
	filtered := make([]*yaml.Node, 0, len(seq.Content))
	for _, item := range seq.Content {
		if item.Kind == yaml.ScalarNode && isPinnedProcessDirect(item.Value) {
			continue
		}
		filtered = append(filtered, item)
	}
	insertAt := 0
	for insertAt < len(filtered) && filtered[insertAt].Kind == yaml.ScalarNode && safetyRuleSet[filtered[insertAt].Value] {
		insertAt++
	}
	for i, item := range filtered {
		if item.Kind == yaml.ScalarNode && item.Value == constant.ClashIPv6NoEgressRule {
			insertAt = i + 1
			break
		}
	}
	for i, item := range filtered {
		if item.Kind != yaml.ScalarNode {
			continue
		}
		kind := strings.ToUpper(strings.TrimSpace(strings.Split(item.Value, ",")[0]))
		if (kind == "MATCH" || kind == "FINAL") && insertAt > i {
			insertAt = i
			break
		}
	}
	wanted := []string{
		constant.ClashProcessDirectRule360ChromeX,
		constant.ClashProcessDirectRuleWeChat,
		constant.ClashProcessDirectRuleWeixin,
	}
	pinned := make([]*yaml.Node, len(wanted))
	for i, rule := range wanted {
		pinned[i] = &yaml.Node{Kind: yaml.ScalarNode, Tag: "!!str", Value: rule}
	}
	next := make([]*yaml.Node, 0, len(filtered)+len(pinned))
	next = append(next, filtered[:insertAt]...)
	next = append(next, pinned...)
	next = append(next, filtered[insertAt:]...)
	seq.Content = next
}

// NormalizeLegacyGroups preserves the intent of older proxy templates after automatic groups
// are removed. It covers both routing targets (including MATCH) and provider download proxies.
func NormalizeLegacyGroups(template string) (string, error) {
	if err := Validate(template); err != nil {
		return "", err
	}
	var document yaml.Node
	if err := yaml.Unmarshal([]byte(template), &document); err != nil {
		return "", err
	}
	changed := false
	fields := document.Content[0].Content
	for i := 0; i < len(fields); i += 2 {
		if fields[i].Value == "rules" {
			for _, item := range fields[i+1].Content {
				parts := strings.Split(item.Value, ",")
				if len(parts) >= 3 && (strings.EqualFold(strings.TrimSpace(parts[0]), "IP-CIDR6") || strings.EqualFold(strings.TrimSpace(parts[0]), "IP-CIDR")) && strings.EqualFold(strings.TrimSpace(parts[1]), "fc00::/7") && strings.EqualFold(strings.TrimSpace(parts[2]), "DIRECT") {
					item.Value = constant.ClashIPv6LocalRule
					changed = true
					continue
				}
				index := len(parts) - 1
				if index > 0 && strings.TrimSpace(parts[index]) == "no-resolve" {
					index--
				}
				if index > 0 && (strings.TrimSpace(parts[index]) == "AUTO" || strings.TrimSpace(parts[index]) == "FALLBACK") {
					parts[index] = "PROXY"
					item.Value = strings.Join(parts, ",")
					changed = true
				}
			}
		}
		if fields[i].Value == "rule-providers" && fields[i+1].Kind == yaml.MappingNode {
			providers := fields[i+1].Content
			for j := 1; j < len(providers); j += 2 {
				if providers[j].Kind != yaml.MappingNode {
					continue
				}
				config := providers[j].Content
				for k := 0; k+1 < len(config); k += 2 {
					if config[k].Value == "proxy" && (config[k+1].Value == "AUTO" || config[k+1].Value == "FALLBACK") {
						config[k+1].Value = "PROXY"
						changed = true
					}
				}
			}
		}
	}
	if !changed {
		return template, nil
	}
	var output bytes.Buffer
	encoder := yaml.NewEncoder(&output)
	encoder.SetIndent(2)
	if err := encoder.Encode(&document); err != nil {
		return "", err
	}
	return output.String(), nil
}

// CanonicalDigest identifies a stored template. Stored copies may use CRLF or carry a trailing
// newline, so the comparison runs on the normalized form: CRLF folded to LF and surrounding
// whitespace trimmed.
func CanonicalDigest(content string) string {
	canonical := strings.TrimSpace(strings.ReplaceAll(content, "\r\n", "\n"))
	sum := sha256.Sum256([]byte(canonical))
	return hex.EncodeToString(sum[:])
}

// parseCustomSequence reads the manual rule list. Empty text is not an error.
func parseCustomSequence(custom string) ([]*yaml.Node, error) {
	if strings.TrimSpace(custom) == "" {
		return nil, nil
	}
	var additions yaml.Node
	if err := yaml.Unmarshal([]byte(custom), &additions); err != nil {
		return nil, fmt.Errorf("invalid custom rule list: %w", err)
	}
	if len(additions.Content) != 1 || additions.Content[0].Kind != yaml.SequenceNode {
		return nil, fmt.Errorf("custom rules must be a sequence")
	}
	for _, item := range additions.Content[0].Content {
		if item.Kind != yaml.ScalarNode || item.Tag != "!!str" {
			return nil, fmt.Errorf("custom rules must contain strings")
		}
	}
	return additions.Content[0].Content, nil
}

// insertManualRules places administrator website exceptions after the pinned
// process-direct rules and before MATCH. That is ahead of the mainland baseline
// and the rule-providers, so a saved proxy site is not swallowed by RULE-SET,direct.
func insertManualRules(seq *yaml.Node, custom []*yaml.Node) {
	if len(custom) == 0 {
		return
	}
	at := manualInsertAt(seq.Content)
	if at < len(seq.Content) {
		manual, rest := splitManualComment(seq.Content[at].HeadComment)
		seq.Content[at].HeadComment = rest
		if manual != "" {
			custom[0].HeadComment = joinHead(manual, custom[0].HeadComment)
		}
	}
	next := make([]*yaml.Node, 0, len(seq.Content)+len(custom))
	next = append(next, seq.Content[:at]...)
	next = append(next, custom...)
	next = append(next, seq.Content[at:]...)
	seq.Content = next
}

func manualInsertAt(rules []*yaml.Node) int {
	lastPinned := -1
	matchAt := len(rules)
	for i, item := range rules {
		if item.Kind != yaml.ScalarNode {
			continue
		}
		if isPinnedProcessDirect(item.Value) {
			lastPinned = i
		}
		kind := ruleKind(item.Value)
		if (kind == "MATCH" || kind == "FINAL") && i < matchAt {
			matchAt = i
		}
	}
	if lastPinned >= 0 && lastPinned+1 <= matchAt {
		return lastPinned + 1
	}
	return matchAt
}

func ruleKind(rule string) string {
	parts := strings.SplitN(rule, ",", 2)
	return strings.ToUpper(strings.TrimSpace(parts[0]))
}

func splitManualComment(head string) (manual, rest string) {
	if head == "" || !strings.Contains(head, "手动网站例外") {
		return "", head
	}
	var manualLines, restLines []string
	for _, line := range strings.Split(head, "\n") {
		if strings.Contains(line, "手动网站例外") {
			manualLines = append(manualLines, line)
			continue
		}
		restLines = append(restLines, line)
	}
	return strings.Join(manualLines, "\n"), strings.Join(restLines, "\n")
}

func joinHead(a, b string) string {
	a = strings.Trim(a, "\n")
	b = strings.Trim(b, "\n")
	if a == "" {
		return b
	}
	if b == "" {
		return a
	}
	return a + "\n" + b
}

// dedupeRules rewrites retired automatic-group policies and keeps the first copy
// of each rule. A comment on a dropped duplicate moves to the next kept rule.
func dedupeRules(seq *yaml.Node) {
	seen := map[string]bool{}
	items := make([]*yaml.Node, 0, len(seq.Content))
	pending := ""
	for _, item := range seq.Content {
		if item.Kind == yaml.ScalarNode {
			item.Value = rewriteLegacyPolicy(item.Value)
			if seen[item.Value] {
				pending = joinHead(pending, item.HeadComment)
				continue
			}
			seen[item.Value] = true
		}
		if pending != "" {
			item.HeadComment = joinHead(pending, item.HeadComment)
			pending = ""
		}
		items = append(items, item)
	}
	seq.Content = items
}

func rewriteLegacyPolicy(rule string) string {
	parts := strings.Split(rule, ",")
	policy := len(parts) - 1
	if policy > 0 && strings.TrimSpace(parts[policy]) == "no-resolve" {
		policy--
	}
	if policy > 0 && (strings.TrimSpace(parts[policy]) == "AUTO" || strings.TrimSpace(parts[policy]) == "FALLBACK") {
		parts[policy] = "PROXY"
		return strings.Join(parts, ",")
	}
	return rule
}

// Prepend inserts custom rule items into the base rules sequence, preserving other fields.
// An empty custom list leaves the administrator's template byte-for-byte unchanged.
func Prepend(base, custom string) (string, error) {
	if strings.TrimSpace(custom) == "" {
		return base, nil
	}
	if err := Validate(base); err != nil {
		return "", err
	}
	additions, err := parseCustomSequence(custom)
	if err != nil {
		return "", err
	}
	var document yaml.Node
	if err := yaml.Unmarshal([]byte(base), &document); err != nil {
		return "", fmt.Errorf("invalid base rule template: %w", err)
	}
	fields := document.Content[0].Content
	var rules *yaml.Node
	for i := 0; i < len(fields); i += 2 {
		if fields[i].Value == "rules" {
			rules = fields[i+1]
		}
	}
	rules.Content = append(additions, rules.Content...)
	var output bytes.Buffer
	encoder := yaml.NewEncoder(&output)
	encoder.SetIndent(2)
	if err := encoder.Encode(&document); err != nil {
		return "", err
	}
	return output.String(), nil
}

// Validate reports whether a template is a single mapping with one rules sequence.
// It lets the panel reject a broken template at save time instead of at subscription time.
func Validate(base string) error {
	var document yaml.Node
	if err := yaml.Unmarshal([]byte(base), &document); err != nil {
		return fmt.Errorf("invalid base rule template: %w", err)
	}
	if len(document.Content) != 1 || document.Content[0].Kind != yaml.MappingNode {
		return fmt.Errorf("base rule template must be a mapping")
	}
	fields := document.Content[0].Content
	var rules *yaml.Node
	for i := 0; i+1 < len(fields); i += 2 {
		if fields[i].Value == "rules" {
			if rules != nil || fields[i+1].Kind != yaml.SequenceNode {
				return fmt.Errorf("base template must have one rules sequence")
			}
			rules = fields[i+1]
		}
	}
	if rules == nil {
		return fmt.Errorf("base template is missing its rules sequence")
	}
	for _, item := range rules.Content {
		if item.Kind != yaml.ScalarNode || item.Tag != "!!str" {
			return fmt.Errorf("rules must contain strings")
		}
	}
	return nil
}
