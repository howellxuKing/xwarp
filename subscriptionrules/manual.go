package subscriptionrules

import (
	"fmt"
	"net"
	"strconv"
	"strings"
)

// ManualRules turns the panel's proxy and direct website lists into a Clash
// rule sequence. Proxy lines come first, so a domain saved in both fields is
// proxied. A bare domain becomes DOMAIN-SUFFIX. A line that already names a
// rule type keeps that more specific form and takes the field's policy.
// Empty text, comments, and values that are not domains add nothing.
func ManualRules(proxyDomains, directDomains string) string {
	rules := append(manualRules(proxyDomains, "PROXY"), manualRules(directDomains, "DIRECT")...)
	if len(rules) == 0 {
		return ""
	}
	lines := make([]string, len(rules))
	for i, rule := range rules {
		lines[i] = "  - " + yamlRuleScalar(rule)
	}
	return strings.Join(lines, "\n") + "\n"
}

func manualRules(text, policy string) []string {
	var rules []string
	text = strings.ReplaceAll(text, "\r\n", "\n")
	for _, line := range strings.Split(text, "\n") {
		line = strings.TrimSpace(line)
		if line == "" || strings.HasPrefix(line, "#") {
			continue
		}
		if rule, recognized := explicitManualRule(line, policy); recognized {
			if rule != "" {
				rules = append(rules, rule)
			}
			continue
		}
		for _, part := range strings.FieldsFunc(line, func(r rune) bool {
			return r == ',' || r == ';' || r == '\t'
		}) {
			if domain := normalizeManualDomain(part); domain != "" {
				rules = append(rules, fmt.Sprintf("DOMAIN-SUFFIX,%s,%s", domain, policy))
			}
		}
	}
	return rules
}

// explicitManualRule accepts DOMAIN, DOMAIN-SUFFIX, DOMAIN-KEYWORD,
// DOMAIN-REGEX, GEOSITE, PROCESS-NAME, IP-CIDR and IP-CIDR6. recognized is
// true when the line starts with one of those types, even if the payload is
// unusable, so it is not parsed again as a bare domain.
func explicitManualRule(line, policy string) (string, bool) {
	comma := strings.Index(line, ",")
	if comma <= 0 {
		return "", false
	}
	kind := strings.ToUpper(strings.TrimSpace(line[:comma]))
	payload, noResolve := splitManualPayload(line[comma+1:])
	switch kind {
	case "DOMAIN", "DOMAIN-SUFFIX":
		payload = cleanExplicitDomain(payload)
		if payload == "" || !strings.Contains(payload, ".") {
			return "", true
		}
		return kind + "," + payload + "," + policy, true
	case "DOMAIN-KEYWORD", "GEOSITE":
		payload = strings.ToLower(strings.TrimSpace(payload))
		if payload == "" || strings.ContainsAny(payload, " \t,") {
			return "", true
		}
		return kind + "," + payload + "," + policy, true
	case "DOMAIN-REGEX":
		payload = strings.TrimSpace(payload)
		if payload == "" {
			return "", true
		}
		return kind + "," + payload + "," + policy, true
	case "PROCESS-NAME":
		payload = strings.TrimSpace(payload)
		if payload == "" || strings.ContainsAny(payload, "\t,") {
			return "", true
		}
		return kind + "," + payload + "," + policy, true
	case "IP-CIDR", "IP-CIDR6":
		payload = strings.TrimSpace(payload)
		if _, _, err := net.ParseCIDR(payload); err != nil {
			return "", true
		}
		rule := kind + "," + payload + "," + policy
		if noResolve {
			rule += ",no-resolve"
		}
		return rule, true
	default:
		return "", false
	}
}

func splitManualPayload(rest string) (string, bool) {
	parts := strings.Split(rest, ",")
	noResolve := false
	end := len(parts)
	for end > 0 {
		last := strings.ToUpper(strings.TrimSpace(parts[end-1]))
		switch last {
		case "NO-RESOLVE":
			noResolve = true
			end--
		case "PROXY", "DIRECT", "REJECT", "AUTO", "FALLBACK":
			end--
		default:
			return strings.TrimSpace(strings.Join(parts[:end], ",")), noResolve
		}
	}
	return "", noResolve
}

func cleanExplicitDomain(payload string) string {
	s := strings.TrimSpace(strings.ToLower(payload))
	for _, prefix := range []string{"http://", "https://", "socks5://", "socks://"} {
		s = strings.TrimPrefix(s, prefix)
	}
	if i := strings.IndexAny(s, "/?#"); i >= 0 {
		s = s[:i]
	}
	if i := strings.Index(s, ":"); i >= 0 {
		s = s[:i]
	}
	return strings.Trim(s, ".")
}

// normalizeManualDomain cleans a bare website into a suffix. URLs, ports,
// wildcards and a leading www. are removed. Values that are not domains are
// dropped so one bad line cannot reject the whole subscription.
func normalizeManualDomain(raw string) string {
	s := strings.TrimSpace(strings.ToLower(raw))
	if s == "" || strings.HasPrefix(s, "#") {
		return ""
	}
	for _, prefix := range []string{"http://", "https://", "socks5://", "socks://"} {
		s = strings.TrimPrefix(s, prefix)
	}
	if i := strings.IndexAny(s, "/?#"); i >= 0 {
		s = s[:i]
	}
	if i := strings.Index(s, ":"); i >= 0 {
		s = s[:i]
	}
	s = strings.TrimPrefix(s, "*.")
	s = strings.TrimPrefix(s, ".")
	s = strings.TrimPrefix(s, "www.")
	if !strings.Contains(s, ".") || strings.Contains(s, " ") {
		return ""
	}
	return s
}

func yamlRuleScalar(rule string) string {
	if strings.ContainsAny(rule, "#:{}[]&*!|>'\"\n\r\t") || strings.Contains(rule, " ") {
		return strconv.Quote(rule)
	}
	return rule
}
