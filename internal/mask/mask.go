// Package mask removes secrets and personal data from log text before it is stored.
//
// Logs routinely capture things that must not be kept for 90 days in a searchable
// database: passwords in URLs, bearer tokens, API keys, card numbers, and Kenyan
// phone numbers and national ID-style numbers (Data Protection Act, 2019: data minimisation).
package mask

import (
	"regexp"
	"strings"
)

type rule struct {
	re   *regexp.Regexp
	repl func(match string, sub []string) string
}

var rules = []rule{
	// user:password@ in URLs
	{regexp.MustCompile(`(?i)\b([a-z][a-z0-9+.-]*://)([^:/@\s]+):([^@/\s]+)@`), func(_ string, s []string) string {
		return s[1] + s[2] + ":[REDACTED]@"
	}},
	// Authorization headers and bearer tokens
	{regexp.MustCompile(`(?i)\b(bearer|basic)\s+[a-z0-9._~+/=-]{8,}`), func(_ string, s []string) string {
		return s[1] + " [REDACTED]"
	}},
	// key=value secrets: password=, passwd:, secret=, token=, api_key= …
	{regexp.MustCompile(`(?i)\b(pass(?:word|wd)?|secret|token|api[_-]?key|access[_-]?key|client[_-]?secret|pin)(["']?\s*[=:]\s*["']?)([^\s"'&,;]+)`), func(_ string, s []string) string {
		return s[1] + s[2] + "[REDACTED]"
	}},
	// Well-known key formats: AWS access keys, GitHub tokens, Stripe-style live keys, JWTs
	{regexp.MustCompile(`\b(AKIA[0-9A-Z]{16}|gh[pousr]_[A-Za-z0-9]{36,}|sk_live_[A-Za-z0-9]{16,}|eyJ[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,}\.[A-Za-z0-9_-]{10,})\b`), func(string, []string) string {
		return "[REDACTED-KEY]"
	}},
	// Kenyan mobile numbers (+2547…, 2541…, 07…, 01…): keep the network prefix and last two digits
	{regexp.MustCompile(`(?:\+?254|\b0)([17]\d)(\d{5})(\d{2})\b`), func(m string, s []string) string {
		prefix := "0"
		if strings.HasPrefix(m, "+254") {
			prefix = "+254"
		} else if strings.HasPrefix(m, "254") {
			prefix = "254"
		}
		return prefix + s[1] + "*****" + s[3]
	}},
	// Email addresses: keep the first letter and the domain
	{regexp.MustCompile(`\b([A-Za-z0-9])[A-Za-z0-9._%+-]*@([A-Za-z0-9.-]+\.[A-Za-z]{2,})\b`), func(_ string, s []string) string {
		return s[1] + "***@" + s[2]
	}},
}

var cardRe = regexp.MustCompile(`\b(?:\d[ -]?){12,18}\d\b`)

// Text masks a free-text string.
func Text(s string) string {
	for _, r := range rules {
		s = r.re.ReplaceAllStringFunc(s, func(m string) string {
			return r.repl(m, r.re.FindStringSubmatch(m))
		})
	}
	return cardRe.ReplaceAllStringFunc(s, func(m string) string {
		digits := strings.Map(func(r rune) rune {
			if r >= '0' && r <= '9' {
				return r
			}
			return -1
		}, m)
		if len(digits) < 13 || !luhn(digits) {
			return m
		}
		return "[CARD-" + digits[len(digits)-4:] + "]"
	})
}

// sensitiveKeys are field names whose whole value is dropped.
var sensitiveKeys = regexp.MustCompile(`(?i)^(pass(word|wd)?|secret|token|api[_-]?key|authorization|cookie|set-cookie|pin|otp|card(_?number)?|cvv)$`)

// Fields masks a field map in place.
func Fields(f map[string]string) {
	for k, v := range f {
		if sensitiveKeys.MatchString(k) {
			f[k] = "[REDACTED]"
			continue
		}
		f[k] = Text(v)
	}
}

func luhn(d string) bool {
	sum, double := 0, false
	for i := len(d) - 1; i >= 0; i-- {
		n := int(d[i] - '0')
		if double {
			n *= 2
			if n > 9 {
				n -= 9
			}
		}
		sum += n
		double = !double
	}
	return sum%10 == 0
}
