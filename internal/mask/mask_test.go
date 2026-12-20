package mask

import (
	"strings"
	"testing"
)

func TestSecretsAreRemoved(t *testing.T) {
	cases := map[string]string{
		"connecting to postgres://app:S3cr3t!@db:5432/x":   "connecting to postgres://app:[REDACTED]@db:5432/x",
		"Authorization: Bearer eyJabc.def.ghi-token-value": "Authorization: Bearer [REDACTED]",
		"login failed password=hunter2 user=bob":           "login failed password=[REDACTED] user=bob",
		`{"api_key": "abc123xyz"}`:                         `{"api_key": "[REDACTED]"}`,
		"aws key AKIAIOSFODNN7EXAMPLE used":                "aws key [REDACTED-KEY] used",
		"token ghp_" + strings.Repeat("a", 36) + " pushed": "token [REDACTED-KEY] pushed",
		"paid with 4111 1111 1111 1111 ok":                 "paid with [CARD-1111] ok",
		"order 1234567890123 is not a card":                "order 1234567890123 is not a card",
		"customer 0712345678 paid":                         "customer 071*****78 paid",
		"customer +254712345678 paid":                      "customer +25471*****78 paid",
		"customer 254110123456 paid":                       "customer 25411*****56 paid",
		"mail grace.wanjiru@example.co.ke":                 "mail g***@example.co.ke",
	}
	for in, want := range cases {
		if got := Text(in); got != want {
			t.Errorf("\n in   %q\n got  %q\n want %q", in, got, want)
		}
	}
}

func TestFields(t *testing.T) {
	f := map[string]string{"password": "x", "Authorization": "Bearer y", "phone": "0722000111", "path": "/ok", "cvv": "123"}
	Fields(f)
	if f["password"] != "[REDACTED]" || f["Authorization"] != "[REDACTED]" || f["cvv"] != "[REDACTED]" {
		t.Errorf("sensitive keys: %v", f)
	}
	if f["phone"] != "072*****11" || f["path"] != "/ok" {
		t.Errorf("values: %v", f)
	}
}

func TestLeavesOrdinaryTextAlone(t *testing.T) {
	for _, s := range []string{"GET /products 200", "Accepted publickey for deploy from 10.0.4.7 port 51000", "build 2026-12-21 ok"} {
		if got := Text(s); got != s {
			t.Errorf("changed %q to %q", s, got)
		}
	}
}
