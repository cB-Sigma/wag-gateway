package config

import "testing"

func TestRoleKey(t *testing.T) {
	same := []string{"arn:aws:iam::123456789012:role/agents", "arn:aws:iam::123456789012:role/x/y/Agents",
		"arn:aws-us-gov:iam::123456789012:role/AGENTS"}
	for _, a := range same {
		if roleKey(a) != roleKey(same[0]) {
			t.Errorf("%s: %s", a, roleKey(a))
		}
	}
	for _, a := range []string{"arn:aws:iam::210987654321:role/agents", "arn:aws:iam::123456789012:role/agents2"} {
		if roleKey(a) == roleKey(same[0]) {
			t.Errorf("%s collides", a)
		}
	}
}
