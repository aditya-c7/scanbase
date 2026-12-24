package secrets

import "testing"

func TestSettingsAndPatternsAreNotSecrets(t *testing.T) {
	for _, v := range []string{"POSTGRES_HOST_AUTH_METHOD=trust", "xpack.security.enabled=false", "(?:sign[_-]?in|log[_-]?in)"} {
		if notASecret(v) == "" {
			t.Errorf("%q should be filtered", v)
		}
	}
	for _, v := range []string{"Xk9#mP2$vL8qR4nT7wZ1", "password=Xk9mP2vL8qR4nT7w"} {
		if why := notASecret(v); why != "" {
			t.Errorf("%q filtered as %s", v, why)
		}
	}
}
