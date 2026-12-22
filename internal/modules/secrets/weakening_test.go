package secrets

import "testing"

func TestAgentCannotUnprotect(t *testing.T) {
	c := context(t)
	for _, cmd := range []string{
		`bulkhead unprotect vault.dat`,
		`bulkhead unprotect --user vault.dat`,
		`/usr/local/bin/bulkhead unprotect vault.dat`,
		`sh -c 'bulkhead unprotect vault.dat'`,
		`env X=1 bulkhead unprotect vault.dat`,
		`bulkhead "$CMD" vault.dat`,
	} {
		if d := Command(cmd, c); !d.Deny {
			t.Errorf("%s must be refused", cmd)
		}
	}
	for _, cmd := range []string{
		`bulkhead protect vault.dat`,
		`bulkhead protect --readonly policy.yml`,
		`bulkhead check vault.dat`,
		`bulkhead doctor`,
	} {
		if d := Command(cmd, c); d.Deny {
			t.Errorf("%s tightens or only reads, so it passes: %s", cmd, d.Reason)
		}
	}
}
