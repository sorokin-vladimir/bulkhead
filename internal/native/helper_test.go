package native

import (
	"github.com/sorokin-vladimir/cippus/internal/modules/secrets"
	"github.com/sorokin-vladimir/cippus/internal/rules"
)

// buildSet projects a rule set through the secrets module and builds the
// plan, as install does.
func buildSet(set *rules.Set) (Plan, error) {
	proj, err := secrets.New(set, "").Project()
	if err != nil {
		return Plan{}, err
	}
	return Build(proj), nil
}
