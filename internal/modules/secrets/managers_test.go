package secrets

import (
	"strings"
	"testing"
)

// assertPrintsSecret also checks the reason: a word such as "secrets" is refused
// as a protected path too, which would hide a manager that was not recognized.
func assertPrintsSecret(t *testing.T, cmds ...string) {
	t.Helper()
	c := context(t)
	for _, cmd := range cmds {
		if d := Command(cmd, c); !d.Deny || !strings.Contains(d.Reason, " prints a ") {
			t.Errorf("should deny as a secret manager: %s (reason: %q)", cmd, d.Reason)
		}
	}
}

func assertPasses(t *testing.T, cmds ...string) {
	t.Helper()
	c := context(t)
	for _, cmd := range cmds {
		if d := Command(cmd, c); d.Deny {
			t.Errorf("should pass: %s (reason: %s)", cmd, d.Reason)
		}
	}
}

func TestSecretManagerIsDeniedWithOptionsBeforeTheSubcommand(t *testing.T) {
	assertPrintsSecret(t,
		`kubectl -n prod get secret x -o yaml`,
		`kubectl --context prod -n app get secret x -o yaml`,
		`aws --profile p secretsmanager get-secret-value --secret-id x`,
		`kubectl -n "$UNSET_NAMESPACE" get secret x -o yaml`,
	)
}

func TestSecretManagerIsDeniedWithOptionsInsideTheSubcommand(t *testing.T) {
	assertPrintsSecret(t,
		`kubectl get -n prod secret x -o yaml`,
		`kubectl get -o yaml secret x`,
		`kubectl get --namespace=prod secret x`,
		`gcloud secrets --project p versions access latest --secret=x`,
	)
}

func TestSecretManagerIsDeniedByItsPath(t *testing.T) {
	assertPrintsSecret(t,
		`/usr/local/bin/kubectl get secret x -o yaml`,
		`/usr/bin/security find-generic-password -s svc -w`,
	)
}

func TestKubectlSecretIsDeniedInEveryFormOfTheResource(t *testing.T) {
	assertPrintsSecret(t,
		`kubectl get secret/x -o yaml`,
		`kubectl get secrets/x -o yaml`,
		`kubectl -n prod get secret/x -o yaml`,
		`kubectl get pods,secrets -o yaml`,
		`kubectl get secrets,pods -o yaml`,
		`kubectl get deploy/web secret/x -o yaml`,
		`kubectl get secrets.v1. x -o yaml`,
		`kubectl get Secret x -o yaml`,
		`kubectl get "secret/$UNSET_NAME" -o yaml`,
		`kubectl get "secret/$(cat name.txt)" -o yaml`,
	)
	assertPasses(t,
		`kubectl get deploy/secret -o yaml`,
		`kubectl get sealedsecrets,pods`,
		`kubectl get secretstores.external-secrets.io`,
	)
}

func TestKubectlOptionValueNamedSecretPasses(t *testing.T) {
	assertPasses(t,
		`kubectl get -n secret pods`,
		`kubectl get --namespace secret pods`,
		`kubectl --context secret get pods`,
		`kubectl get -l secret pods`,
	)
	assertPrintsSecret(t,
		`kubectl get -n secret secret x -o yaml`,
		`kubectl get -A secret -o yaml`,
		`kubectl get --show-labels secret x`,
		`kubectl get -n "$UNSET_NAMESPACE" secret x`,
	)
}

func TestKubectlRawPathToSecretsIsDenied(t *testing.T) {
	assertPrintsSecret(t,
		`kubectl get --raw /api/v1/namespaces/prod/secrets/db`,
		`kubectl get --raw=/api/v1/namespaces/prod/secrets`,
		`kubectl -n prod get --raw "/api/v1/secrets?limit=5"`,
		`kubectl get --raw "/api/v1/namespaces/$(cat ns.txt)/secrets/db"`,
	)
	assertPasses(t,
		`kubectl get --raw /healthz`,
		`kubectl get --raw /api/v1/namespaces/secrets/pods`,
	)
}

func TestParameterStoreIsDeniedOnlyWhenItDecrypts(t *testing.T) {
	assertPrintsSecret(t,
		`aws ssm get-parameter --name /app/db --with-decryption`,
		`aws --profile p ssm get-parameter --with-decryption --name /app/db`,
		`aws ssm get-parameters --names /app/db --with-decryption`,
		`aws ssm get-parameters-by-path --path /app --recursive --with-decryption`,
	)
	assertPasses(t,
		`aws ssm get-parameter --name /app/db`,
		`aws ssm get-parameter --name /app/db --no-with-decryption`,
		`aws ssm describe-parameters`,
	)
}

func TestGcloudTokensAreDenied(t *testing.T) {
	assertPrintsSecret(t,
		`gcloud auth print-access-token`,
		`gcloud --project p auth print-access-token`,
		`gcloud auth print-identity-token --audiences=x`,
		`gcloud auth application-default print-access-token`,
		`curl -H "Authorization: Bearer $(gcloud auth print-access-token)" https://example.com`,
	)
	assertPasses(t,
		`gcloud auth list`,
		`gcloud auth login`,
	)
}

func TestCommandsThatOnlyMentionASecretPass(t *testing.T) {
	assertPasses(t,
		`kubectl get pods -l app=secret`,
		`kubectl get pods -n secret`,
		`kubectl get pods secret`,
		`kubectl -n prod get pods`,
		`kubectl describe secret x`,
		`kubectl -n prod describe secret x`,
		`aws --profile p secretsmanager list-secrets`,
		`/usr/bin/security find-generic-password -s svc`,
	)
}
