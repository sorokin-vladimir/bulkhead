package secrets

// codeFormats are the keys of code hosting, builds, packages, access and
// secrets management.
var codeFormats = []format{
	// betterleaks
	{kind: "1password-secret-key", starts: []string{"A3-"}, rest: `[A-Z0-9]{6}-(?:[A-Z0-9]{11}|[A-Z0-9]{6}-[A-Z0-9]{5})-[A-Z0-9]{5}-[A-Z0-9]{5}-[A-Z0-9]{5}`},
	{kind: "1password-token", starts: []string{"ops_eyJ"}, rest: `[A-Za-z0-9+/_-]{100,}={0,3}`},
	// https://age-encryption.org/v1, mask-go
	{kind: "age-secret-key", starts: []string{"AGE-SECRET-KEY-1", "AGE-SECRET-KEY-PQ-1"}, rest: `[A-Z0-9]{50,}`},
	// betterleaks
	{kind: "aikido-secret", starts: []string{"AIK_CI_", "AIK_SECRET_"}, rest: an + `{20,}`},
	// betterleaks
	{kind: "artifactory-token", starts: []string{"AKCp"}, rest: an + `{60,}`, weak: true},
	{kind: "artifactory-token", starts: []string{"cmVmd"}, rest: an + `{59}`, weak: true},
	// gitleaks
	{kind: "atlassian-token", starts: []string{"ATATT3", "ATCTT3"}, rest: `[A-Za-z0-9_=-]{60,}`},
	// betterleaks
	{kind: "authress-key", starts: []string{"sc_", "ext_", "scauth_", "authress_"}, rest: `[A-Za-z0-9]{5,30}\.[a-z0-9]{4,6}\.acc[_-][a-z0-9-]{10,32}\.[A-Za-z0-9+/_=-]{30,}`},
	// betterleaks
	{kind: "bitbucket-token", starts: []string{"BBDC-"}, rest: `[A-Za-z0-9+/=]{32,}`},
	// https://raw.githubusercontent.com/bitrise-io/bitrise/master/internal/auth/auth.go
	{kind: "bitrise-token", starts: []string{"bitpat_", "bitwat_"}, rest: word + `{20,}`},
	// mask-go
	{kind: "buildkite-token", starts: []string{"bkua_", "bkaa_", "bkaj_", "bkar_", "bkct_", "bkpt_", "bkpat_", "bkps_", "bkjat_", "bktx_"}, rest: word + `{36,}`},
	// betterleaks, mask-go
	{kind: "circleci-token", starts: []string{"CCIPAT_", "CCIPRJ_"}, rest: an + `{20,}_` + hex + `{40}`},
	// gitleaks, mask-go
	{kind: "clojars-token", starts: []string{"CLOJARS_"}, rest: `[a-z0-9]{60}`},
	// betterleaks
	{kind: "cloudsmith-key", starts: []string{"csa_"}, rest: an + `{36}`, weak: true},
	// betterleaks
	{kind: "configcat-key", starts: []string{"configcat-sdk-1/"}, rest: word + `{22}/` + word + `{22}`},
	// mask-go
	{kind: "crates-io-token", starts: []string{"cio_tp_"}, rest: an + `{32}`},
	{kind: "crates-io-token", starts: []string{"cio"}, rest: an + `{32}`, weak: true},
	// https://raw.githubusercontent.com/depot/cli/main/pkg/cmd/ci/migrate.go
	{kind: "depot-token", starts: []string{"depot_org_", "depot_project_", "depot_user_"}, rest: an + `{32,}`},
	// betterleaks
	{kind: "devcycle-key", starts: []string{"dvc_server_"}, rest: word + `{8,}`},
	// betterleaks
	{kind: "devin-token", starts: []string{"apk_user_", "apk_"}, rest: `[A-Za-z0-9+/]{80,}={0,2}`},
	{kind: "devin-token", starts: []string{"cog_"}, rest: `[a-z2-7]{52}`},
	// betterleaks, mask-go
	{kind: "docker-token", starts: []string{"dckr_pat_", "dckr_oat_"}, rest: word + `{27,}`},
	// https://docs.doppler.com/reference/auth-token-formats
	{kind: "doppler-token", starts: []string{"dp.ct.", "dp.pt.", "dp.sa.", "dp.said.", "dp.scim.", "dp.audit.", "dp.st."}, rest: `(?:[a-z0-9_-]{2,35}\.)?` + an + `{40,44}`},
	// betterleaks
	{kind: "endorlabs-token", starts: []string{"endr+"}, rest: word + `{16,}`},
	// https://raw.githubusercontent.com/go-gitea/gitea/main/models/auth/oauth2.go
	{kind: "gitea-secret", starts: []string{"gto_"}, rest: `[a-z2-7]{50,}`},
	// gitleaks, mask-go
	{kind: "github-token", starts: []string{"ghp_", "gho_", "ghu_", "ghr_"}, rest: an + `{36,}`},
	{kind: "github-token", starts: []string{"ghs_"}, rest: `[A-Za-z0-9_.-]{35,}[A-Za-z0-9_-]`},
	{kind: "github-token", starts: []string{"github_pat_"}, rest: `[A-Za-z0-9_]{50,}`},
	// gitleaks, mask-go
	{kind: "gitlab-token", starts: []string{"glpat-", "gldt-", "glft-", "glrt-", "glrtr-", "glffct-", "glsoat-", "glimt-", "glagent-", "gloas-", "glptt-", "glcbt-"}, rest: `[A-Za-z0-9_-]{20,}(?:\.[a-z0-9]{2,9}){0,2}`},
	{kind: "gitlab-token", starts: []string{"GR1348941"}, rest: word + `{20,}`},
	// https://www.guardsquare.com/blog/integrating-appsweep-with-jenkins-for-automated-app-security-testing
	{kind: "guardsquare-appsweep-key", starts: []string{"gs_appsweep_"}, rest: word + `{20,}`},
	// gitleaks, mask-go
	{kind: "harness-key", starts: []string{"pat.", "sat."}, rest: word + `{22}\.` + an + `{24}\.` + an + `{20}`},
	// https://raw.githubusercontent.com/hexpm/hexpm/main/lib/hexpm/accounts/key.ex
	{kind: "hexpm-key", starts: []string{"hex_"}, rest: hex + `{32,}`, weak: true},
	// https://raw.githubusercontent.com/Infisical/infisical/main/backend/src/services/service-token/service-token-service.ts
	{kind: "infisical-token", starts: []string{"st."}, rest: `(?:` + uuid + `|` + hex + `{24})\.` + hex + `{32}(?:\.` + hex + `{32})?`},
	// gitleaks
	{kind: "infracost-key", starts: []string{"ico-"}, rest: an + `{32}`, weak: true},
	// Three parts, of which the first two are JSON.
	// https://www.rfc-editor.org/rfc/rfc7519
	{kind: "jwt", starts: []string{"eyJ"}, rest: `[A-Za-z0-9_-]{10,1000}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_+/-]{8,}`, dotted: true},
	// betterleaks
	{kind: "mergify-key", starts: []string{"mergify_application_key_"}, rest: word + `{30,}`},
	// gitleaks, mask-go
	{kind: "npm-token", starts: []string{"npm_"}, rest: an + `{36,}`},
	// betterleaks
	{kind: "nuget-key", starts: []string{"oy2"}, rest: `[a-z2-7]{43}`, weak: true},
	// A JWT once more in base64, as in a Kubernetes Secret. betterleaks
	{kind: "jwt", starts: []string{"ZXlK"}, rest: `[A-Za-z0-9+/_-]{60,}={0,2}`},
	// https://man7.org/linux/man-pages/man5/crypt.5.html
	{kind: "password-hash", starts: []string{"$2a$", "$2b$", "$2y$"}, rest: `[0-9]{2}\$[./A-Za-z0-9]{53}`},
	{kind: "password-hash", starts: []string{"$1$", "$5$", "$6$", "$y$", "$apr1$"}, rest: `[./A-Za-z0-9$=]{1,40}\$[./A-Za-z0-9]{22,}`},
	{kind: "password-hash", starts: []string{"$argon2id$", "$argon2i$", "$argon2d$"}, rest: `[A-Za-z0-9=,$]{5,60}\$[A-Za-z0-9+/]{8,}\$[A-Za-z0-9+/]{16,}`},
	// gitleaks
	{kind: "octopus-deploy-key", starts: []string{"API-"}, rest: `[A-Z0-9]{25,}`, weak: true},
	// mask-go
	{kind: "ory-key", starts: []string{"ory_pat_", "ory_apikey_", "ory_wak_"}, rest: an + `{32,}`},
	// https://packagist.com/docs/composer-authentication
	{kind: "packagist-token", starts: []string{"packagist_ort_", "packagist_out_", "packagist_uut_", "packagist_cut_"}, rest: hex + `{40,}`},
	// https://www.browserstack.com/docs/percy/common-issue/common-errors/incorrect-project-type
	{kind: "percy-token", starts: []string{"web_", "auto_", "app_"}, rest: hex + `{64}`, weak: true},
	// gitleaks, mask-go
	{kind: "postman-key", starts: []string{"PMAK-"}, rest: hex + `{24}-` + hex + `{34}`},
	// gitleaks, mask-go
	{kind: "pulumi-token", starts: []string{"pul-"}, rest: hex + `{40}`},
	// gitleaks, mask-go
	{kind: "pypi-token", starts: []string{"pypi-AgE"}, rest: word + `{50,}`},
	// gitleaks
	{kind: "readme-key", starts: []string{"rdme_"}, rest: an + `{60,}`},
	// https://docs.retool.com/workflows/guides/webhooks
	{kind: "retool-key", starts: []string{"retool_wk_"}, rest: hex + `{32}`},
	// gitleaks, mask-go
	{kind: "rubygems-key", starts: []string{"rubygems_"}, rest: hex + `{48}`},
	// gitleaks
	{kind: "settlemint-token", starts: []string{"sm_aat_", "sm_pat_", "sm_sat_"}, rest: an + `{16,}`},
	// mask-go
	{kind: "sonar-token", starts: []string{"squ_", "sqa_", "sqp_", "sqb_"}, rest: hex + `{40}`},
	// gitleaks, mask-go
	{kind: "sourcegraph-token", starts: []string{"sgp_"}, rest: `(?:(?:[a-fA-F0-9]{16}|local)_)?[a-fA-F0-9]{40}`},
	// https://docs.stackhawk.com/hawkscan/
	{kind: "stackhawk-key", starts: []string{"hawk."}, rest: word + `{16,24}\.` + word + `{16,24}`},
	// https://raw.githubusercontent.com/praetorian-inc/titus/main/pkg/rule/rules/teamcity.yml
	{kind: "teamcity-token", starts: []string{"eyJ0eXAiOiAiVENWMiJ9."}, rest: word + `{36}\.` + word + `{48}`},
	// gitleaks, mask-go
	{kind: "terraform-cloud-token", starts: []string{".atlasv1."}, lead: an + `{14}`, rest: `[A-Za-z0-9_=-]{60,}`},
	// https://raw.githubusercontent.com/triggerdotdev/trigger.dev/main/packages/core/src/v3/apiKeys.ts
	{kind: "trigger-dev-key", starts: []string{"tr_prod_", "tr_stg_", "tr_preview_", "tr_pat_", "tr_oat_"}, rest: `(?:sk_)?` + an + `{24,}`},
	// betterleaks
	{kind: "tuist-token", starts: []string{"tuist_"}, rest: uuid + `_[A-Za-z0-9+/=]{8,}`},
	// betterleaks
	{kind: "unkey-key", starts: []string{"unkey_"}, rest: an + `{20,}`},
	// gitleaks, mask-go
	{kind: "vault-token", starts: []string{"hvs.", "hvb.", "hvr."}, rest: word + `{24,}`},
	{kind: "vault-token", starts: []string{"s."}, rest: an + `{24}`, weak: true},
	// betterleaks
	{kind: "wakatime-key", starts: []string{"waka_"}, rest: `[A-Za-z0-9-]{36,}`},
}
