package secrets

// cloudFormats are the keys of clouds, databases, networks and monitoring.
var cloudFormats = []format{
	// https://raw.githubusercontent.com/Aiven-Open/mcp-aiven/main/src/security.ts
	{kind: "aiven-secret", starts: []string{"AVNS_", "aivenv1_"}, rest: word + `{16,}`},
	// https://techdocs.akamai.com/developer/docs/authenticate-with-edgegrid
	{kind: "akamai-token", starts: []string{"akab-"}, rest: `[a-z0-9]{16}-[a-z0-9]{16}`},
	// gitleaks
	{kind: "alibaba-access-key-id", starts: []string{"LTAI"}, rest: an + `{16,}`, weak: true},
	// betterleaks, mask-go
	{kind: "astra-db-token", starts: []string{"AstraCS:"}, rest: `[A-Za-z0-9:_-]{20,}`},
	// gitleaks, mask-go
	{kind: "aws-access-key-id", starts: []string{"AKIA", "ASIA", "ABIA", "ACCA"}, rest: `[A-Z2-7]{16}\b`},
	// mask-go
	{kind: "axiom-token", starts: []string{"xaat-", "xapt-"}, rest: uuid},
	// gitleaks
	{kind: "azure-ad-client-secret", starts: []string{"Q~"}, lead: `[A-Za-z0-9_~.-]{3}\d`, rest: `[A-Za-z0-9_~.-]{31,34}`},
	// https://raw.githubusercontent.com/microsoft/security-utilities/main/GeneratedRegexPatterns
	{kind: "azure-key", starts: []string{"JQQJ99"}, lead: an + `{52}`, rest: an + `{26}`},
	{kind: "azure-function-key", starts: []string{"AzFu"}, lead: word + `{44}`, rest: word + `{6,10}={0,2}`},
	{kind: "azure-search-key", starts: []string{"AzSe"}, lead: an + `{42}`, rest: `[A-D]` + an + `{5}`},
	// https://www.backblaze.com/apidocs/b2-create-key
	{kind: "backblaze-key", starts: []string{"K00"}, rest: `\d[A-Za-z0-9+/]{27}`, weak: true},
	// https://www.checklyhq.com/docs/llms-full.txt
	{kind: "checkly-key", starts: []string{"cu_", "sv_"}, rest: hex + `{32}`, weak: true},
	// gitleaks
	{kind: "clickhouse-cloud-key", starts: []string{"4b1d"}, rest: an + `{38}`, weak: true},
	// betterleaks, mask-go
	{kind: "cloudflare-token", starts: []string{"cfut_", "cfat_", "cfk_"}, rest: an + `{40,}`},
	// gitleaks, mask-go
	{kind: "cloudflare-origin-ca-key", starts: []string{"v1.0-"}, rest: hex + `{24}-` + hex + `{100,}`},
	// betterleaks
	{kind: "cockroachdb-key", starts: []string{"CCDB1_"}, rest: an + `{22}_` + an + `{40}`},
	// https://docs.convex.dev/cli/deploy-key-types
	{kind: "convex-deploy-key", starts: []string{"prod:", "dev:", "preview:", "project:"}, rest: `[a-z0-9:-]{3,100}\|[A-Za-z0-9+/_=-]{20,}`},
	// https://github.com/coralogix/cx-cli/blob/master/tests/e2e/harness.rs
	{kind: "coralogix-key", starts: []string{"cxtp_", "cxup_"}, rest: an + `{24,}`},
	// https://raw.githubusercontent.com/coreweave/terraform-provider-coreweave/main/docs/index.md
	{kind: "coreweave-token", starts: []string{"CW-SECRET-"}, rest: word + `{20,}`},
	// https://docs.datadoghq.com/account_management/personal-access-tokens/
	{kind: "datadog-token", starts: []string{"ddpat_", "ddsat_", "ddapp_"}, rest: word + `{30,}`},
	// gitleaks, mask-go
	{kind: "databricks-token", starts: []string{"dapi", "dose"}, rest: hex + `{32}(?:-\d)?`, weak: true},
	// https://raw.githubusercontent.com/dbt-labs/dbt/main/crates/dbt-platform-auth/README.md
	{kind: "dbt-token", starts: []string{"dbtu_", "dbtc_"}, rest: `[A-Za-z0-9+/=_-]{30,}`},
	// betterleaks
	{kind: "deno-token", starts: []string{"ddp_"}, rest: an + `{30,}`},
	// gitleaks
	{kind: "defined-networking-token", starts: []string{"dnkey-"}, rest: `[A-Za-z0-9=_-]{26}-[A-Za-z0-9=_-]{40,}`},
	// gitleaks, mask-go
	{kind: "digitalocean-token", starts: []string{"dop_v1_", "doo_v1_", "dor_v1_"}, rest: hex + `{64}`},
	// https://docs.docker.com/engine/swarm/swarm_manager_locking/, betterleaks
	{kind: "docker-swarm-key", starts: []string{"SWMTKN-1-", "SWMKEY-1-"}, rest: `[A-Za-z0-9+/-]{40,}`},
	// gitleaks, mask-go
	{kind: "dynatrace-token", starts: []string{"dt0"}, rest: `[a-z]\d{2}\.[A-Za-z0-9]{24}\.[A-Za-z0-9]{64}`},
	// betterleaks
	{kind: "elastic-cloud-key", starts: []string{"essu_"}, rest: `[A-Za-z0-9_-]{50,}={0,2}`},
	// betterleaks
	{kind: "exoscale-key", starts: []string{"EXO"}, rest: an + `{24,30}`, weak: true},
	// https://docs.firehydrant.com/docs/fhcli-authentication
	{kind: "firehydrant-token", starts: []string{"fhb-"}, rest: hex + `{32,}`},
	// gitleaks, mask-go
	{kind: "flyio-token", starts: []string{"fm2_", "fm1r_", "fm1a_"}, rest: `[A-Za-z0-9+/]{60,}={0,3}`},
	// betterleaks
	{kind: "fullstory-key", starts: []string{"na1.", "eu1."}, rest: `[A-Za-z0-9+/=]{40,}`, weak: true},
	// gitleaks, mask-go. A key of Firebase that a web page shows looks the same.
	{kind: "google-api-key", starts: []string{"AIza"}, rest: word + `{35,}`},
	{kind: "google-api-key", starts: []string{"AQ.Ab8RN6"}, rest: word + `{40,}`},
	// https://firebase.google.com/docs/cloud-messaging/auth-server
	{kind: "google-oauth-token", starts: []string{"ya29."}, rest: `[A-Za-z0-9._-]{30,}`},
	// https://openrouter.ai/docs/guides/features/guardrails/secret-formats
	{kind: "google-oauth-client-secret", starts: []string{"GOCSPX-"}, rest: word + `{20,}`},
	// gitleaks, mask-go
	{kind: "grafana-token", starts: []string{"glsa_"}, rest: an + `{32}_[A-Fa-f0-9]{8}`},
	{kind: "grafana-token", starts: []string{"glc_"}, rest: b64 + `{40,}={0,2}`},
	// https://raw.githubusercontent.com/juanfont/headscale/main/hscontrol/db/api_key.go
	{kind: "headscale-key", starts: []string{"hskey-api-", "hskey-auth-"}, rest: `[A-Za-z0-9_-]{32,}`},
	// gitleaks, mask-go
	{kind: "heroku-key", starts: []string{"HRKU-"}, rest: word + `{36,}`},
	// mask-go
	{kind: "honeycomb-key", starts: []string{"hc"}, rest: `[a-z](?:ik|ic|mk)_[a-z0-9]{26}:?[A-Za-z0-9]{32}`},
	// https://docs.incident.io/api-reference/api-keys-v1/create.md
	{kind: "incident-io-key", starts: []string{"inc_"}, rest: hex + `{64}`},
	// https://raw.githubusercontent.com/influxdata/influxdb/main/influxdb3_catalog/src/catalog.rs
	{kind: "influxdb-token", starts: []string{"apiv3_"}, rest: word + `{60,}`},
	// https://docs.k3s.io/cli/token
	{kind: "k3s-token", starts: []string{"K10"}, rest: hex + `{64}::[A-Za-z0-9:._-]{6,}`},
	// https://raw.githubusercontent.com/Kong/developer.konghq.com/main/app/_includes/md/mesh/v2/
	{kind: "kong-konnect-token", starts: []string{"kpat_", "spat_"}, rest: an + `{30,}`},
	// https://docs.mezmo.com/docs/ingestion-key.md
	{kind: "mezmo-key", starts: []string{"sta_", "sts_", "ste_"}, rest: hex + `{40}`, weak: true},
	// betterleaks, mask-go
	{kind: "mongodb-atlas-secret", starts: []string{"mdb_sa_sk_"}, rest: word + `{36,}`},
	// betterleaks, mask-go
	{kind: "neon-key", starts: []string{"napi_"}, rest: an + `{40,}`},
	// https://raw.githubusercontent.com/netbirdio/netbird/main/management/server/types/personal_access_token.go
	{kind: "netbird-token", starts: []string{"nbp_"}, rest: an + `{36}`, weak: true},
	// mask-go
	{kind: "netlify-token", starts: []string{"nfp_", "nfc_", "nfo_", "nfu_", "nfb_"}, rest: an + `{36,}`},
	// gitleaks, mask-go
	{kind: "newrelic-key", starts: []string{"NRAK-", "NRAA-", "NRII-"}, rest: `[A-Za-z0-9-]{27,}`},
	// https://raw.githubusercontent.com/ngrok/ngrok-docs/main/iam/access-tokens.mdx
	{kind: "ngrok-token", starts: []string{"ngrok_pat_"}, rest: word + `{20,}`},
	// gitleaks
	{kind: "openshift-token", starts: []string{"sha256~"}, rest: word + `{43}`},
	// https://developer.pagerduty.com/docs/app-oauth-token
	{kind: "pagerduty-token", starts: []string{"pdus+_", "pdeu+_"}, rest: `[A-Za-z0-9_+-]{30,}`},
	// gitleaks, mask-go
	{kind: "planetscale-token", starts: []string{"pscale_tkn_", "pscale_pw_", "pscale_oauth_"}, rest: `[A-Za-z0-9_=.-]{30,}`},
	// https://raw.githubusercontent.com/portainer/portainer/develop/api/apikey/service.go
	{kind: "portainer-key", starts: []string{"ptr_"}, rest: `[A-Za-z0-9+/]{43}=?`, weak: true},
	// gitleaks, mask-go
	{kind: "prefect-key", starts: []string{"pnu_", "pnb_"}, rest: an + `{36,}`},
	// https://pydantic.dev/docs/ai/overview/gateway/index.md
	{kind: "pydantic-key", starts: []string{"pylf_v"}, rest: `\d_(?:[a-z]{2,8}_)?` + an + `{30,}`},
	// betterleaks, mask-go
	{kind: "render-key", starts: []string{"rnd_"}, rest: an + `{28}`, weak: true},
	// betterleaks
	{kind: "rootly-key", starts: []string{"rootly_"}, rest: hex + `{64}`},
	// gitleaks
	{kind: "scalingo-token", starts: []string{"tk-us-"}, rest: word + `{48}`},
	// gitleaks, mask-go
	{kind: "sentry-token", starts: []string{"sntryu_", "sntrya_", "sntryi_"}, rest: hex + `{64}`},
	{kind: "sentry-token", starts: []string{"sntrys_"}, rest: `[A-Za-z0-9+/=_-]{60,}`},
	// betterleaks, mask-go
	{kind: "supabase-key", starts: []string{"sbp_"}, rest: word + `{40,}`},
	{kind: "supabase-key", starts: []string{"sb_secret_"}, rest: word + `{20,}`},
	// betterleaks, mask-go
	{kind: "tailscale-key", starts: []string{"tskey-"}, rest: `(?:[a-z]+-)?` + an + `{8,}-` + an + `{20,}`},
	// mask-go
	{kind: "tencent-secret-id", starts: []string{"AKID"}, rest: word + `{32,}`},
	// https://www.tigrisdata.com/docs/llms-full.txt
	{kind: "tigris-secret-key", starts: []string{"tsec_"}, rest: word + `{30,}`},
	// https://www.tinybird.co/docs/forward/administration/tokens/jwt
	{kind: "tinybird-token", starts: []string{"p.eyJ"}, rest: word + `{40,}\.` + word + `{20,}`},
	// betterleaks
	{kind: "upcloud-token", starts: []string{"ucat_"}, rest: an + `{24,}`},
	// https://upstash.com/docs/box/overall/getstarted, betterleaks
	{kind: "upstash-key", starts: []string{"box_"}, rest: hex + `{64}`, weak: true},
	{kind: "upstash-key", starts: []string{"sig_"}, rest: an + `{27,28}`, weak: true},
	// betterleaks
	{kind: "valtown-token", starts: []string{"vtwn_"}, rest: word + `{20,}`},
	// betterleaks
	{kind: "vercel-token", starts: []string{"vcp_", "vci_", "vca_", "vcr_", "vck_"}, rest: word + `{50,}`},
	// gitleaks
	{kind: "yandex-key", starts: []string{"AQVN"}, rest: word + `{35,}`},
	// https://docs.yandex.cloud/int/en/iam/concepts/authorization/iam-token.md, gitleaks
	{kind: "yandex-token", starts: []string{"t1."}, rest: `[A-Za-z0-9_-]{20,}={0,2}\.[A-Za-z0-9_-]{60,}={0,2}`},
	// https://docs.yandex.cloud/int/en/iam/concepts/authorization/oauth-token.md
	{kind: "yandex-token", starts: []string{"y0_", "y1_", "y2_", "y3_"}, rest: word + `{40,}`},
	// https://docs.yandex.cloud/int/en/smartcaptcha/concepts/keys.md
	{kind: "yandex-smartcaptcha-key", starts: []string{"ysc2_"}, rest: an + `{30,}`},
	// betterleaks
	{kind: "zuplo-key", starts: []string{"zpka_"}, rest: `[a-z0-9]{32}_` + hex + `{8}`},
}
