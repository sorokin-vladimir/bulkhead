package secrets

// appFormats are the keys of messaging, payments and other applications.
var appFormats = []format{
	// gitleaks
	{kind: "adobe-client-secret", starts: []string{"p8e-"}, rest: `[A-Za-z0-9-]{32}`, weak: true},
	// gitleaks, mask-go
	{kind: "airtable-token", starts: []string{"pat"}, rest: an + `{14}\.` + hex + `{64}`},
	// https://docs.asaas.com/docs/authentication-2
	{kind: "asaas-key", starts: []string{"$aact_prod_"}, rest: `[A-Za-z0-9_:$=-]{20,}`},
	// gitleaks
	{kind: "brevo-key", starts: []string{"xkeysib-"}, rest: hex + `{64}-` + an + `{16}`},
	// betterleaks
	{kind: "cal-key", starts: []string{"cal_live_"}, rest: hex + `{32}`},
	// betterleaks
	{kind: "canva-secret", starts: []string{"cnvca"}, rest: word + `{51}`},
	// https://clickup.com/api/developer-portal/authentication/, betterleaks
	{kind: "clickup-token", starts: []string{"pk_"}, rest: `[0-9]{6,12}_[A-Za-z0-9]{32}`},
	// https://documentation.sailpoint.com/entro/help/supported-secrets/specific-secrets/contentful-pat.html
	{kind: "contentful-token", starts: []string{"CFPAT-"}, rest: word + `{40,}`},
	// gitleaks
	{kind: "discord-webhook", starts: []string{"discord.com/api/webhooks/", "discordapp.com/api/webhooks/"}, rest: `[0-9]{17,20}/` + word + `{60,}`, address: true},
	// gitleaks
	{kind: "dropbox-token", starts: []string{"sl."}, rest: `[A-Za-z0-9_=.-]{130,}`},
	// https://dub.co/docs/api-reference/tokens, mask-go
	{kind: "dub-key", starts: []string{"dub_"}, rest: an + `{24}`, weak: true},
	// gitleaks, mask-go
	{kind: "duffel-token", starts: []string{"duffel_live_"}, rest: `[A-Za-z0-9_=-]{40,}`},
	// gitleaks
	{kind: "easypost-key", starts: []string{"EZAK"}, rest: an + `{54}`, weak: true},
	// gitleaks
	{kind: "facebook-token", starts: []string{"EAAM", "EAAC"}, rest: an + `{100,}`},
	// gitleaks
	{kind: "figma-token", starts: []string{"figd_"}, rest: word + `{36,}`},
	// https://docs.fleetbase.io/developers/api
	{kind: "fleetbase-key", starts: []string{"flb_live_"}, rest: an + `{16,}`},
	// https://www.flyn.to/docs/authentication
	{kind: "flyn-key", starts: []string{"flyn_sk_live_"}, rest: hex + `{40,}`},
	// gitleaks
	{kind: "frameio-token", starts: []string{"fio-u-"}, rest: `[A-Za-z0-9_=-]{64}`},
	// https://documentation.notification.canada.ca/en/start.html
	{kind: "gcnotify-key", starts: []string{"gcntfy-"}, rest: `[A-Za-z0-9_-]{1,80}-` + uuid + `-` + uuid},
	// https://documentation.sailpoint.com/entro/help/supported-secrets/specific-secrets/gitbook-api-token
	{kind: "gitbook-token", starts: []string{"gb_api_"}, rest: an + `{36,}`},
	// https://docs.gitguardian.com/secrets-detection/secrets-detection-engine/detectors/specifics/hubspot_private_app_token
	{kind: "hubspot-token", starts: []string{"pat-"}, rest: `[a-z]{2}[0-9]-` + uuid},
	// gitleaks
	{kind: "intra42-secret", starts: []string{"s-s4t2ud-", "s-s4t2af-"}, rest: hex + `{64}`},
	// https://raw.githubusercontent.com/karakeep-app/karakeep/main/packages/trpc/auth.ts
	{kind: "karakeep-key", starts: []string{"ak1_", "ak2_"}, rest: hex + `{16,}_` + hex + `{16,}`},
	// https://developers.klaviyo.com/en/docs/authenticate, betterleaks
	{kind: "klaviyo-key", starts: []string{"pk_"}, rest: `(?:[A-Za-z0-9]{6}_)?` + an + `{34,}`, weak: true},
	// https://docs.knock.app/developer-tools/service-tokens
	{kind: "knock-token", starts: []string{"knock_st_"}, rest: word + `{20,}`},
	// betterleaks
	{kind: "lichess-token", starts: []string{"lip_"}, rest: `[A-Za-z0-9_]{16,}`, weak: true},
	// https://docs.lightfield.app/using-the-api/leaked-api-key-remediation/index.md
	{kind: "lightfield-key", starts: []string{"sk_lf_"}, rest: word + `{20,}`},
	// gitleaks, mask-go
	{kind: "linear-key", starts: []string{"lin_api_"}, rest: an + `{40}`},
	// https://docs.mollie.com/reference/authentication, gitleaks
	{kind: "live-key", starts: []string{"live_"}, rest: `[A-Za-z0-9-]{30,}`, weak: true},
	// https://loops.so/docs/llms-full.txt
	{kind: "loops-key", starts: []string{"loops_ak_"}, rest: an + `{48}_` + an + `{6}`},
	// gitleaks, mask-go
	{kind: "mailchimp-key", starts: []string{"-us"}, lead: hex + `{32}`, rest: `[0-9]{1,3}\b`},
	// betterleaks, mask-go
	{kind: "mailersend-token", starts: []string{"mlsn."}, rest: an + `{30,}`},
	// gitleaks
	{kind: "mailgun-key", starts: []string{"key-"}, rest: hex + `{32}`, weak: true},
	// betterleaks
	{kind: "mapbox-secret-token", starts: []string{"sk.eyJ", "tk.eyJ"}, rest: word + `{15,1000}\.` + word + `{20,}`},
	// gitleaks
	{kind: "maxmind-key", starts: []string{"_mmk"}, lead: an + `{6}_` + an + `{29}`},
	// https://www.mercadopago.com.br/developers/en/reference/authentication/oauth/_oauth_token/post
	{kind: "mercadopago-token", starts: []string{"APP_USR-"}, rest: `[0-9]{10,}-[0-9]{6}-` + hex + `{32}(?:__[A-Z_]{4,5}__)?-[0-9]+`},
	// https://docs.mercury.com/docs/getting-started
	{kind: "mercury-token", starts: []string{"mercury_production_"}, rest: `[a-z]{3,6}_` + an + `{40,}(?:_yrucrem)?`},
	// betterleaks
	{kind: "midtrans-key", starts: []string{"Mid-server-"}, rest: word + `{10,}`},
	// https://www.mintlify.com/docs/api/introduction
	{kind: "mintlify-key", starts: []string{"mint_"}, rest: word + `{24,}`, weak: true},
	// betterleaks
	{kind: "miro-token", starts: []string{"eyJtaXJv"}, rest: `[A-Za-z0-9-]{10,64}_` + word + `{20,}`},
	// https://github.com/n8n-io/n8n/blob/n8n%401.20.0/packages/cli/src/controllers/me.controller.ts
	{kind: "n8n-key", starts: []string{"n8n_api_"}, rest: hex + `{80}`},
	// gitleaks, mask-go
	{kind: "notion-token", starts: []string{"ntn_"}, rest: an + `{40,}`},
	{kind: "notion-token", starts: []string{"secret_"}, rest: an + `{43}`, weak: true},
	// https://raw.githubusercontent.com/binwiederhier/ntfy/main/user/manager.go
	{kind: "ntfy-token", starts: []string{"tk_"}, rest: `[a-z0-9]{29}`, weak: true},
	// betterleaks
	{kind: "nylas-key", starts: []string{"nyk_"}, rest: an + `{60,}`},
	// betterleaks, mask-go
	{kind: "onesignal-key", starts: []string{"os_v2_app_", "os_v2_org_"}, rest: `[a-z2-7]{100,}`},
	// betterleaks
	{kind: "onfido-token", starts: []string{"api_live.", "api_live_us.", "api_live_ca."}, rest: `[A-Za-z0-9_.-]{20,}`},
	// https://raw.githubusercontent.com/outline/openapi/main/spec3.yml
	{kind: "outline-key", starts: []string{"ol_api_"}, rest: an + `{38}`},
	// https://developer.paddle.com/api-reference/about/authentication, mask-go
	{kind: "paddle-key", starts: []string{"pdl_live_apikey_"}, rest: `[a-z0-9]{26}_` + an + `{22}_` + an + `{3}`},
	// https://pangea.cloud/docs/vault/credentials
	{kind: "pangea-token", starts: []string{"pts_", "pck_"}, rest: `[a-z2-7]{32}`, weak: true},
	// https://developer.paypal.com/api/rest/authentication/
	{kind: "paypal-token", starts: []string{"A21AA"}, rest: word + `{60,}`},
	// betterleaks
	{kind: "persona-key", starts: []string{"persona_production_"}, rest: word + `{20,}`},
	// https://docs.pinboard.ai/docs/developers/api-tokens
	{kind: "pinboard-ai-token", starts: []string{"pb_live_"}, rest: hex + `{64}`},
	// betterleaks
	{kind: "pinterest-token", starts: []string{"pina_"}, rest: word + `{20,}`},
	// https://plaid.com/docs/api/items/
	{kind: "plaid-token", starts: []string{"access-production-"}, rest: uuid},
	// https://raw.githubusercontent.com/makeplane/plane/preview/apps/api/plane/db/models/api.py
	{kind: "plane-token", starts: []string{"plane_api_"}, rest: hex + `{32}`},
	// betterleaks, mask-go
	{kind: "polar-token", starts: []string{"polar_at_", "polar_oat_", "polar_pat_", "polar_rt_"}, rest: word + `{20,}`},
	// https://github.com/PostHog/posthog/blob/master/posthog/models/utils.py, mask-go
	{kind: "posthog-key", starts: []string{"phx_", "phs_"}, rest: word + `{40,}`},
	// https://github.com/pubnub/dart/blob/master/.scripts/agent-check.sh
	{kind: "pubnub-secret-key", starts: []string{"sec-c-"}, rest: an + `{40,}`},
	// betterleaks
	{kind: "ramp-secret", starts: []string{"ramp_sec_"}, rest: an + `{40,}`},
	// betterleaks, mask-go
	{kind: "resend-key", starts: []string{"re_"}, rest: an + `{8}_` + an + `{20,}`},
	// betterleaks
	{kind: "salesforce-token", starts: []string{"00D"}, rest: an + `{12}!` + `[A-Za-z0-9._-]{80,}`},
	// betterleaks
	{kind: "segment-token", starts: []string{"sgp_"}, rest: an + `{64}`},
	// gitleaks, mask-go
	{kind: "sendgrid-key", starts: []string{"SG."}, rest: `[A-Za-z0-9_=-]{16,32}\.[A-Za-z0-9_=-]{16,64}`},
	// gitleaks, mask-go
	{kind: "shippo-token", starts: []string{"shippo_live_"}, rest: `[a-fA-F0-9]{40}`},
	// gitleaks, mask-go
	{kind: "shopify-token", starts: []string{"shpat_", "shpca_", "shppa_", "shpss_"}, rest: `[a-fA-F0-9]{32}`},
	// gitleaks, mask-go
	{kind: "slack-token", starts: []string{"xoxa-", "xoxb-", "xoxe-", "xoxo-", "xoxp-", "xoxr-", "xoxs-", "xoxc-"}, rest: `(?:[0-9]+-)?[A-Za-z0-9-]{15,}`},
	{kind: "slack-token", starts: []string{"xoxe.xoxb-", "xoxe.xoxp-"}, rest: `[A-Za-z0-9-]{20,}`},
	{kind: "slack-token", starts: []string{"xoxd-"}, rest: `[A-Za-z0-9/+%-]{40,}`},
	{kind: "slack-token", starts: []string{"xapp-", "xwfp-"}, rest: `[0-9]+-[A-Za-z0-9-]{20,}`},
	// gitleaks
	{kind: "slack-webhook", starts: []string{"hooks.slack.com/services/", "hooks.slack.com/workflows/", "hooks.slack.com/triggers/"}, rest: `[A-Za-z0-9+/]{30,}`, address: true},
	// gitleaks
	{kind: "square-token", starts: []string{"EAAA"}, rest: word + `{60}`, weak: true},
	{kind: "square-token", starts: []string{"sq0atp-", "sq0csp-"}, rest: word + `{22,}`},
	// gitleaks, mask-go. Clerk, Paystack, WorkOS and Highnote write theirs alike.
	{kind: "stripe-key", starts: []string{"sk_live_", "rk_live_", "sk_prod_", "rk_prod_"}, rest: an + `{20,}[A-Za-z0-9+/]*={0,2}`},
	{kind: "stripe-key", starts: []string{"sk_live_"}, rest: `[A-Za-z0-9+/]{60,}={0,2}`},
	// Infura, Alchemy, Loggly, Zapier, Make: the path of the address is the key.
	// https://github.com/betterleaks/betterleaks and the pages of the services
	{kind: "address-key", starts: []string{".infura.io/v3/"}, rest: hex + `{32}`, address: true},
	{kind: "address-key", starts: []string{".alchemy.com/v2/"}, rest: word + `{28,}`, address: true},
	{kind: "address-key", starts: []string{"loggly.com/inputs/", "loggly.com/bulk/"}, rest: uuid, address: true},
	{kind: "address-key", starts: []string{"hooks.zapier.com/hooks/catch/"}, rest: `[0-9]+/[A-Za-z0-9]{5,}`, address: true},
	{kind: "address-key", starts: []string{"hook.eu1.make.com/", "hook.eu2.make.com/", "hook.us1.make.com/", "hook.us2.make.com/"}, rest: `[a-z0-9]{28,}`, address: true},
	// gitleaks
	{kind: "teams-webhook", starts: []string{".webhook.office.com/webhookb2/"}, rest: `[A-Za-z0-9@-]{36,}/IncomingWebhook/[A-Za-z0-9/-]{30,}`, address: true},
	// mask-go
	{kind: "telegram-bot-token", starts: []string{":AA"}, lead: `[0-9]{8,10}`, rest: word + `{32,33}`, weak: true},
	// betterleaks
	{kind: "telnyx-key", starts: []string{"KEY0"}, rest: `[0-9A-Fa-f]{31}_` + an + `{22}`},
	// https://help.toksta.com/public-api/authentication/
	{kind: "toksta-key", starts: []string{"tk_live_"}, rest: hex + `{48}`},
	// gitleaks
	{kind: "twilio-key", starts: []string{"SK"}, rest: hex + `{32}`, weak: true},
	// gitleaks, mask-go
	{kind: "typeform-token", starts: []string{"tfp_"}, rest: `[A-Za-z0-9_.=-]{40,}`},
	// https://docs.ubidots.com/reference/authentication
	{kind: "ubidots-token", starts: []string{"BBFF-", "BBUS-"}, rest: an + `{30,}`},
	// https://raw.githubusercontent.com/go-vikunja/vikunja/main/pkg/models/api_tokens.go
	{kind: "vikunja-token", starts: []string{"tk_"}, rest: hex + `{40}`, weak: true},
	// https://docs.wave.com/payout
	{kind: "wave-key", starts: []string{"wave_sn_"}, rest: `[A-Za-z]+_` + word + `{30,}`},
	// mask-go. Svix, Clerk and Resend write theirs alike.
	{kind: "webhook-signing-secret", starts: []string{"whsec_"}, rest: `[A-Za-z0-9+/=]{24,}`},
	// https://github.com/woocommerce/woocommerce/blob/trunk/plugins/woocommerce/includes/class-wc-auth.php, betterleaks
	{kind: "woocommerce-secret", starts: []string{"cs_"}, rest: hex + `{40}`, weak: true},
	// betterleaks
	{kind: "workato-token", starts: []string{"wrkaus-", "wrkaeu-", "wrkajp-", "wrkasg-", "wrkaau-", "wrka-"}, rest: `eyJ` + word + `{8,1000}\.` + word + `{16,}\.` + word + `{40,}`},
	// betterleaks
	{kind: "xendit-key", starts: []string{"xnd_production_"}, rest: an + `{40,}`},
	// https://docs.x.com/fundamentals/authentication/oauth-2-0/bearer-tokens
	{kind: "x-bearer-token", starts: []string{"AAAAAAAAAAAAAAAAAAAAA"}, rest: `[A-Za-z0-9%]{60,}`},
	// https://www.zoho.com/accounts/protocol/oauth/web-apps/access-token.html, betterleaks
	{kind: "zoho-token", starts: []string{"1000."}, rest: hex + `{32}\.` + hex + `{32}`},
}
