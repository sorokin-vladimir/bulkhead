package secrets

// aiFormats are the keys of model providers and tools around them.
var aiFormats = []format{
	// https://ampcode.com/manual/sdk
	{kind: "amp-token", starts: []string{"sgamp_"}, rest: word + `{20,}`},
	// gitleaks, mask-go
	{kind: "anthropic-key", starts: []string{"sk-ant-api03-", "sk-ant-"}, rest: word + `{24,}`},
	// https://docs.apertis.ai/authentication/api-keys/
	{kind: "apertis-key", starts: []string{"sk-apx_", "sk-sub_apx_", "sk-org_apx_"}, rest: an + `{24,}`},
	// betterleaks
	{kind: "apify-token", starts: []string{"apify_api_"}, rest: an + `{30,}`},
	// https://www.alibabacloud.com/blog/603550
	{kind: "alibaba-model-studio-key", starts: []string{"sk-sp-"}, rest: word + `{20,}`},
	// betterleaks
	{kind: "aws-bedrock-key", starts: []string{"ABSK"}, rest: b64 + `{100,}={0,2}`},
	{kind: "aws-bedrock-key", starts: []string{"bedrock-api-key-"}, rest: `[A-Za-z0-9+/_=-]{40,}`},
	// https://intl.cloud.baidu.com/doc/qianfan/index.html
	{kind: "baidu-qianfan-key", starts: []string{"bce-v3/ALTAK-"}, rest: an + `{10,}/` + an + `{20,}`},
	// https://www.braintrust.dev/docs/admin/organizations
	{kind: "braintrust-service-token", starts: []string{"bt-st-"}, rest: word + `{20,}`},
	// https://docs.browserbase.com/integrations/agent-browser/quickstart
	{kind: "browserbase-key", starts: []string{"bb_live_"}, rest: word + `{20,}`},
	// betterleaks
	{kind: "cartesia-key", starts: []string{"sk_car_"}, rest: word + `{18,}`},
	// betterleaks
	{kind: "cerebras-key", starts: []string{"csk-"}, rest: an + `{32,}`},
	// https://docs.composio.dev/api-reference/authentication, betterleaks
	{kind: "composio-key", starts: []string{"ak_", "uak_"}, rest: an + `{20}`, weak: true},
	// betterleaks
	{kind: "cursor-key", starts: []string{"key_"}, rest: hex + `{64}`, weak: true},
	// betterleaks
	{kind: "daytona-key", starts: []string{"dtn_"}, rest: hex + `{40,}`},
	// https://docs.dravenai.lat/generating-api-key
	{kind: "draven-key", starts: []string{"sk-drv-"}, rest: hex + `{32,}`},
	// betterleaks
	{kind: "e2b-key", starts: []string{"e2b_"}, rest: hex + `{40,}`},
	// betterleaks
	{kind: "elevenlabs-key", starts: []string{"sk_"}, rest: hex + `{48}`, weak: true},
	// betterleaks
	{kind: "firecrawl-key", starts: []string{"fc-"}, rest: hex + `{32}`, weak: true},
	// https://docs.gitguardian.com/secrets-detection/secrets-detection-engine/detectors/specifics/fireworks_ai_api_key
	{kind: "fireworks-key", starts: []string{"fw_"}, rest: an + `{22,}`, weak: true},
	// betterleaks
	{kind: "groq-key", starts: []string{"gsk_"}, rest: an + `{40,}`},
	// https://ai.hackclub.com
	{kind: "hackclub-key", starts: []string{"sk-hc-v1-"}, rest: word + `{20,}`},
	// https://raw.githubusercontent.com/Helicone/helicone/main/valhalla/jawn/src/managers/apiKeys/KeyManager.ts
	{kind: "helicone-key", starts: []string{"sk-helicone-"}, rest: `(?:eu-|proxy-)?[a-z0-9]{5,}-[a-z0-9]{5,}-[a-z0-9]{5,}[a-z0-9-]*`},
	// gitleaks, mask-go
	{kind: "huggingface-token", starts: []string{"hf_", "api_org_"}, rest: an + `{34}\b`},
	// betterleaks
	{kind: "jina-key", starts: []string{"jina_"}, rest: word + `{40,}`},
	// https://www.kimi.com/code/docs/en/third-party-tools/codex.html
	{kind: "kimi-key", starts: []string{"sk-kimi-"}, rest: word + `{32,}`},
	// betterleaks
	{kind: "labelbox-key", starts: []string{"lbx_", "rma_"}, rest: word + `{40,}`},
	// https://langfuse.com/docs/api-and-data-platform/features/public-api, mask-go
	{kind: "langfuse-secret-key", starts: []string{"sk-lf-"}, rest: uuid},
	// betterleaks, mask-go
	{kind: "langsmith-key", starts: []string{"lsv2_pt_", "lsv2_sk_"}, rest: an + `{32,}_` + an + `{10}`},
	// betterleaks
	{kind: "mem0-key", starts: []string{"m0-"}, rest: an + `{32,}`, weak: true},
	// betterleaks
	{kind: "llamacloud-key", starts: []string{"llx-"}, rest: an + `{40,}`},
	// https://docs.lovable.dev/api-reference/introduction.md
	{kind: "lovable-key", starts: []string{"lov_"}, rest: word + `{24,}`},
	// betterleaks
	{kind: "minimax-key", starts: []string{"sk-api-"}, rest: word + `{80,}`},
	// https://docs.modelsite.ai/en/docs/quickstart/api-key
	{kind: "modelsite-key", starts: []string{"sk-ms-"}, rest: word + `{20,}`},
	// betterleaks
	{kind: "nvidia-key", starts: []string{"nvapi-"}, rest: word + `{50,}`},
	// gitleaks, mask-go. DeepSeek, Stability AI, LiteLLM, Moonshot and Open
	// WebUI write their keys like the old ones of OpenAI.
	{kind: "openai-key", starts: []string{"sk-proj-", "sk-svcacct-", "sk-admin-"}, rest: word + `{40,}`},
	{kind: "openai-key", starts: []string{"sk-"}, rest: an + `{32,}`},
	{kind: "openai-key", starts: []string{"sk-"}, rest: an + `{20,31}`, weak: true},
	{kind: "openai-key", starts: []string{"sk-"}, rest: word + `{40,}`, weak: true},
	// betterleaks, mask-go
	{kind: "openrouter-key", starts: []string{"sk-or-v1-"}, rest: hex + `{40,}`},
	// gitleaks, mask-go
	{kind: "perplexity-key", starts: []string{"pplx-"}, rest: an + `{40,}`},
	// betterleaks, mask-go
	{kind: "pinecone-key", starts: []string{"pcsk_"}, rest: an + `{4,}_` + an + `{40,}`},
	// betterleaks, mask-go
	{kind: "replicate-token", starts: []string{"r8_"}, rest: an + `{30,}`},
	// betterleaks
	{kind: "retell-key", starts: []string{"key_"}, rest: hex + `{28}`, weak: true},
	// betterleaks
	{kind: "runpod-key", starts: []string{"rpa_"}, rest: an + `{40,}`},
	// betterleaks
	{kind: "tavily-key", starts: []string{"tvly-"}, rest: `(?:dev-|prod-)?` + word + `{30,}`},
	// https://docs.teroatlas.ai/authentication/api-keys/
	{kind: "teroai-key", starts: []string{"tero_"}, rest: hex + `{64}`},
	// betterleaks
	{kind: "together-key", starts: []string{"tgp_v1_"}, rest: word + `{40,}`},
	// https://tokenskiff.com/en/docs/quickstart
	{kind: "tokenskiff-key", starts: []string{"sk-gpushare-"}, rest: word + `{20,}`},
	// betterleaks
	{kind: "voyage-key", starts: []string{"pa-", "al-"}, rest: word + `{40,}`, weak: true},
	// https://docs.voiceflow.com/reference/authentication
	{kind: "voiceflow-key", starts: []string{"VF.DM.", "VF.WS."}, rest: `[A-Za-z0-9.]{20,}`},
	// betterleaks
	{kind: "wandb-key", starts: []string{"wandb_v1_"}, rest: word + `{60,}`},
	// betterleaks, mask-go
	{kind: "xai-key", starts: []string{"xai-"}, rest: word + `{60,}`},
}
