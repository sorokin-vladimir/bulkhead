# Установка

[Вся документация](README.md) · [English version](../install.md)

**Homebrew** (macOS, Linux). Из стороннего tap Homebrew ставит только после того, как ты ему доверишься:

```sh
brew tap sorokin-vladimir/tap
brew trust sorokin-vladimir/tap
brew install sorokin-vladimir/tap/cippus
```

**Готовые бинари** для macOS, Linux и Windows лежат на [странице релизов](https://github.com/sorokin-vladimir/cippus/releases). **Из исходников** (Go 1.27):

```sh
go install github.com/sorokin-vladimir/cippus/cmd/cippus@latest
```

Хуки вызывают `cippus` из `PATH`. Если бинаря нет, они отклоняют каждую команду, а не пропускают её.

## Скилл для агента

С cippus идут два скилла. `secrets` объясняет агенту, почему чтение отклоняется и как работать без значений. `commands` говорит, что делать с запрещённой командой и как записать правило, когда ты об этом просишь. Они поставляются одним плагином в маркетплейсе [sorokin-skills](https://github.com/sorokin-vladimir/skills/blob/main/README.ru.md), рядом с другими скиллами того же автора.

**Claude Code**

```
/plugin marketplace add sorokin-vladimir/skills
/plugin install cippus@sorokin-skills
```

Затем включи автообновление: в `/plugin` открой вкладку **Marketplaces**, выбери `sorokin-skills` и включи его там. Для сторонних маркетплейсов Claude Code оставляет его выключенным.

**Codex**

```sh
codex plugin marketplace add sorokin-vladimir/skills
codex plugin add cippus@sorokin-skills
```

Codex подхватит плагин в новой сессии.

**Другие агенты**

```sh
npx skills add sorokin-vladimir/cippus
```

## Проверка загрузки

Каждый релиз подписывает `checksums.txt` через [cosign](https://docs.sigstore.dev/) средствами GitHub, без ключей, которые надо хранить. Скачай `checksums.txt` и `checksums.txt.sigstore.json` рядом с архивом:

```sh
cosign verify-blob --bundle checksums.txt.sigstore.json \
  --certificate-identity-regexp '^https://github.com/sorokin-vladimir/cippus/\.github/workflows/release\.yml@refs/tags/v' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  checksums.txt
sha256sum --ignore-missing -c checksums.txt   # macOS: shasum -a 256 --ignore-missing -c checksums.txt
```

Первая команда показывает, что `checksums.txt` собран release workflow этого репозитория, вторая — что твой файл ему соответствует. У каждого архива есть ещё и build provenance attestation, которую [GitHub CLI](https://cli.github.com/) проверяет сам:

```sh
gh attestation verify <file> --repo sorokin-vladimir/cippus \
  --signer-workflow sorokin-vladimir/cippus/.github/workflows/release.yml
```

Релизы до 0.6.3 включительно вышли под именем bulkhead и подписаны им: для них замени `cippus` на `bulkhead` в identity и workflow.
