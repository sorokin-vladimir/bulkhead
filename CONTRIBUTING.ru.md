# Участие в разработке

[English version](CONTRIBUTING.md)

## Подготовка

[mise](https://mise.jdx.dev) закрепляет все инструменты репо: Go, линтеры, GoReleaser и git-cliff.

```sh
mise install
mise run hooks     # git-хуки, один раз на клон
```

На macOS хук `pre-push` прогоняет тесты на последнем коммите того, что ты пушишь, а не на файлах с диска, примерно за десять секунд, и останавливает push, если они падают. В CI macOS нет, так что там они идут только здесь.

## Проверки

```sh
mise run check     # всё, что ниже, как в CI
```

| Задача | Что проверяет |
|---|---|
| `vet`, `lint`, `test` | `go vet`, golangci-lint, тесты |
| `perf` | хук, который запускается на каждый вызов инструмента, укладывается в пороги времени (`cmd/bulkhead/perf_test.go`) |
| `test-windows-build` | тесты компилируются под Windows |
| `actions` | workflows GitHub Actions (jactionlint) |
| `secrets` | секреты в истории git (betterleaks) |
| `typos` | опечатки в коде и документации |
| `shellcheck` | скрипты в `scripts/` |
| `release-config` | `.goreleaser.yaml` |

CI гоняет тесты на Linux и Windows. macOS туда не входит, потому что её раннеров у GitHub не хватает и он бросает задачи, которые ждут слишком долго. `perf` тоже не входит: пороги подобраны под одну машину, а раннеры слишком разные.

## Релиз

Нужны ключ подписи (коммит и тег релиза подписываются) и секрет `HOMEBREW_TAP_TOKEN` в репозитории: токен с правом записи contents в `sorokin-vladimir/homebrew-tap`.

```sh
mise run release-notes            # что войдёт в следующий релиз
mise run release minor            # или major, patch, или явная 1.2.3
git push origin main --follow-tags
```

`feat` требует minor, только `fix` — patch, breaking change — major (minor, пока версия 0.x). Задача запускает `scripts/release.sh`, который:

1. Проверяет, что ты на `main`, дерево чистое и совпадает с `origin`, и запускает тесты. Работает только на macOS: workflow релиза там не тестирует.
2. Считает версию от последнего стабильного тега и типа повышения, показывает заметки к релизу и спрашивает подтверждение.
3. Пишет версию в оба манифеста плагина и генерирует `CHANGELOG.md`.
4. Делает подписанный коммит `chore: Release vX.Y.Z` и подписанный аннотированный тег `vX.Y.Z`.

Сам не пушит: посмотри коммит и тег, потом отправь их командой выше.

Тег запускает workflow `release`:

1. CI. macOS в нём нет: эти тесты прогнал `scripts/release.sh` до тега, и ещё раз их прогоняет хук `pre-push`.
2. `scripts/check-version.sh`: в манифестах плагина версия тега. Claude Code предлагает обновить плагин, только когда эта версия меняется.
3. GoReleaser собирает darwin, linux и windows на amd64 и arm64 и публикует GitHub-релиз с заметками от git-cliff, подписанным через cosign `checksums.txt` и SBOM для каждого архива.
4. Build provenance attestation для каждого файла из `checksums.txt`.
5. `scripts/update-formula.sh` пушит формулу в `sorokin-vladimir/homebrew-tap`. Теги с суффиксом (`v1.2.0-rc.1`) становятся prerelease на GitHub, и Homebrew их пропускает.

Следить за ним: `gh run watch`.

### Если релиз упал

- **До того, как появился GitHub-релиз** (CI, проверка версии, GoReleaser на старте): ничего не опубликовано. Исправь на `main` и передвинь тег на исправление:

  ```sh
  git tag -d vX.Y.Z && git push origin :refs/tags/vX.Y.Z
  git tag -s vX.Y.Z -m 'Release vX.Y.Z' && git push origin vX.Y.Z
  ```

- **После** (attestation, Homebrew): тег не трогай, файлы уже могли скачать. Перезапусти упавший job: `gh run rerun <run-id> --failed`. `update-formula.sh` пушит, только если формула изменилась, так что перезапуск безопасен. Если для исправления нужен новый код, выпусти patch-версию.

### Порядок вместе с sorokin-skills

Маркетплейс `sorokin-skills` берёт этот плагин из ветки по умолчанию этого репо, без своей версии. Сначала релиз здесь. Потом, если есть изменения маркетплейса или README в `sorokin-skills`, пушь их: ссылки и команды там должны вести на существующий релиз.
