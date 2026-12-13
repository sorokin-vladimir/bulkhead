# secret-guard

[English version](README.md)

Не даёт значениям секретов попасть в контекст AI-агентов. В первую очередь для Claude Code и Codex.

## Как работает

В одном конфиге перечислены защищённые файлы (`.env`, ключи, credentials). По нему secret-guard настраивает три слоя:

1. **Встроенный запрет чтения хоста.** В Claude Code это правила `permissions.deny` для `Read` и `Edit`, в Codex — permission profile с путями `deny`. Они останавливают файловые инструменты агента и простые команды чтения (`cat`, `head`, `grep`, `cp`).
2. **Хуки** проверяют каждую команду до запуска. Они разбирают её как shell-скрипт и отклоняют то, что покажет секрет: защищённый путь в любом месте команды, в том числе внутри `bash -c`, `eval`, `xargs` и `python -c`; дампы окружения (`env`, `printenv`); менеджеры секретов (`op read`, `security find-generic-password -w`).
3. **Маскирование вывода.** Если в выводе любого инструмента есть значение из защищённого файла или значение переменной окружения с именем, похожим на секрет (`GITHUB_TOKEN`, `DB_PASSWORD`), агент вместо него видит `[REDACTED:KEY_NAME]`.

Какие ключи есть, агент узнать может: `secret-guard keys .env` выводит имена без значений. Программы, которые сами читают секреты, работают как раньше: `npm test` может загрузить `.env`, а агент значений не увидит.

## Установка

Три шага: поставить бинарь (ниже), [настроить каждый проект](#настройка-проекта) и, по желанию, добавить [скилл для агента](#скилл-для-агента).

**Homebrew** (macOS, Linux). Из стороннего tap Homebrew ставит только после того, как ты ему доверишься:

```sh
brew tap sorokin-vladimir/tap
brew trust sorokin-vladimir/tap
brew install sorokin-vladimir/tap/secret-guard
```

**Готовые бинари** для macOS, Linux и Windows лежат на [странице релизов](https://github.com/sorokin-vladimir/secret-guard/releases). **Из исходников** (Go 1.27):

```sh
go install github.com/sorokin-vladimir/secret-guard/cmd/secret-guard@latest
```

Хуки вызывают `secret-guard` из `PATH`. Если бинаря нет, они отклоняют каждую команду, а не пропускают её.

### Скилл для агента

Скилл объясняет агенту, почему чтение отклоняется и как работать без значений. Он поставляется плагином в маркетплейсе [sorokin-skills](https://github.com/sorokin-vladimir/skills/blob/main/README.ru.md), рядом с другими скиллами того же автора.

**Claude Code**

```
/plugin marketplace add sorokin-vladimir/skills
/plugin install secret-guard@sorokin-skills
```

Затем включи автообновление: в `/plugin` открой вкладку **Marketplaces**, выбери `sorokin-skills` и включи его там. Для сторонних маркетплейсов Claude Code оставляет его выключенным.

**Codex**

```sh
codex plugin marketplace add sorokin-vladimir/skills
codex plugin add secret-guard@sorokin-skills
```

Codex подхватит плагин в новой сессии.

**Другие агенты**

```sh
npx skills add sorokin-vladimir/secret-guard
```

### Проверка загрузки

Каждый релиз подписывает `checksums.txt` через [cosign](https://docs.sigstore.dev/) средствами GitHub, без ключей, которые надо хранить. Скачай `checksums.txt` и `checksums.txt.sigstore.json` рядом с архивом:

```sh
cosign verify-blob --bundle checksums.txt.sigstore.json \
  --certificate-identity-regexp '^https://github.com/sorokin-vladimir/secret-guard/\.github/workflows/release\.yml@refs/tags/v' \
  --certificate-oidc-issuer https://token.actions.githubusercontent.com \
  checksums.txt
sha256sum --ignore-missing -c checksums.txt   # macOS: shasum -a 256 --ignore-missing -c checksums.txt
```

Первая команда показывает, что `checksums.txt` собран release workflow этого репозитория, вторая — что твой файл ему соответствует. У каждого архива есть ещё и build provenance attestation, которую [GitHub CLI](https://cli.github.com/) проверяет сам:

```sh
gh attestation verify <file> --repo sorokin-vladimir/secret-guard \
  --signer-workflow sorokin-vladimir/secret-guard/.github/workflows/release.yml
```

## Настройка проекта

Запусти в корне проекта, по разу для каждого хоста:

```sh
secret-guard install --host claude
secret-guard install --host codex
```

Команда пишет `.claude/settings.json` либо `.codex/config.toml` и `.codex/hooks.json` и сохраняет твои собственные записи в них. Закоммить эти файлы: тогда защиту получит вся команда и каждый worktree. `--dry-run` показывает, что будет записано.

От тебя Codex ждёт двух шагов:

- **Доверься проекту.** Пока проект не доверенный, Codex игнорирует его `.codex/config.toml` и хуки.
- **Одобри хуки.** Открой `/hooks` в Codex и отметь хуки secret-guard как доверенные. После каждого изменения хука Codex спросит снова.

Если Codex у тебя работает с полным доступом (без sandbox), `install` твой режим не трогает и пишет только хуки.

Потом проверь результат:

```sh
secret-guard doctor
```

## Уровни

| | По умолчанию | `--strict` |
|---|---|---|
| Claude Code | запреты чтения, хуки, маскирование | плюс sandbox |
| Codex | запреты чтения, если sandbox у тебя уже включён; хуки, маскирование | профиль с sandbox всегда |
| Привычная работа | не меняется | сеть спрашивает про домены; `gh`, `docker`, `ssh`, `open` в sandbox не работают |

Уровень по умолчанию добавляет защиту и не меняет того, как работает агент. `--strict` добавляет запрет на уровне операционной системы: ни один процесс, запущенный агентом, не прочитает защищённый файл, как бы ни выглядела команда. Выбирай его, если это важнее `gh` и `docker`.

## Что отклоняется

- чтение защищённого файла инструментами агента или любой командой: `cat .env`, `grep KEY .env`, `bash -c "cat .env"`, `python3 -c "open('.env')"`, `cat $(echo .env)`, symlink на него;
- копирование в другое место: `cp .env /tmp/x`, перенаправления;
- вывод окружения: `env`, `printenv`, `export -p`, `set`, `echo $GITHUB_TOKEN`;
- менеджеры секретов: `op read`, `vault read`, `kubectl get secret`, `security find-generic-password -w`;
- изменение самой защиты инструментами агента или командой (`sed -i`, `>`, `tee`, `cp`, `mv`, `rm`): `.sorokin-skills.toml`, `~/.config/sorokin-skills/`, `.claude/settings.json`, `.claude/settings.local.json`, `~/.claude/settings.json`, `.codex/`, `.git/hooks/`. Читать эти файлы агент может. Убрать их из списка не может никакой конфиг.

В отказе агент видит, какое правило сработало, и подсказку про `secret-guard keys`.

## doctor

`secret-guard doctor` проверяет, что защита на месте, и при провале возвращает код 1:

- настройки хоста содержат текущие правила и хуки;
- уровень, доверие к проекту в Codex и полный доступ, и что каждое из них значит;
- настройки закоммичены;
- файлы, похожие на секреты, которые не покрыты правилом;
- имена переменных окружения, похожих на секреты (`*TOKEN*`, `*API_KEY*`), без значений.

В Codex он ещё пытается прочитать каждый защищённый файл через `codex sandbox`. Одобрены ли хуки в Codex, он не видит: это проверяется в `/hooks`.

## Конфиг

Встроенный список покрывает dotenv-файлы (`.env`, `.env.local`, `.env.production` и подобные), ключи (`*.pem`, `*.key`, `id_rsa`, `id_ed25519`), `.netrc`, `.git-credentials`, `secrets/**` и credentials в домашней папке (`~/.aws/credentials`, `~/.kube/config`, `~/.npmrc`, `~/.config/gh/hosts.yml`). Шаблоны остаются читаемыми: `.env.example`, `.env.sample`, `*.pub`.

Свои правила добавляются в `.sorokin-skills.toml` в проекте или в `~/.config/sorokin-skills/config.toml` для всех проектов:

```toml
[secret_guard]
protect = ["config/master.key", "deploy/*.json"]
allow = ["deploy/schema.json"]
# use_defaults = false   # без встроенного списка
```

Оба файла складываются. `secret-guard check <path>` говорит, защищён ли путь и каким правилом. После правки конфига запусти `install` ещё раз.

Ни один хост не умеет запрещать «глоб минус исключение». Если твой глоб в `protect` задевает разрешённый файл, `install` записывает защищённые им сейчас файлы по одному, а `doctor` подскажет, когда для новых файлов нужен повторный `install`. Правила для домашней папки в закоммиченный конфиг Codex не попадают: в них оказалось бы имя пользователя.

## В VS Code

Расширение Claude Code читает тот же `.claude/settings.json`, что и CLI, поэтому правила, хуки и скилл работают и там. Отличий два:

- **Встроенный терминал.** Расширение умеет читать, что ты там запускал, и этот текст не фильтруют ни правила чтения, ни хуки. Поэтому `install` ставит инструмент чтения терминала на вопрос: ты увидишь текст до того, как его получит Claude. `cat .env` запускай во внешнем терминале, а не в том, который VS Code показывает Claude.
- **Выделенный текст.** Расширение отправляет Claude текст, выделенный в редакторе. Держи файлы с секретами закрытыми или выключи настройку расширения Attach Selection.

Расширение несёт свой Claude Code, часто старше твоего CLI. Хуки отказывают при сбое в любой версии, так что без `secret-guard` команды блокируются, а не проходят.

Агенты, которые не читают настройки Claude Code или Codex, например Copilot agent mode или Cline, защиты от secret-guard не получают.

## Ограничения

- **Защиты от враждебного агента нет.** На уровне по умолчанию агент, который задался целью, может преобразовать значение перед выводом (base64, по символу) и обойти маскирование. Против этого — `--strict`, отдельный пользователь или контейнер.
- **Запись ловится по команде, а не по файлу.** На уровне по умолчанию хук знает обычные способы записать файл. Программа, которая пишет сама, например скрипт, который агент сначала сохранил, или `git clean`, его обходит.
- **Экспортированные переменные — не файлы.** Агент, запущенный из твоего shell, их наследует. Маскирование прячет значения переменных с секретными именами, где бы они ни встретились, в том числе в `~/.zshenv`. Но секрет под другим именем или программа, которая пользуется переменной от имени агента, его обходят. См. ниже.
- **Windows** вживую ещё не проверялся. Sandbox у Claude Code там нет, работают хуки и маскирование.

## Секреты в окружении агента

secret-guard защищает файлы. С экспортированной переменной иначе: её наследует каждый процесс, запущенный из твоего shell, включая агента, и `env` её покажет. `export GITHUB_TOKEN=...` в `~/.zshenv` или `~/.zshrc` может прочитать любой агент, запущенный из этого shell.

Такие секреты лучше хранить в Keychain macOS и отдавать только той программе, которой они нужны.

**1. Положи секрет в Keychain.** Команда сама спросит значение, так что оно не попадёт в историю shell:

```sh
security add-generic-password -s wtf-github -a "$USER" -w
```

`-s` — имя, по которому секрет потом ищется. Чтобы заменить существующее значение, добавь `-U`.

**2. Подставляй его при запуске, только для этой программы.** Функция-обёртка в `~/.zshrc`:

```sh
wtf() {
  WTF_GITHUB_TOKEN="$(security find-generic-password -s wtf-github -w)" \
  wtfutil "$@"
}
```

Переменная существует только в процессе `wtfutil`. Ни твой shell, ни Claude Code, ни Codex, ни запускаемые ими команды её не видят.

**3. Удали старый `export`** из `~/.zshenv`, `~/.zshrc` или откуда он был, и открой новый терминал.

Проверить, что переменной больше нет: `env | grep -c WTF_GITHUB_TOKEN` выводит `0`.

Если программе нужно несколько секретов, они идут в ту же обёртку, по строке `NAME="$(security find-generic-password -s ... -w)"` на каждый.

## Лицензия

[MIT](LICENSE)
