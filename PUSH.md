# Как запушить GLASSHOUSE

Репозиторий уже инициализирован: ветка `main`, два коммита, 122 отслеживаемых файла.
Каталог: `/home/user/work/glasshouse` (плюс архив `glasshouse-repo.tar.gz` в корне workspace).

## Вариант А — вы создаёте репозиторий (без токенов в чате)

1. GitHub → **New repository** → имя `glasshouse`, **без** README/лицензии/`.gitignore`.
2. Если репозиторий пустой, из каталога с кодом:

```bash
git remote add origin https://github.com/<ваш-логин>/glasshouse.git
git push -u origin main
```

3. GitHub → **Settings → Actions → General → Workflow permissions**:
   включить **Read and write** (нужно для артефактов и релизов).

## Вариант Б — URL с токеном (если пушим из песочницы/скрипта)

Personal Access Token: **Settings → Developer settings → Tokens (classic)**,
права `repo` + `workflow` (иначе GitHub отклонит push с `.github/workflows/`).

```bash
git remote add origin "https://<логин>:<TOKEN>@github.com/<логин>/glasshouse.git"
git push -u origin main
git remote set-url origin "https://github.com/<логин>/glasshouse.git"   # сразу же убрать токен
```

Токен не хранится в файлах репозитория и не попадает в коммиты — только в `.git/config`
(он исключён из снапшота workspace).

## После первого push

- вкладка **Actions** → workflow **build** → `assembleDebug` (обязательный шаг),
  затем `assembleRelease` с R8;
- внизу прогона — артефакт **glasshouse-apk** (14 дней) и таблица размеров в Summary;
- если сборка красная — скачайте артефакт **build-logs** (reports + logs) и пришлите мне,
  починю по реальным ошибкам, а не по догадкам.

## Что заменить перед публикацией

| Что | Где | На что |
|---|---|---|
| `USERNAME` в бейдже README | `README.md`, раздел «Сборка и CI» | ваш логин |
| подпись release | `keystore.properties` → `docs/BUILD.md` | собственный ключ |
| `versionName`/`versionCode` | `app/build.gradle.kts` | 1.0 / дальше по тегам |
| ссылка на оригинал | `README.md`, шапка | актуальный URL APK Decompiler Pro |
