# GLASSHOUSE

**Android Reverse Engineering Suite** — форк [APK Decompiler Pro](https://github.com/ameermuawiya/apk-decompiler-pro)
(Ameer Muawiya, GPL-3.0). Полный ребрендинг + новый функционал: статический аудит
безопасности, декомпиляция по классу, поиск по всему dex, сравнение версий, локальный MCP-сервер.

> Исходный проект — GPL-3.0. Этот форк распространяется на тех же условиях: сохранены
> копирайты автора в заголовках файлов, добавленные файлы помечены
> `Based on APK Decompiler Pro, Copyright (C) 2026 Ameer Muawiya, GPL-3.0-or-later`.

---

## Что нового по сравнению с базой

| Возможность | Было | Стало |
|---|---|---|
| Аудит пакета | — | **INTEL**: манифест, разрешения, секреты в коде, трекеры, эндпоинты, подпись, риск-скор 0–100 и вердикт |
| Декомпиляция | весь пакет, минуты | **по одному классу за ~1 с** (`OnDemandDecompiler`), 4 движка на выбор |
| Навигация | список файлов | **поиск по классам/методам/полям/строкам** (regex), xrefs, граф вызовов |
| Сравнение версий | — | **APK diff**: сертификат, разрешения, компоненты, классы, изменённые записи |
| MCP для AI | у конкурентов `0.0.0.0` без пароля | **127.0.0.1 + bearer-токен + sandbox** |
| Отчёт | ZIP с исходниками | **Markdown + JSON**, шаринг, данные для MCP |
| Язык | 8 локалей | русский интерфейс по умолчанию, бренд GLASSHOUSE |

## Интерфейс

Пять вкладок вместо десяти — остальное живёт внутри «Ещё» и внутри инструментов.

```
Обзор       пакет, риск-скор, находки-счётчики, задачи, подпись, быстрые переходы
Отчёт       сводка → находки (раскрываются: где, что делать) → разрешения → сеть → SDK → секреты
Код         список классов с фильтрами, поиск; карточка класса: Java / Smali / Ссылки / Граф
Инструменты манифест, строки, файлы, .so, поиск по dex, патч smali, сборка, ключи, хеши, diff, MCP
Ещё         сравнение версий, подпись, native, история, лаборатория, тема, о программе
```

Принципы вёрстки (после отказа от «стеклянного» макета):

- тёмная тема по умолчанию следует системе (`Как в системе / Тёмная / Светлая`, выбор в «Ещё»);
- плоские поверхности, волосяные границы, один акцент; цвет только там, где он несёт смысл — уровни риска;
- плотные строки-списки вместо плиток, капсом-заголовки секций, моноширинные данные (dex, хеши, smali);
- никаких эмодзи, бликов, градиентных «блобов» и рекламных слоганов.

Дизайн-система: `ui/theme/Color.kt` (палитра + `GlassTokens`: риск, код, hairline),
`ui/theme/Theme.kt` (`GlasshouseTheme`, плотная типографика, моно-стиль),
`ui/components/GlassKit.kt` (`GlassCard`, `GlassRow`, `GlassSection`, `GlassChip`, `GlassTag`,
`GlassKV`, `GlassFindingCard`, `GlassCodeBlock`, `GlassProgress`, `GlassStatStrip`, `GlassEmpty`).

## Структура

```
app/src/main/kotlin/io/glasshouse/re/
├── intel/                 НОВОЕ  аудит безопасности
│   ├── IntelModels.kt            Severity, IntelFinding, IntelReport (риск-скор, вердикт)
│   ├── IntelDb.kt                база знаний: разрешения, ~50 SDK, 16 regex-секретов, хосты
│   ├── ApkIntelAnalyzer.kt       9-стадийный анализ: архив → манифест → dex → .so → правила
│   ├── ApkSignatureReader.kt     v1/v2/v3/v4, парсинг APK Signing Block, SHA-256 сертификата
│   └── IntelReportExporter.kt    Markdown для человека, JSON для машины
├── engines/
│   ├── SmaliEngine.kt            НОВОЕ  smali-листинг без baksmali, поиск, xrefs, call graph
│   └── OnDemandDecompiler.kt     НОВОЕ  вырезает 1 класс в отдельный dex и декомпилирует
├── lab/ApkDiffer.kt       НОВОЕ  бинарный diff двух сборок
├── mcp/GlasshouseMcpServer.kt    НОВОЕ  MCP JSON-RPC, 10 инструментов, 127.0.0.1 + токен
├── workspace/Workspace.kt        НОВОЕ  единое состояние: пакет, dex, отчёт, классы
├── ui/theme/                     палитра, токены, GlasshouseTheme
├── ui/components/GlassKit.kt     НОВОЕ  дизайн-система (карточки, строки, теги, код)
├── ui/brand/GlasshouseMark.kt    монохромный знак-призма
└── ui/screens/
    ├── GlasshouseApp.kt          хост: 5 вкладок, маршруты, тема, загрузка пакета
    ├── overview/OverviewScreen.kt    обзор пакета
    ├── intel/IntelScreen.kt          отчёт безопасности
    ├── studio/ClassBrowserScreen.kt  браузер классов + Java/Smali/Xrefs/Граф
    ├── studio/SearchScreen.kt        поиск по всему пакету
    ├── tools/ToolsScreen.kt          список инструментов + 9 панелей (манифест, строки,
    │                                 файлы, native, сборка, ключи, патч, подпись, история, настройки)
    ├── tools/HashScreen.kt           SHA-256 / SHA-1 / MD5 для текста и файла
    └── lab/{DiffScreen,McpScreen}.kt сравнение версий, панель MCP
```

Удалено при переделке UI: `ui/screens/home/{LandingScreen,HomeScreen}`, `ui/screens/settings/SettingsScreen`,
`ui/screens/history/{HistoryScreen,HistoryViewModel}`, `ui/brand/GlassSurface.kt` (AuroraBackdrop),
`ui/theme/{Type,Shapes}.kt` (типографика и формы переехали в `Theme.kt`).
`JadecTheme` оставлен как `@Deprecated`-алиас — старые экраны (DecompilerActivity,
навигатор, просмотрщики) ещё вызывают это имя.

## Сборка и CI

[![build](https://github.com/USERNAME/glasshouse/actions/workflows/build.yml/badge.svg)](https://github.com/USERNAME/glasshouse/actions/workflows/build.yml)

`./gradlew :app:assembleDebug`. GitHub Actions собирает APK на каждый push в `main`
и выкладывает артефактом. Подробности и подпись релиза — `docs/BUILD.md`.

## Сборка

```bash
# нужен Android SDK 37 и JDK 21
./gradlew :app:assembleDebug      # APK для теста
./gradlew :app:assembleRelease    # релиз (в базе подписан debug-ключом — заменить!)
```

Целевые параметры: `minSdk 26`, `compileSdk 37`, Kotlin + Compose (Material3 Expressive), Java 21.
Движки: jadx 1.5.6, CFR 0.152, Procyon 0.5.30, Fernflower 2.5.0 — всё в `app/libs`.

## Как это работает

### INTEL (9 стадий)

1. **Архив** — записи, dex-файлы, `.so` по ABI, наличие v1/v2/v3.
2. **Манифест** — через ARSCLib: пакет, версии, SDK, `debuggable`, `allowBackup`, компоненты,
   разрешения; метка приложения резолвится из `resources.arsc`.
3. **DEX** — извлечение строк, дедупликация, оценка числа классов.
4. **Native** — те же строки для `.so` (маркеры `su`, `ptrace`, `frida`…).
5. **Секреты** — 16 шаблонов (Google/AWS/GitHub/Slack/Stripe/Telegram/JWT/приватные ключи…),
   значения маскируются.
6. **Эндпоинты** — URL и «голые» хосты, флаги `cleartext`, трекеры, подозрительные домены.
7. **SDK** — ~50 фингерпринтов (Firebase, Meta, Adjust, AppsFlyer, AdMob, HMS, Tink, PairIP,
   RN/Flutter/Unity/Xamarin, OkHttp/Retrofit/Ktor, Hilt/Koin…).
8. **Подпись** — свой парсер APK Signing Block: v1/v2/v3/v4, subject, SHA-256, срок, debug-ключ.
9. **Правила** — ~30 эвристик → находки с доказательствами и рекомендациями → риск-скор.

Риск-скор: старт 100, минус 18/9/4/1 за CRITICAL/HIGH/MEDIUM/LOW, минус за опасные
разрешения и открытые не-activity компоненты, минус 15 за debug-ключ.
Вердикты: `ОТНОСИТЕЛЬНО ЧИСТО` ≥ 85 · `ЕСТЬ ЗАМЕЧАНИЯ` ≥ 65 · `ПОВЫШЕННЫЙ РИСК` ≥ 40 · иначе `ВЫСОКИЙ РИСК`.

### Studio (по одному классу вместо всего пакета)

`OnDemandDecompiler` находит `ClassDef` в dex, собирает из него отдельный `classes.dex`
через `DexPool.writeTo`, отдаёт выбранному движку (для CFR/Procyon/Fernflower — оборачивает в jar)
и возвращает Java-исходник. Параллельно `SmaliEngine` рендерит smali, xrefs и граф вызовов
(глубина настраивается, внешние библиотеки помечены).

### MCP (для AI-агентов)

10 инструментов: `list_workspace`, `read_file`, `write_file`, `list_classes`, `search_dex`,
`decompile_class`, `smali_class`, `call_graph`, `xrefs`, `intel_report`.

Защита — осознанно жёстче, чем у публичных реализаций:

* bind **только** `127.0.0.1` (в LAN не виден);
* bearer-токен генерируется на сессию (`SecureRandom`, 24 байта) и показывается в UI;
* проверка `Origin` (блокирует CSWSH из браузера);
* все пути канонизируются и обязаны лежать внутри `workspace/`;
* запись ≤ 256 КБ на файл, тело запроса ≤ 2 МБ.

```json
{
  "mcpServers": {
    "glasshouse": {
      "url": "http://127.0.0.1:8765/mcp",
      "headers": { "Authorization": "Bearer <токен из приложения>" }
    }
  }
}
```

С ПК: `adb forward tcp:8765 tcp:8765`.

## Проверка

Ядро компилировалось и запускалось на реальном APK (F-Droid Calculator): корректно определены
пакет, метка, SDK, 6 эндпоинтов, 3 SDK, подпись `CN=FDroid` (SHA-256 сверен с `openssl`),
поиск/смали/xrefs/граф/diff работают. Подробности — `docs/proof/README.md`,
сырой отчёт — `docs/proof/intel-report-calculator.json`.

UI-слой собран компилятором Kotlin 2.1 с настоящими Compose-артефактами
(ui/foundation/runtime 1.12.1, material3 1.5.0-alpha29, material-icons-core) на заглушках
инженерных модулей — 338 классов без ошибок. Проверялись: `GlasshouseTheme`, `GlassKit`,
обзор, отчёт, браузер классов, просмотр класса, поиск, все девять панелей инструментов,
хеши, diff, MCP и хост с пятью вкладками.

Что **не** проверено:

- полная Gradle-сборка `./gradlew assembleDebug` — в песочнице нет Android SDK и сети для
  resolution зависимостей; первый прогон может потребовать правок в `MainActivity.kt`
  (оставлены `UpdateManager`, `DecompilerActivity`, `DecompilerActionReceiver`);
- запуск на устройстве: вёрстка (плотность, отступы, поведение нижней панели) проверялась
  только в HTML-прототипе `docs/glasshouse-ui-prototype.html`, не в Compose-рендере;
- отдельные вызовы ядра из новых панелей: `ApkModule.stringPool` для строк, `serializeToXml()`
  для манифеста, `hardeningOf()` для ELF-заголовков — API скомпилированы против настоящей
  ARSCLib, но на реальном пакете панели ещё не прогонялись;
- `BuildPane` — каркас: шаги apktool → zipalign → apksigner только пишут журнал, реальная
  сборка на устройстве не подключена;
- `SearchScreen` из «Ещё» открывает классы только после подключения навигации к detail-экрану.

## Лицензия и этика## Лицензия и этика

GPL-3.0-or-later. Инструмент для анализа **своих** приложений, аудита и исследований.
Статический анализ: пакет не устанавливается и не запускается. Не используйте для
распространения чужого кода и обхода защиты.
