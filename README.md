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
Код         список классов с фильтрами, поиск; карточка класса: Java / Smali / Дизасм / Ссылки / Граф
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
├── studio/                НОВОЕ  дизассемблер-ядро (как IDA, но без нативного движка)
│   ├── DisasmEngine.kt           листинг с адресами, базовые блоки, регистры, pseudo-C, xrefs
│   └── DexRegistry.kt            индекс ClassDef/Method по dex-файлам пакета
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
    ├── studio/ClassBrowserScreen.kt  браузер классов + Java/Smali/Дизасм/Xrefs/Граф
    ├── ida/IdaStudioScreen.kt        студия: листинг, переходы, переименования, комментарии,
    │                                 переменные/строки/вызовы, pseudo-C, дамп байтов
    ├── ida/CfgView.kt                граф базовых блоков на Canvas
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

[![build](https://github.com/syslikoffnet/glasshouse/actions/workflows/build.yml/badge.svg)](https://github.com/syslikoffnet/glasshouse/actions/workflows/build.yml)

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

### Студия (дизассемблер, как IDA — только для dex и на телефоне)

Вкладка «Дизасм» в карточке класса. Всё считается на месте, никакой сети и никаких нативных движков:

| Панель | Что показывает |
|---|---|
| Листинг | инструкции dex с реальными байтовыми смещениями (`0x000A`), цвет по типу: вызов, возврат, ветвление, строка |
| переходы | `if-*`, `goto`, `switch` — таргет кликабелен и подсвечен как метка; поле «перейти к адресу» принимает `0x...` |
| ссылки | операнды-классы, методы и поля кликабельны: открывают класс, метод или строят xrefs |
| Граф | базовые блоки на Canvas: раскладка по глубине от входа, рёбра со стрелками, вход и выход разными цветами |
| Переменные | регистры с доказанным типом, константами, первой записью и числом чтений; параметры распознаются по `registerCount` |
| Строки / Вызовы | строковые литералы метода и список вызовов — сразу видно, что метод тянет за собой |
| Ссылки (xrefs) | проход по всем dex пакета: кто и с какого адреса ссылается на метод или на весь класс |
| Код | pseudo-C: метки `L_xxxx`, `if`/`goto`/`switch`, вызовы по именам |
| Дамп | байты инструкций по смещениям, переименование метода |

Плюс: переименование методов (подставляется во всех панелях), комментарии к адресам по долгому нажатию,
копирование листинга и pseudo-C в буфер, переход на патч smali из студии.

Замер на реальном dex (9373 класса, debug-сборка самого GLASSHOUSE): загрузка dex 116 мс,
xrefs по всему пакету 250–370 мс, разбор класса — единицы миллисекунд.

### MCP (для AI-агентов)

10 инструментов: `list_workspace`, `read_file`, `write_file`, `list_classes`, `search_dex`,
`decompile_class`, `smali_class`, `call_graph`, `xrefs`, `intel_report`,
`list_methods` и `disasm_method` (листинг с адресами, блоки и pseudo-C — то же, что в студии).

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

Сборка идёт в GitHub Actions (`.github/workflows/build.yml`), прогон на каждый push в `main`.
Последний зелёный прогон — [`48271542901`](https://github.com/syslikoffnet/glasshouse/actions/runs/48271542901):

| Шаг | Результат |
|---|---|
| `assembleDebug` | **зелёный**, `app-debug.apk` 27 МБ |
| `assembleRelease` (R8 + shrinkResources) | **зелёный**, `app-release.apk` **8.7 МБ** |
| Проверка содержимого APK | dex ×3, native для arm64-v8a / armeabi-v7a / x86 / x86_64, 419 файлов |
| Наличие наших модулей в dex | `OverviewScreenKt`, `GlasshouseAppKt`, `ApkIntelAnalyzer`, `GlasshouseMcpServer`, `ThemeKt`, `SmaliEngine`, `DisasmEngine`, `IdaStudioScreenKt`, `CfgViewKt` — на месте |
| Дизассемблер на собственном APK | в dex приложения найден класс `DexRegistry`; `allClasses()` разобран в 43 инструкции / 6 блоков, pseudo-C и 18 переменных строятся |

Ядро проверено прогоном на реальном APK (F-Droid Calculator): пакет, метка, SDK, 6 эндпоинтов,
3 SDK, подпись `CN=FDroid` (SHA-256 сверен с `openssl`), поиск/smali/xrefs/граф/diff работают.
Подробности — `docs/proof/README.md`, сырой отчёт — `docs/proof/intel-report-calculator.json`.

Что по-прежнему **не** проверено:

- **запуск на устройстве/эмуляторе**: APK собирается и содержит код, но UI в рантайме не открывался
  (включая вкладку «Дизасм» — движок проверен отдельным прогоном на dex, самой вёрстки на экране не видели)
  (у эмулятора нет root-доступа к файлам для этого пайплайна); первый ручной запуск может выявить
  мелочи вроде порядка инсетов или поведения нижней панели;
- отдельные вызовы ядра из новых панелей (`stringPool` для строк, `serializeToXml()` для манифеста,
  `hardeningOf()` для ELF) компилируются против настоящей ARSCLib, но на реальном пакете не прогонялись;
- `BuildPane` — каркас: шаги apktool → zipalign → apksigner пишут журнал, реальная сборка не подключена;
- release подписан debug-ключом — для раздачи нужен свой (см. `docs/BUILD.md`).

## Лицензия и этика

GPL-3.0-or-later. Инструмент для анализа **своих** приложений, аудита и исследований.
Статический анализ: пакет не устанавливается и не запускается. Не используйте для
распространения чужого кода и обхода защиты.
