# Jex как библиотека (`jex::api`)

Крейт `jex` — это и бинарь `jex`, и библиотека. Встраиваемая поверхность —
модуль `jex::api`: список сертификатов на Рутокенах (PC/SC) и в контейнерах на
диске, подпись CAdES-BES/T, проверка и разбор подписи. Всё синхронно, ничего
не печатает в stdout и ничего не спрашивает у пользователя: PIN передаётся
параметром, его спрашивает хост в своём диалоге.

Остальные модули (`jex::cades`, `jex::rutoken`, …) публичны только затем, чтобы
бинарь был тонкой обёрткой над библиотекой; они скрыты из документации и могут
меняться в любом выпуске. Стабильным считается только `jex::api` (и
`jex::diag`).

## Подключение

```toml
[dependencies]
jex = { git = "https://github.com/jex-crypto/jex", rev = "<commit>", default-features = false }
```

`default-features = false` обязательно: фичи по умолчанию — это бинарь.

| Фича | По умолчанию | Что включает |
|------|:---:|------|
| `cli` | да | бинарь `jex`: `clap`, TUI (`ratatui`), HTTP-демон и Native Messaging host (`tiny_http`) |
| `nmcades-ui` | да | диалог PIN / доверия сайту у browser host (`eframe`); включает `cli` |

Без фич собирается только библиотека: криптография, PC/SC (`pcsc`), HTTP-клиент
для TSA/AIA/OCSP (`ureq`). Проверка: `cargo build --lib --no-default-features`.
Безголовый бинарь — `cargo build --no-default-features --features cli`.

Время выполнения: нужен PC/SC (macOS — системный фреймворк, Linux — `pcscd` и
`libpcsclite.so.1`, Windows — WinSCard). Без PC/SC работают контейнеры на диске,
проверка и разбор.

## API

Все функции возвращают `jex::api::Result<T> = Result<T, jex::api::Error>`.

```rust
pub fn list_certificates(sources: &Sources, token_pin: Option<&str>) -> Result<CertList>;
pub fn sign(cert_id: &str, pin: &str, data: &[u8], opts: &SignOptions) -> Result<Vec<u8>>; // DER CMS
pub fn verify(signature: &[u8], data: Option<&[u8]>, opts: &VerifyOptions) -> Result<VerifyReport>;
pub fn inspect(signature: &[u8]) -> Result<SignatureInfo>;
pub fn certificate_info(der: &[u8]) -> Result<CertInfo>;
```

### Источники и список сертификатов

```rust
pub struct Sources {
    pub tokens: bool,                 // опросить все считыватели PC/SC (по умолчанию true)
    pub container_dirs: Vec<PathBuf>, // каталоги контейнеров (шесть файлов *.key)
    pub container_roots: Vec<PathBuf>,// каталоги, в которых искать каталоги контейнеров
    pub max_depth: usize,             // глубина поиска на Рутокене (3)
}

pub struct CertList {
    pub certificates: Vec<CertInfo>,      // уникальны по id: сначала диск, затем токены
    pub readers: Vec<ReaderStatus>,       // { name, card_present, containers, error }
    pub skipped: Vec<SkippedContainer>,   // { source, reason, needs_token_pin }
    pub pcsc_error: Option<String>,       // PC/SC недоступен вовсе
}

pub struct CertInfo {
    pub id: String,                  // SHA-1 отпечаток, HEX в верхнем регистре
    pub subject: Name, pub issuer: Name,
    pub not_before: i64, pub not_after: i64,   // Unix-секунды
    pub serial: String,              // HEX
    pub thumbprint_sha1: String,     // == id
    pub thumbprint_streebog: String, // Стрибог-256 от DER сертификата
    pub algorithm: Algorithm,        // Gost2012_256 | Gost2012_512 | Rsa{bits} | EcdsaP256
    pub source: Option<CertSource>,  // Token{reader, path} | Disk{path}; None для сертификата из подписи
    pub container_name: Option<String>,
    pub der: Vec<u8>,
}

pub struct Name {
    pub display: Option<String>,     // CN, иначе «SN GN»
    pub common_name, surname, given_name, organization, organizational_unit, title,
        inn /* ИНН ФЛ */, inn_le /* ИНН ЮЛ */, ogrn, ogrnip, snils, email,
        country, region, locality: Option<String>,
    pub attributes: Vec<NameAttribute>, // все атрибуты по порядку: { oid, label, value }
}
```

`id` стабилен: это отпечаток самого сертификата, он не зависит от считывателя,
пути на карте и порядка опроса. Его же принимает `sign` (регистр и разделители
`:`/пробелы не важны).

Сертификат на Рутокене читается из `header.key`, который карта обычно отдаёт без
PIN. Если карта защищает и его, контейнер попадает в `skipped` с
`needs_token_pin: true`; повторный вызов с `token_pin` прочитает его. Неверный
PIN токена в `list_certificates` — ошибка (`WrongPin`): счётчик попыток карты уже
уменьшился, и опрос прекращается.

### Подпись

```rust
pub struct SignOptions {
    pub detached: bool,             // true — открепленная, false — присоединенная
    pub level: SignatureLevel,      // Bes | T { tsa_url, policy: Option<String> }
    pub include_chain: bool,        // добавить сертификаты УЦ (скачиваются по AIA)
    pub signing_time: bool,         // атрибут signingTime (по умолчанию true)
    pub container_pin: Option<String>,
    pub allow_expired: bool,
    pub sources: Sources,
    pub network_timeout_secs: u64,  // TSA / AIA, по умолчанию 20
}
```

**Два секрета.** У классического контейнера КриптоПро на Рутокене их два:
PIN токена (CHV; открывает чтение файлов контейнера, у него есть счётчик
попыток) и пароль контейнера (шифрует закрытый ключ; на Рутокене обычно пустой,
счётчика нет). Аргумент `pin` трактуется так:

- контейнер на диске — `pin` это пароль контейнера (`opts.container_pin`, если
  задан, важнее);
- контейнер на токене — `pin` это PIN токена; карте он отправляется, только
  если ACL контейнера требует CHV. Пароль контейнера — `opts.container_pin`, если
  задан, иначе пробуются пустой пароль и затем сам `pin`. Перебор безопасен:
  расшифровка ключа локальная, счётчика нет.

Хосту достаточно одного диалога «PIN»; второй (пароль контейнера) нужен, только
если `sign` вернул `WrongPin { kind: Container }`.

Уровни: `Bes` и `T` (штамп времени подписи RFC 3161 с проверкой ответа TSA).
CAdES-X Long Type 1 и CAdES-A в jex реализованы (`jex cades enhance` /
`jex cades archive`), но в `jex::api` пока не выведены.

### Авторизация в API «Честного знака» (ГИС МТ)

Авторизация — присоединённая CAdES-BES подпись строки-челленджа:

1. запрос ключа авторизации (True API: `GET …/auth/key`) возвращает
   `{ "uuid": …, "data": "<строка>" }`;
2. подписать байты `data` присоединённой CAdES-BES:
   ```rust
   let opts = SignOptions { detached: false, level: SignatureLevel::Bes, ..Default::default() };
   let cms = jex::api::sign(&cert_id, &pin, data.as_bytes(), &opts)?;
   ```
3. отправить `{ "uuid": …, "data": base64(cms) }` (True API:
   `POST …/auth/simpleSignIn`) → токен. Точные пути и версии — по документации
   оператора; от jex требуется только сама подпись.

Этот сценарий покрыт тестом `chestny_znak_auth_is_attached_bes_of_challenge`.
Подписи документов ГИС МТ (открепленные) — тот же вызов с `detached: true`.

### Проверка

```rust
pub struct VerifyOptions {
    pub online: bool,            // AIA за недостающими УЦ и OCSP (по умолчанию true)
    pub timeout_secs: u64,       // 8
    pub persistent_cache: bool,  // кэш отзыва CLI (cert-cache.json); по умолчанию false
}

pub struct VerifyReport {
    pub valid: bool,             // всё как у `jex cades verify` = OK
    pub profile: Profile,        // Bes | T | XLongType1 | A
    pub detached: bool,
    pub signers: Vec<SignerReport>,
    pub errors: Vec<String>,     // причины valid == false
}

pub struct SignerReport {
    pub certificate: CertInfo,
    pub signing_time: Option<i64>,   // signingTime
    pub timestamp_time: Option<i64>, // genTime штампа CAdES-T
    pub signature_valid: bool,       // криптография и семантика профиля (вкл. XLT1/A)
    pub certificate_valid_now: bool,
    pub chain_ok: bool,              // цепочка построена, подписи звеньев верны
    pub chain_depth: usize,
    pub root_common_name: Option<String>,
    pub revocation: Revocation,      // Good | Revoked{reason} | Unknown | NotChecked
}
```

`Err` — только если вход не разбирается как CMS SignedData (`Format`) или у
открепленной подписи нет данных (`MissingContent`); подпись, не прошедшая
проверку, — это `Ok` с `valid == false`. `valid` требует `revocation == Good`,
поэтому в режиме `online: false` он ложен; ориентируйтесь тогда на
`signature_valid` и `chain_ok`.

Корень цепочки не сверяется со списком доверенных корней (как и в CLI):
`root_common_name` — для показа пользователю. Срок действия сертификата
проверяется на текущий момент, а не на время штампа.

### Разбор

```rust
pub struct SignatureInfo {
    pub profile: Profile,
    pub detached: bool,
    pub content: Option<Vec<u8>>,      // вложенные данные присоединенной подписи
    pub signers: Vec<Signer>,          // { certificate, signing_time, timestamp_time,
                                       //   digest_algorithm, signature_algorithm }
    pub certificates: Vec<CertInfo>,   // SignedData.certificates и certificateValues (XLT1)
    pub archive_timestamps: Vec<i64>,  // genTime каждого archive-time-stamp-v3
}
```

### Ошибки

```rust
#[non_exhaustive]
pub enum Error {
    NoReader { detail },       // нет считывателей / служба PC/SC недоступна
    NoToken,                   // считыватели есть, карты нет
    PinRequired { kind },      // PinKind::Token | PinKind::Container
    WrongPin { kind, attempts_left: Option<u8> }, // попытки — из SW=63Cx карты
    PinBlocked { kind },       // SW=6983
    ContainerNotFound { cert_id },
    NoCertificate { cert_id },
    CertificateExpired { not_after },
    CertificateNotYetValid { not_before },
    MissingContent,
    Network { service, message },  // NetworkService::Tsa | Aia
    Format(String),
    Token(String),             // прочие ошибки PC/SC / APDU
    Other(String),
}
```

`attempts_left` приходит только от карты (SW=63Cx); при SW=6300 счётчика нет и
jex намеренно не запрашивает его отдельной командой. У пароля контейнера
счётчика нет никогда.

### Диагностика

Библиотека молчит. Несколько путей (OCSP в кэше отзыва, повторы XLT1) раньше
писали предупреждения в stderr — теперь через `jex::diag`:
`set_warning_sink(Some(fn(&str)))` отдаёт их логгеру хоста,
`set_stderr_warnings(true)` — как у бинаря.

## Что не реализовано

- Несколько подписантов в одной CMS: jex разбирает и создает ровно один
  `SignerInfo` (`signers` всегда из одного элемента), соподпись (cosign) нет.
- XLT1/A через `jex::api` (есть в CLI и демоне).
- Проверка корня по списку доверенных УЦ (корень только называется).
- Контейнеры ГОСТ 2001 и PKCS#11-ключи Рутокен ЭЦП 2.0/3.0 (неизвлекаемые) —
  jex читает только классические контейнеры КриптоПро (Рутокен Lite / диск).
- Создание контейнеров на диске ограничено ГОСТ 2012-256 (в CLI и здесь не
  используется).

## Тесты

`cargo test --lib --no-default-features api::` — тесты без токена: создают
настоящий контейнер ГОСТ 2012-256 во временном каталоге
(`container::create_container`) с самоподписанным сертификатом (CN, O, ИНН,
ОГРН, СНИЛС) и проверяют список, подпись (присоединённая/открепленная,
signingTime, `include_chain`, «Честный знак»), проверку, разбор и типизацию
ошибок PIN/PC/SC. Сеть не используется.
