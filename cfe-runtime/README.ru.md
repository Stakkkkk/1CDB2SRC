# Отдельный runtime для CFE

Этот Dockerfile упаковывает новый `ibcmd-rs` с `cf export --metadata-only`.
Он не заменяет принятый образ CF и не включает платформу 1С.

1. Соберите `converter` из этой ревизии с Rust1.95.0 и закреплённым
   Cargo.lock. Используются feature `experimental-native-projection` и
   target `x86_64-unknown-linux-gnu`. Исходники при сборке можно монтировать
   только для чтения, `CARGO_HOME` и `CARGO_TARGET_DIR` — отдельные рабочие каталоги.
2. Проверьте новый бинарный файл нейтральным integration-набором:

```bash
cargo test --release --offline --frozen --features experimental-native-projection --test cfe_metadata_only --test cfe_adopted_properties --test cfe_partial_defaults --test cfe_revision79 --test cfe_mxl_compatibility --target x86_64-unknown-linux-gnu
```

Нейтральные проверки правил неизвестных значений и XML-привязок выполняются
отдельным самодостаточным target. Он вызывает реальные функции библиотеки,
не требует старых `native-evidence` и не включает весь исторический unit-набор:

```bash
cargo test --release --offline --frozen --features experimental-native-projection,cfe-metadata-test-support --test cfe_metadata_contract --target x86_64-unknown-linux-gnu
```

Тестовая feature по умолчанию выключена. После проверок соберите исполняемый
конвертер для использования **без неё**:

```bash
cargo build --release --offline --frozen --features experimental-native-projection --bin ibcmd-rs --target x86_64-unknown-linux-gnu
```

Офлайн-сборка требует предварительно заполненного Cargo-cache; при первом
использовании публичные зависимости загружаются отдельно командой `cargo fetch --locked`.

3. Создайте новый отдельный каталог Docker-context, скопируйте в него этот
   Dockerfile и полученный `ibcmd-rs` из
   `${CARGO_TARGET_DIR}/x86_64-unknown-linux-gnu/release/ibcmd-rs`
   (без отдельного `CARGO_TARGET_DIR` — из
   `converter/target/x86_64-unknown-linux-gnu/release/ibcmd-rs`). Клиентские CFE/XML
   и рабочие конфигурации в контекст не включайте.
4. Загрузите прежний базовый runtime из `app/runtime/runtime-image.tar`, если
   его ещё нет локально. Это базовые системные библиотеки, без платформы 1С.
   Создайте отдельный локальный тег именно для закреплённого образа:

```text
docker tag sha256:389afccd9cca1579e1c4a44c14a75320675d4e3fbb746a513d750d0315f9edc9 onecdb2src-cfe-base:cf-389afccd9cca
docker image inspect onecdb2src-cfe-base:cf-389afccd9cca --format "{{.Id}}"
```

Проверьте, что ID совпадает с указанным `sha256:389af...`. BuildKit не принимает
локальный config-ID напрямую в `FROM`; тег служит только ссылкой на проверенный
локальный образ. Перед и после сборки он должен указывать на тот же ID.
У итогового образа последовательность `RootFS.Layers` должна начинаться со всех
слоёв закреплённой базы. Новый слой содержит только новый бинарный файл.

5. Соберите новый образ из подготовленного контекста:

```text
docker build --network none --pull=false -f Dockerfile -t onecdb2src-cfe:metadata .
docker image inspect onecdb2src-cfe:metadata --format "{{.Id}}"
```

В `cfe_to_xml.py --docker-image` передаётся полученный полный `sha256:...`,
а не тег. Команда CFE сама проверяет наличие нового флага и границы JSON.
Проверка сборки не заменяет реальный CFE→XML прогон и сверку выходных данных.

Уведомления о происхождении и лицензиях библиотек находятся в корневом
[NOTICE.md](../NOTICE.md) и [third-party-licenses](../third-party-licenses/).
Пакет не назначает новую лицензию upstream-коду.
