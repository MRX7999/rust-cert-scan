# Сверка с testssl.sh 3.2.5 (P5-01)

Источник: тег `v3.2.5` репозитория testssl/testssl.sh, файлы `testssl.sh` и `doc/testssl.1.md`; локальный клон в `target/testssl-ref` (не коммитится). Перечни получены командами из раздела 4. Отличия 3.3dev не сверялись.

## 1. Коды возврата

| Код testssl.sh | Значение | certscan |
|---|---|---|
| 0 | без ошибок и неоднозначных результатов | 0 |
| 1, 1+n | число ошибок и неоднозначных результатов, суммируется по IP | не совпадает: certscan даёт 1 только для `--fail-on`; счётчик ошибок — P1-25 |
| 50–200 | резерв под оценку уязвимостей для мониторинга и CI | не используется; `--fail-on` даёт 1 |
| 242 ERR_CHILD | дочерний процесс получил сигнал | не применимо (нет дочерних процессов) |
| 244 ERR_RESOURCE | не прочитаны ресурсы (`etc/*`) | P1-23 (trust stores), P3 (client-simulation) |
| 245 ERR_CLUELESS | противоречивое состояние | соответствует внутренней ошибке |
| 246 ERR_CONNECT | проблема соединения | сейчас 3 (D-24); сопоставление — P1-25 |
| 247 ERR_DNSLOOKUP | ошибка разрешения имён | сейчас 3; P1-25 |
| 248 ERR_OTHERCLIENT | другая проблема клиента | P1-25 |
| 249 ERR_DNSBIN | нет DNS-утилит | не применимо (свой резолвер) |
| 250 ERR_OSSLBIN | проблема с бинарником OpenSSL | не применимо (без OpenSSL) |
| 251 ERR_NOSUPPORT | функция не поддерживается | P5-02: для флагов из столбца «не реализуем» |
| 252 ERR_FNAMEPARSE | не разобран входной файл | P1-26 (`--file`) |
| 253 ERR_FCREATE | не создан выходной файл | сейчас ошибка ввода-вывода без отдельного кода; P1-25 (код 4 по D-24 означает документ без целей) |
| 254 ERR_CMDLINE | ошибка командной строки | сейчас 2 (clap) |
| 255 ERR_BASH | неверная версия bash | не применимо |

Контракт D-23/D-24 (коды 2, 3, 4, 130) остаётся режимом по умолчанию; коды testssl.sh включаются флагом `--testssl-exit-codes` (D-25, реализация в P1-25).

## 2. Флаги

Всего 143 написания флагов (`target/testssl-flags.txt`). Совпадают с certscan 11: `-h --help --version --json --json-pretty --jsonfile --jsonfile-pretty -oj -oJ -V --ip`, из них три с конфликтом (`-h`, `-V`, `--ip`).

### Конфликты с текущим CLI

Решения по всем четырём строкам зафиксированы в D-25.

| Флаг | testssl.sh | certscan 0.2.0 | Решение |
|---|---|---|---|
| `-h` | `--header`, проверка HTTP-заголовков (справка только `--help`) | `--help` (clap) | P5-02: отключить короткую справку clap (`disable_help_flag` и свой `--help`), `-h` — псевдоним `--header` |
| `-V` | `--local`, список локальных шифров | `--version` (clap) | P5-02: снять `-V` с версии, оставить `--version`; `-V`/`--local` — вывод встроенного каталога шифров |
| `--ip` | какой IP сканировать (`one`, `proxy`, адрес) | метка IP для `--cert` | P5-02: метку переименовать в `--label-ip`, `--ip` — выбор адреса цели (D-25) |
| `--overwrite` | перезаписать выходной файл | файлы не перезаписываются никогда | P1-25: принять флаг как явное согласие на перезапись |

### Одиночные проверки → P5-02 (псевдонимы на реестр)

| Флаги | Проверка | Реализация |
|---|---|---|
| `-e --each-cipher`, `-E --cipher-per-proto`, `-s --std --standard --categories`, `-x --single-cipher` | шифры | P1-19 |
| `-p --protocols` | протоколы, ALPN/NPN | P1-18 |
| `-P --preference --server-preference` | порядок шифров сервера | P1-19 |
| `-f --fs --forward-secrecy --nsa` | FS, группы | P1-20 |
| `-S --server_defaults` | сертификаты, расширения, сессии | P1-24 |
| `-g --grease` | GREASE | Фаза 3 |
| `-c --client-simulation` | симуляция клиентов | Фаза 3 |
| `-h --header --headers` | HTTP-заголовки | P3-07 |
| `-U --vulnerable --vulnerabilities` | все уязвимости | Фаза 2 |
| `-H --heartbleed`, `-I --ccs --ccs-injection`, `-T --ticketbleed`, `-BB --robot`, `--SI --starttls-injection`, `-R --renegotiation`, `-C --compression --crime`, `-B --breach`, `-O --poodle`, `-Z --tls-fallback`, `-W --sweet32`, `-A --beast`, `-L --lucky13`, `-WS --winshock`, `-F --freak`, `-J --logjam`, `-D --drown`, `-4 --rc4 --appelbaum` | отдельные уязвимости | P2-01 – P2-13 |

Короткие формы сверены по строкам определений `doc/testssl.1.md`: `-H` — heartbleed, `-h` — заголовки, `-4` — RC4 (а не IPv4), `-6` — дополнительно IPv6.

### Ввод, сеть, тюнинг

| Флаги | Реализация |
|---|---|
| `--file -iL` | P1-26 |
| `--mode --serial --parallel` | P1-17 |
| `--warnings` | P1-25 |
| `--connect-timeout --openssl-timeout` | P1-25 (`--timeout` разделяется на connect и handshake) |
| `-6`, `-n --nodns` | P1-25 |
| `-t --starttls`, `--xmpphost` | P3-01 |
| `--mx` | Фаза 3 (CAA/MX) |
| `--proxy` | Фаза 4 |
| `--sneaky --user-agent --basicauth --reqheader --assume-http --assuming-http` | P3-07 |
| `--phone-out` | Фаза 3 (OCSP/CRL) |
| `--add-ca` | P1-23 |
| `--mtls` | P5-04 |
| `--ids-friendly` | Фаза 2 |
| `--openssl --ssl-native --bugs` | не реализуем: OpenSSL не используется (`-bug` в перечне — опция `s_client` из описания `--bugs`, не флаг testssl.sh) |
| `-b --banner`, `-v` | P5-02 (`-v` как синоним `--version`) |
| `--local` (`-V`) | P5-02, см. конфликты |

### Вывод

| Флаги | Реализация |
|---|---|
| `--json -oj --jsonfile --json-pretty --jsonfile-pretty -oJ` | есть (D-23) |
| `--csv --csvfile -oC --html --htmlfile -oH` | P5-06 |
| `--log --logging --logfile -oL` | P5-06 |
| `-oA -oa --outFile --outfile --outprefix --append` | P5-06 (семейство файлов от одного префикса) |
| `--overwrite` | P1-25, см. конфликты |
| `--severity` | P1-25: фильтр находок; отличается от `--fail-on` |
| `--disable-rating` | P5-03 |
| `-q --quiet --wide --mapping --show-each --color --colorblind --hints --debug` | не реализуем: экранный отчёт остаётся не-целью (ARCH 1); принимаются и игнорируются с предупреждением, `--debug` — уровень логов `tracing` |
| `--cvs` | опечатка в man-странице 3.2.5, не регистрируем |

## 3. Идентификаторы находок

Извлечено `tests/compat/extract_testssl_ids.py` в `target/testssl-ids.tsv`: 170 записей, из них 138 статических и 32 шаблона. Шаблоны образуют семейства: по находке на шифр (`cipher_<hex>`), протокол (`supportedciphers_<proto>`, `cipherorder_<proto>`, `cipher_order-<proto>`, `prioritize_chacha_<proto>`, `BEAST_CBC_<PROTO>`), клиента (`clientsimulation-<short>`), промежуточный сертификат (`intermediate_cert* <#i>`), CA клиента (`clientAuth_CA_list #i`), заголовок (`$header`, `<key>_multiple`), пин (`HPKP_<spki>`), причину понижения оценки (`grade_cap_reason_<n>`, `grade_cap_warning_<n>`); суффикс `${json_postfix}` нумерует сертификаты сервера. Остаются ID, скрытые за переменными (`$id` в `ciphers_by_strength` и `cipher_pref_check`, `${jsonID}` в `rated_output`, `$header` в `run_security_headers`, `$1` в `fileout_insert_warning`): их конкретные значения фиксирует P5-07 по реальному выводу testssl.sh на стендах. Полный список по функциям-источникам — раздел 5; severity — четвёртая колонка. Распределение по 170 id: INFO 100, OK 57, WARN 49, MEDIUM 32, CRITICAL 31, HIGH 28, LOW 24, dynamic 13, DEBUG 6, FATAL 3, прочее 1.

## 4. Воспроизведение

```sh
git clone --depth 1 --branch v3.2.5 https://github.com/testssl/testssl.sh.git target/testssl-ref
python3 tests/compat/extract_testssl_ids.py target/testssl-ref/testssl.sh > target/testssl-ids.tsv
grep -E '^`-' target/testssl-ref/doc/testssl.1.md | grep -oE '(^|[ ,`])--?[A-Za-z0-9][-A-Za-z0-9]*' | sed -E 's/^[ ,`]//' | sort -u > target/testssl-flags.txt
```

## 5. Полный список id (3.2.5)

Сгенерировано из `target/testssl-ids.tsv`; столбцы: функция `testssl.sh`, `id`, тип (`static` или `pattern`), литеральные severity второго аргумента `fileout` (`dynamic` — из переменной, `other:` — нестандартное значение).

| Функция | id | Тип | Severity |
|---|---|---|---|
| `fileout_insert_warning` | `$1` | pattern | dynamic |
| `http_get` | `http_get` | static | DEBUG |
| `ldap_get` | `$jsonID` | pattern | INFO |
| `check_revocation_crl` | `$jsonID` | pattern | CRITICAL, OK, WARN |
| `check_revocation_ocsp` | `$jsonID` | pattern | CRITICAL, OK, WARN |
| `service_detection` | `service` | static | DEBUG, INFO |
| `run_http_header` | `HTTP_status_code` | static | INFO, WARN |
| `run_http_header` | `insecure_redirect` | static | HIGH |
| `match_ipv4_httpheader` | `ipv4_in_header` | static | MEDIUM |
| `run_http_date` | `HTTP_clock_skew` | static | INFO |
| `run_http_date` | `HTTP_headerTime` | static | INFO |
| `run_http_date` | `HTTP_headerAge` | static | INFO, LOW |
| `match_httpheader_key` | `${2}_multiple` | pattern | MEDIUM |
| `run_hsts` | `HSTS_time` | static | LOW, MEDIUM, OK |
| `run_hsts` | `HSTS_subdomains` | static | INFO, OK |
| `run_hsts` | `HSTS_preload` | static | INFO, OK |
| `run_hsts` | `HSTS` | static | LOW |
| `run_hpkp` | `HPKP_error` | static | MEDIUM |
| `run_hpkp` | `HPKP_notice` | static | INFO |
| `run_hpkp` | `HPKP_SPKIs` | static | HIGH, INFO, OK |
| `run_hpkp` | `HPKP_age` | static | MEDIUM, OK |
| `run_hpkp` | `HPKP_subdomains` | static | INFO |
| `run_hpkp` | `HPKP_preload` | static | INFO |
| `run_hpkp` | `HPKP_$hpkp_spki` | pattern | INFO, OK |
| `run_hpkp` | `HPKP_SPKImatch` | static | HIGH, WARN |
| `run_hpkp` | `HPKP_backup` | static | HIGH |
| `run_hpkp` | `HPKP` | static | INFO |
| `run_server_banner` | `banner_server` | static | INFO, WARN |
| `run_appl_banner` | `banner_application` | static | INFO |
| `run_rp_banner` | `banner_reverseproxy` | static | INFO |
| `sub_f5_bigip_check` | `cookie_bigip_f5` | static | INFO, MEDIUM |
| `sub_f5_bigip_check` | `cookie_count` | static | INFO |
| `sub_f5_bigip_check` | `cookie_secure` | static | INFO, OK |
| `sub_f5_bigip_check` | `cookie_httponly` | static | INFO, OK |
| `run_security_headers` | `$header` | pattern | dynamic |
| `run_security_headers` | `security_headers` | static | MEDIUM |
| `rated_output` | `${jsonID}` | pattern | CRITICAL, HIGH, INFO, LOW, MEDIUM, OK, WARN |
| `run_cipher_match` | `cipher_${normalized_hexcode[i]}` | pattern | INFO |
| `run_allciphers` | `cipher_${normalized_hexcode[i]}` | pattern | INFO |
| `ciphers_by_strength` | `$id` | pattern | CRITICAL, HIGH, INFO, LOW, MEDIUM, dynamic |
| `ciphers_by_strength` | `supportedciphers_${proto_text//./_}` | pattern | INFO |
| `run_client_simulation` | `clientsimulation` | static | WARN |
| `run_client_simulation` | `clientsimulation-${short[i]}` | pattern | INFO |
| `run_protocols` | `SSLv2` | static | CRITICAL, HIGH, OK, WARN |
| `run_protocols` | `SSLv3` | static | CRITICAL, HIGH, MEDIUM, OK, WARN |
| `run_protocols` | `TLS1` | static | CRITICAL, INFO, LOW, MEDIUM, OK, WARN |
| `run_protocols` | `TLS1_1` | static | CRITICAL, INFO, LOW, MEDIUM, OK, WARN |
| `run_protocols` | `TLS1_2` | static | CRITICAL, INFO, MEDIUM, OK, WARN |
| `run_protocols` | `TLS1_3` | static | CRITICAL, INFO, LOW, OK, WARN |
| `sub_cipherlists` | `cipherlist` | static | CRITICAL, HIGH, INFO, LOW, MEDIUM, OK, WARN |
| `run_server_preference` | `cipher_order` | static | CRITICAL, HIGH, INFO, LOW, MEDIUM, OK, WARN, dynamic |
| `cipher_pref_check` | `cipher_order-${proto}` | pattern | OK |
| `cipher_pref_check` | `$id` | pattern | dynamic |
| `cipher_pref_check` | `cipherorder_${proto_text//./_}` | pattern | INFO |
| `cipher_pref_check` | `prioritize_chacha_${proto_text//./_}` | pattern | INFO |
| `get_host_cert` | `host_certificate_Problem` | static | WARN |
| `determine_trust` | `${jsonID}${json_postfix}` | pattern | CRITICAL, OK, WARN |
| `tls_time` | `TLS_timestamp` | static | INFO |
| `etsi_ets_visibility_info` | `$jsonID` | pattern | INFO |
| `must_staple` | `cert_mustStapleExtension${json_postfix}` | pattern | HIGH, INFO, OK |
| `certificate_info` | `cert_signatureAlgorithm` | static | CRITICAL, DEBUG, INFO, MEDIUM, OK |
| `certificate_info` | `cert_keySize` | static | dynamic, other:cannot be determined |
| `certificate_info` | `cert_keyUsage` | static | HIGH, INFO |
| `certificate_info` | `cert_extKeyUsage` | static | HIGH, INFO |
| `certificate_info` | `cert_serialNumber` | static | INFO |
| `certificate_info` | `cert_serialNumberLen` | static | INFO, LOW |
| `certificate_info` | `cert_fingerprintSHA1` | static | INFO |
| `certificate_info` | `cert_fingerprintSHA256` | static | INFO |
| `certificate_info` | `cert` | static | INFO |
| `certificate_info` | `cert_commonName` | static | dynamic |
| `certificate_info` | `cert_commonName_wo_SNI` | static | INFO |
| `certificate_info` | `cert_subjectAltName` | static | HIGH, INFO, MEDIUM |
| `certificate_info` | `cert_trust` | static | dynamic |
| `certificate_info` | `cert_trust_wildcard` | static | LOW |
| `certificate_info` | `cert_chain_of_trust` | static | CRITICAL |
| `certificate_info` | `cert_certificatePolicies_EV` | static | INFO, OK |
| `certificate_info` | `cert_expirationStatus` | static | dynamic |
| `certificate_info` | `cert_notBefore` | static | INFO |
| `certificate_info` | `cert_notAfter` | static | dynamic |
| `certificate_info` | `cert_extlifeSpan` | static | HIGH, INFO, MEDIUM, OK |
| `certificate_info` | `pwnedkeys` | static | CRITICAL, INFO, OK, WARN |
| `certificate_info` | `cert_crlDistributionPoints` | static | INFO |
| `certificate_info` | `cert_ocspURL` | static | INFO |
| `certificate_info` | `cert_revocation` | static | HIGH |
| `certificate_info` | `OCSP_stapling` | static | INFO, LOW, OK, WARN |
| `certificate_info` | `DNS_CAArecord` | static | INFO, LOW, OK |
| `certificate_info` | `certificate_transparency` | static | INFO, OK |
| `certificate_info` | `certs_countServer` | static | INFO |
| `certificate_info` | `certs_list_ordering_problem` | static | INFO, LOW |
| `certificate_info` | `cert_caIssuers` | static | CRITICAL, INFO |
| `certificate_info` | `intermediate_cert <#${i}>` | pattern | INFO |
| `certificate_info` | `intermediate_cert_fingerprintSHA256 <#${i}>` | pattern | INFO |
| `certificate_info` | `intermediate_cert_notBefore <#${i}>` | pattern | INFO |
| `certificate_info` | `intermediate_cert_notAfter <#${i}>` | pattern | dynamic |
| `certificate_info` | `intermediate_cert_expiration <#${i}>` | pattern | dynamic |
| `certificate_info` | `intermediate_cert_chain <#${i}>` | pattern | INFO |
| `certificate_info` | `intermediate_cert_badOCSP` | static | MEDIUM, OK |
| `run_server_defaults` | `TLS_extensions` | static | INFO |
| `run_server_defaults` | `TLS_session_ticket` | static | INFO, LOW |
| `run_server_defaults` | `SSL_sessionID_support` | static | INFO |
| `run_server_defaults` | `sessionresumption_ticket` | static | INFO, WARN |
| `run_server_defaults` | `sessionresumption_ID` | static | INFO, WARN |
| `run_server_defaults` | `certificate_compression` | static | INFO |
| `run_server_defaults` | `clientAuth` | static | INFO |
| `run_server_defaults` | `clientAuth_CA_list` | static | INFO |
| `run_server_defaults` | `clientAuth_CA_list #$i` | pattern | INFO |
| `run_server_defaults` | `cert_numbers` | static | INFO |
| `run_fs` | `FS` | static | MEDIUM, OK, WARN |
| `run_fs` | `FS_ciphers` | static | INFO |
| `run_fs` | `FS_KEMs` | static | LOW, OK |
| `run_fs` | `FS_ECDHE_curves` | static | INFO, LOW, MEDIUM, OK |
| `run_fs` | `DH_groups` | static | dynamic |
| `run_fs` | `FS_TLS12_sig_algs` | static | CRITICAL, HIGH, INFO, LOW |
| `run_fs` | `FS_TLS13_sig_algs` | static | CRITICAL, HIGH, INFO, LOW |
| `npn_pre` | `NPN` | static | WARN |
| `alpn_pre` | `ALPN` | static | WARN |
| `run_npn` | `NPN` | static | INFO |
| `run_alpn` | `ALPN_HTTP2` | static | OK |
| `run_alpn` | `ALPN` | static | INFO |
| `run_heartbleed` | `heartbleed` | static | CRITICAL, OK |
| `run_ccs_injection` | `CCS` | static | CRITICAL, DEBUG, OK, WARN |
| `run_ticketbleed` | `ticketbleed` | static | CRITICAL, DEBUG, INFO, OK, WARN |
| `run_renego` | `secure_renego` | static | CRITICAL, OK, WARN |
| `run_renego` | `secure_client_renego` | static | DEBUG, HIGH, MEDIUM, OK, WARN |
| `run_crime` | `CRIME_TLS` | static | HIGH, MEDIUM, OK, WARN |
| `run_breach` | `BREACH` | static | MEDIUM, OK, WARN |
| `run_sweet32` | `SWEET32` | static | LOW, OK, WARN |
| `run_ssl_poodle` | `POODLE_SSL` | static | HIGH, OK |
| `run_tls_poodle` | `POODLE_TLS` | static | WARN |
| `run_tls_fallback_scsv` | `fallback_SCSV` | static | CRITICAL, HIGH, INFO, MEDIUM, OK, WARN |
| `run_freak` | `FREAK` | static | CRITICAL, OK, WARN |
| `get_common_prime` | `$jsonID2` | pattern | WARN |
| `out_common_prime` | `$jsonID2` | pattern | CRITICAL, HIGH, INFO, LOW |
| `run_logjam` | `LOGJAM` | static | CRITICAL, HIGH, MEDIUM, OK, WARN |
| `run_logjam` | `LOGJAM2` | static | INFO, OK |
| `run_drown` | `DROWN` | static | CRITICAL, HIGH, OK, WARN |
| `run_drown` | `DROWN_hint` | static | INFO |
| `run_beast` | `BEAST` | static | LOW, MEDIUM, OK |
| `run_beast` | `BEAST_CBC_$(toupper $proto)` | pattern | MEDIUM, OK |
| `run_winshock` | `winshock` | static | CRITICAL, OK, WARN |
| `run_lucky13` | `LUCKY13` | static | LOW, OK |
| `run_rc4` | `RC4` | static | HIGH, OK, WARN |
| `run_starttls_injection` | `starttls_injection` | static | HIGH, INFO, OK, WARN |
| `run_grease` | `GREASE` | static | MEDIUM, OK |
| `run_robot` | `ROBOT` | static | CRITICAL, MEDIUM, OK, WARN |
| `old_fart` | `old_fart` | static | WARN |
| `check4openssl_oldfarts` | `too_old_openssl` | static | WARN |
| `fatal` | `scanProblem` | static | other:FATAL |
| `fatal_cmd_line` | `scanProblem` | static | other:FATAL |
| `ip_fatal` | `scanProblem` | static | other:FATAL |
| `generic_nonfatal` | `scanProblem` | static | WARN |
| `initialize_engine` | `engine_problem` | static | WARN |
| `determine_optimal_proto` | `optimal_proto` | static | INFO, WARN |
| `determine_service` | `service` | static | INFO |
| `determine_sizelimitbug` | `pre_128cipher` | static | INFO, MEDIUM |
| `run_rating` | `rating_spec` | static | INFO |
| `run_rating` | `rating_doc` | static | INFO |
| `run_rating` | `protocol_support_score` | static | INFO |
| `run_rating` | `protocol_support_score_weighted` | static | INFO |
| `run_rating` | `key_exchange_score` | static | INFO |
| `run_rating` | `key_exchange_score_weighted` | static | INFO |
| `run_rating` | `cipher_strength_score` | static | INFO |
| `run_rating` | `cipher_strength_score_weighted` | static | INFO |
| `run_rating` | `final_score` | static | INFO |
| `run_rating` | `overall_grade` | static | CRITICAL, HIGH, MEDIUM, OK |
| `run_rating` | `grade_cap_reason_${reason_nr}` | pattern | INFO |
| `run_rating` | `grade_cap_warning_${warning_nr}` | pattern | INFO |
| `issue_cmdline_warnings` | `cmdline_fast_depreciation` | static | WARN |
| `issue_cmdline_warnings` | `cmdline_ssl-native` | static | WARN |
| `issue_cmdline_warnings` | `cmdline_ip-target` | static | WARN |
