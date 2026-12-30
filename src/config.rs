//! Генерация конфигурации Xray для одного сервера.
//!
//! Правила не выдуманы: порядок правил маршрутизации, покрытие доменов через
//! `domain:`, привязка TUN к физическому интерфейсу, отказ от фрагментации TLS
//! — каждое решение проверено живым прогоном. Неочевидные места снабжены
//! причиной, чтобы их не «упростили» обратно.

use serde_json::{json, Map, Value};

use crate::servers::RawServer;

/// Имя TUN-адаптера и подсеть.
///
/// Имя постоянное: клиент узнаёт свой туннель по нему, а при смене имени в
/// системе остались бы два разных адаптера.
pub const TUN_INTERFACE_NAME: &str = "lvpn-tun";
pub const TUN_GATEWAY: &str = "172.30.0.1/16";
pub const TUN_DNS: &str = "1.1.1.1";
/// Категория российских доменов из geosite.dat.
/// Проверено на Xray 26.12.22: `geosite:category-ru` принимается,
/// а `geoip:ru` в этой версии не работает.
pub const RU_DOMAINS_TAG: &str = "geosite:category-ru";

/// Запрещённые порты: типовые порты локальных прокси, их может занимать
/// другой клиент. Свой порт выбирается из свободных, эти не трогаем.
const RESERVED_PORTS: [u16; 2] = [10808, 10809];

#[derive(Debug)]
pub enum ConfigError {
    Unsupported(String),
    Invalid(String),
}

impl std::fmt::Display for ConfigError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            ConfigError::Unsupported(m) => write!(f, "сервер не поддерживается: {m}"),
            ConfigError::Invalid(m) => write!(f, "некорректные параметры: {m}"),
        }
    }
}

/// Параметры генерации конфигурации.
#[derive(Debug, Clone)]
pub struct ConfigOptions {
    pub socks_port: u16,
    pub http_port: u16,
    pub tun: bool,
    pub tun_interface: Option<String>,
    pub process_exclusions: Vec<String>,
    pub domain_exclusions: Vec<String>,
    pub ip_exclusions: Vec<String>,
    pub direct_ru: bool,
}

impl Default for ConfigOptions {
    fn default() -> Self {
        Self {
            socks_port: 18765,
            http_port: 18766,
            tun: false,
            tun_interface: None,
            process_exclusions: Vec::new(),
            domain_exclusions: Vec::new(),
            ip_exclusions: Vec::new(),
            direct_ru: true,
        }
    }
}

/// Транспорт в том виде, в каком его понимает Xray.
fn xray_transport(network: &str) -> String {
    let lower = network.trim().to_lowercase();
    match lower.as_str() {
        // Xray 26.12 принимает "raw" как современное имя TCP-транспорта.
        "" | "tcp" | "raw" => "raw".to_string(),
        "ws" | "websocket" => "websocket".to_string(),
        "grpc" => "grpc".to_string(),
        "httpupgrade" => "httpupgrade".to_string(),
        "xhttp" | "splithttp" => "xhttp".to_string(),
        other => other.to_string(),
    }
}

/// Статическая проверка: поддерживает ли Xray эту комбинацию.
///
/// Без неё в конфиг может попасть транспорт, который ядро отвергнет только при
/// запуске, уже после остановки рабочего соединения.
pub fn supports_xray(server: &RawServer) -> Result<(), ConfigError> {
    const XRAY_TRANSPORTS: [&str; 8] = [
        "tcp",
        "raw",
        "ws",
        "websocket",
        "grpc",
        "httpupgrade",
        "xhttp",
        "splithttp",
    ];
    const REALITY_TRANSPORTS: [&str; 5] = ["tcp", "raw", "grpc", "xhttp", "splithttp"];

    let network = server.network.trim().to_lowercase();
    if !XRAY_TRANSPORTS.contains(&network.as_str()) {
        return Err(ConfigError::Unsupported(format!(
            "транспорт «{}» не поддерживается Xray",
            server.network
        )));
    }
    if server.protocol.trim().to_lowercase() != "vless" {
        return Err(ConfigError::Unsupported(format!(
            "протокол «{}» не поддерживается, нужен vless",
            server.protocol
        )));
    }
    let security = server.security.trim().to_lowercase();
    if security == "reality" && !REALITY_TRANSPORTS.contains(&network.as_str()) {
        return Err(ConfigError::Unsupported(format!(
            "REALITY поверх транспорта «{}» не поддерживается",
            server.network
        )));
    }
    if !matches!(security.as_str(), "reality" | "tls" | "none" | "") {
        return Err(ConfigError::Unsupported(format!(
            "шифрование «{security}» не поддерживается"
        )));
    }
    if security == "reality" && server.public_key.is_empty() {
        return Err(ConfigError::Unsupported(
            "для REALITY нет публичного ключа".to_string(),
        ));
    }
    if server.port == 0 || server.uuid.is_empty() {
        return Err(ConfigError::Unsupported(
            "в записи нет порта или идентификатора".to_string(),
        ));
    }
    Ok(())
}

/// Адрес, к которому подключается ядро.
///
/// Берётся сохранённое поле `address` — ровно то, что записано в подписке.
/// Вычислять адрес из `host`/`sni` нельзя: `host` — это HTTP Host для
/// маскировки, он часто указывает на чужой сайт, а `sni` — имя для TLS.
/// Подключение к ним увело бы трафик не на тот сервер.
pub fn dial_address(server: &RawServer) -> String {
    let address = server.address.trim();
    if !address.is_empty() {
        return address.to_string();
    }
    server
        .host
        .iter()
        .find(|h| !h.trim().is_empty())
        .cloned()
        .or_else(|| {
            if server.sni.trim().is_empty() {
                None
            } else {
                Some(server.sni.clone())
            }
        })
        .unwrap_or_default()
}

/// Первое значение параметра ссылки подписки.
fn param_value<'a>(server: &'a RawServer, key: &str) -> Option<&'a str> {
    server
        .params
        .iter()
        .find(|(k, _)| k == key)
        .and_then(|(_, values)| values.first())
        .map(|v| v.trim())
        .filter(|v| !v.is_empty())
}

/// Транспортные настройки потока.
///
/// Фрагментация TLS (finalmask) сюда НЕ попадает намеренно. Проверено живым
/// прогоном: фрагментация tlshello 10–20 байт ломает REALITY-рукопожатие
/// (соединение висело 20 с), а где всё же вставало — замедляла первый запрос
/// с 392 до 2313 мс. Провайдер рукопожатие не режет, обходить нечего.
fn stream_settings(server: &RawServer) -> Value {
    let network = xray_transport(&server.network);
    let security = server.security.trim().to_lowercase();
    let mut stream = Map::new();
    stream.insert("network".into(), json!(network));
    stream.insert("security".into(), json!(security));

    match security.as_str() {
        "tls" => {
            let mut tls = Map::new();
            if !server.sni.is_empty() {
                tls.insert("serverName".into(), json!(server.sni));
            }
            if !server.alpn.is_empty() {
                tls.insert("alpn".into(), json!(server.alpn));
            }
            if !server.fingerprint.is_empty() {
                tls.insert("fingerprint".into(), json!(server.fingerprint));
            }
            stream.insert("tlsSettings".into(), Value::Object(tls));
        }
        "reality" => {
            let mut reality = Map::new();
            reality.insert("serverName".into(), json!(server.sni));
            reality.insert("publicKey".into(), json!(server.public_key));
            if !server.short_id.is_empty() {
                reality.insert("shortId".into(), json!(server.short_id));
            }
            if !server.spider_x.is_empty() {
                reality.insert("spiderX".into(), json!(server.spider_x));
            }
            if !server.fingerprint.is_empty() {
                reality.insert("fingerprint".into(), json!(server.fingerprint));
            }
            stream.insert("realitySettings".into(), Value::Object(reality));
        }
        _ => {}
    }

    let first_host = server
        .host
        .iter()
        .find(|h| !h.trim().is_empty())
        .cloned()
        .unwrap_or_default();

    match network.as_str() {
        "websocket" | "httpupgrade" => {
            let mut ws = Map::new();
            if !server.path.is_empty() {
                ws.insert("path".into(), json!(server.path));
            }
            if !first_host.is_empty() {
                ws.insert("host".into(), json!(first_host));
            }
            let key = if network == "websocket" {
                "wsSettings"
            } else {
                "httpupgradeSettings"
            };
            stream.insert(key.into(), Value::Object(ws));
        }
        "grpc" => {
            stream.insert(
                "grpcSettings".into(),
                json!({"serviceName": server.service_name, "multiMode": false}),
            );
        }
        "xhttp" => {
            let mut xh = Map::new();
            if !server.path.is_empty() {
                xh.insert("path".into(), json!(server.path));
            }
            if !first_host.is_empty() {
                xh.insert("host".into(), json!(first_host));
            }
            if let Some(mode) = param_value(server, "mode") {
                xh.insert("mode".into(), json!(mode));
            }
            if let Some(extra) = param_value(server, "extra") {
                if let Ok(parsed) = serde_json::from_str::<Value>(extra) {
                    xh.insert("extra".into(), parsed);
                }
            }
            stream.insert("xhttpSettings".into(), Value::Object(xh));
        }
        _ => {}
    }

    Value::Object(stream)
}

/// Свести домен к базовому: срезать `www.` и `*.`.
///
/// `domain:example.ru` покрывает сам домен и поддомены. Если оставить
/// `domain:www.example.ru`, то `example.ru` под правило не попадёт: проверено
/// живым прогоном — поддомен шёл direct, сам домен уходил в proxy.
fn base_domain(value: &str) -> String {
    let mut candidate = value.trim().to_lowercase();
    candidate = candidate.trim_end_matches('.').to_string();
    if let Some(rest) = candidate.strip_prefix("*.") {
        candidate = rest.trim_end_matches('.').to_string();
    }
    if let Some(rest) = candidate.strip_prefix("www.") {
        candidate = rest.to_string();
    }
    candidate
}

/// Путь процесса приводится к прямым слэшам: Xray сравнивает так и на Windows.
fn normalize_process_pattern(value: &str) -> String {
    let mut candidate = value.trim().replace('\\', "/");
    while candidate.contains("//") {
        candidate = candidate.replace("//", "/");
    }
    candidate
}

fn tun_inbound(outbound_interface: &str) -> Value {
    json!({
        "tag": "tun-in",
        "protocol": "tun",
        "settings": {
            "name": TUN_INTERFACE_NAME,
            "desc": "LocalVPN",
            "mtu": 1500,
            "gateway": [TUN_GATEWAY],
            "dns": [TUN_DNS],
            // Весь IPv4 уходит в туннель.
            "autoSystemRoutingTable": ["0.0.0.0/0"],
            // Исходящие Xray привязываются к физическому интерфейсу, иначе
            // вернулись бы в TUN. Значение "auto" на практике выбрало WAN
            // Miniport и образовало петлю — имя передаётся явно.
            "autoOutboundsInterface": outbound_interface,
            // Закрывает утечку DNS мимо туннеля и IPv6 без маршрута.
            "autoSystemWfpBlockLeak": ["dns", "misconfigtun"],
        },
        // Без sniffing в TUN виден только IP, и domain-правила не совпадут:
        // имя сайта берётся из TLS Server Name и HTTP Host.
        "sniffing": {"enabled": true, "destOverride": ["http", "tls", "quic"]},
    })
}

fn http_inbound(port: u16) -> Value {
    json!({
        "tag": "http-in",
        "protocol": "http",
        "listen": "127.0.0.1",
        "port": port,
        "settings": {"auth": "noauth", "udp": true},
        // Без sniffing domain-правила не совпадут: в HTTP-прокси виден Host,
        // но не имя при CONNECT, если не разобрать TLS Server Name.
        "sniffing": {"enabled": true, "destOverride": ["http", "tls", "quic"]},
    })
}

/// Собрать конфигурацию Xray.
pub fn generate(server: &RawServer, options: &ConfigOptions) -> Result<Value, ConfigError> {
    supports_xray(server)?;

    for (port, label) in [(options.socks_port, "SOCKS"), (options.http_port, "HTTP")] {
        if port == 0 {
            return Err(ConfigError::Invalid(format!("порт {label} нулевой")));
        }
        if RESERVED_PORTS.contains(&port) {
            return Err(ConfigError::Invalid(format!(
                "порт {label} {port} зарезервирован и запрещён"
            )));
        }
    }
    if options.socks_port == options.http_port {
        return Err(ConfigError::Invalid(
            "порты SOCKS и HTTP совпадают".to_string(),
        ));
    }
    if options.tun && options.tun_interface.as_deref().unwrap_or("").is_empty() {
        return Err(ConfigError::Invalid(
            "для TUN нужно явное имя физического интерфейса".to_string(),
        ));
    }

    let mut settings = Map::new();
    settings.insert("address".into(), json!(dial_address(server)));
    settings.insert("port".into(), json!(server.port));
    settings.insert("id".into(), json!(server.uuid));
    settings.insert(
        "encryption".into(),
        json!(if server.encryption.is_empty() {
            "none"
        } else {
            &server.encryption
        }),
    );
    if !server.flow.is_empty() {
        settings.insert("flow".into(), json!(server.flow));
    }

    let mut rules = vec![json!({
        "type": "field",
        "ip": ["127.0.0.0/8", "::1/128"],
        "outboundTag": "direct",
    })];

    // Российские сайты напрямую: готовый список доменов из geosite.dat.
    // Маркетплейсы и банки тянут ресурсы с десятков служебных доменов —
    // перечислять их вручную бессмысленно.
    if options.direct_ru {
        rules.push(json!({
            "type": "field",
            "domain": [RU_DOMAINS_TAG],
            "outboundTag": "direct",
        }));
    }

    // Порядок важен: домены проверяются до IP, иначе после резолва
    // IP-правило перехватит уже распознанный домен.
    let domains: Vec<String> = options
        .domain_exclusions
        .iter()
        .map(|d| base_domain(d))
        .filter(|d| !d.is_empty())
        .map(|d| format!("domain:{d}"))
        .collect::<std::collections::BTreeSet<_>>()
        .into_iter()
        .collect();
    if !domains.is_empty() {
        rules.push(json!({"type": "field", "domain": domains, "outboundTag": "direct"}));
    }

    let ips: Vec<String> = options
        .ip_exclusions
        .iter()
        .map(|s| s.trim().to_string())
        .filter(|s| !s.is_empty())
        .collect::<std::collections::BTreeSet<_>>()
        .into_iter()
        .collect();
    if !ips.is_empty() {
        rules.push(json!({"type": "field", "ip": ips, "outboundTag": "direct"}));
    }

    let processes: Vec<String> = options
        .process_exclusions
        .iter()
        .map(|p| normalize_process_pattern(p))
        .filter(|p| !p.is_empty())
        .collect();
    if !processes.is_empty() {
        rules.push(json!({"type": "field", "process": processes, "outboundTag": "direct"}));
    }

    let mut inbounds = vec![json!({
        "tag": "socks-in",
        "protocol": "socks",
        "listen": "127.0.0.1",
        "port": options.socks_port,
        "settings": {"auth": "noauth", "udp": true, "ip": "127.0.0.1"},
        "sniffing": {"enabled": true, "destOverride": ["http", "tls", "quic"]},
    })];
    inbounds.push(http_inbound(options.http_port));
    if options.tun {
        let interface = options.tun_interface.as_deref().unwrap_or_default();
        inbounds.push(tun_inbound(interface));
    }

    Ok(json!({
        "log": {"loglevel": "warning"},
        "inbounds": inbounds,
        "outbounds": [
            {
                "tag": "proxy",
                "protocol": "vless",
                "settings": settings,
                "streamSettings": stream_settings(server),
            },
            {"tag": "direct", "protocol": "freedom", "settings": {}},
            {"tag": "block", "protocol": "blackhole", "settings": {}},
        ],
        "routing": {"domainStrategy": "IPIfNonMatch", "rules": rules},
    }))
}

#[cfg(test)]
mod tests {
    use super::*;

    fn sample() -> RawServer {
        RawServer {
            name: "Тест".into(),
            host: vec!["node1.example.net".into()],
            port: 443,
            protocol: "vless".into(),
            network: "tcp".into(),
            security: "reality".into(),
            sni: "node1.example.net".into(),
            flow: "xtls-rprx-vision".into(),
            source_index: 0,
            uuid: "00000000-0000-0000-0000-000000000000".into(),
            public_key: "PUBLICKEY".into(),
            short_id: "abcd".into(),
            fingerprint: "chrome".into(),
            spider_x: "/".into(),
            encryption: "none".into(),
            packet_encoding: String::new(),
            path: String::new(),
            service_name: String::new(),
            alpn: vec![],
            params: vec![],
            address: String::new(),
        }
    }

    #[test]
    fn reality_config_has_expected_shape() {
        let cfg = generate(&sample(), &ConfigOptions::default()).expect("конфиг");
        assert_eq!(cfg["outbounds"][0]["protocol"], "vless");
        assert_eq!(cfg["outbounds"][0]["settings"]["flow"], "xtls-rprx-vision");
        assert_eq!(
            cfg["outbounds"][0]["streamSettings"]["realitySettings"]["publicKey"],
            "PUBLICKEY"
        );
        assert_eq!(cfg["inbounds"][0]["port"], 18765);
        assert_eq!(cfg["routing"]["domainStrategy"], "IPIfNonMatch");
    }

    #[test]
    fn finalmask_never_reaches_the_config() {
        // fragment tlshello ломал REALITY: конфиг не должен содержать fm.
        let mut server = sample();
        server.params = vec![("fm".into(), vec!["tlshello".into()])];
        let text = generate(&server, &ConfigOptions::default())
            .unwrap()
            .to_string();
        assert!(!text.contains("tlshello"), "finalmask просочился в конфиг");
        assert!(!text.contains("\"fm\""));
    }

    #[test]
    fn reserved_ports_are_rejected() {
        let opts = ConfigOptions {
            socks_port: 10808,
            ..ConfigOptions::default()
        };
        let err = generate(&sample(), &opts).unwrap_err();
        assert!(format!("{err}").contains("10808"));
    }

    #[test]
    fn tun_requires_interface() {
        let mut opts = ConfigOptions {
            tun: true,
            ..ConfigOptions::default()
        };
        let err = generate(&sample(), &opts).unwrap_err();
        assert!(format!("{err}").contains("интерфейс"));

        opts.tun_interface = Some("Ethernet".into());
        let cfg = generate(&sample(), &opts).unwrap();
        let tun = cfg["inbounds"]
            .as_array()
            .unwrap()
            .iter()
            .find(|i| i["protocol"] == "tun")
            .expect("tun-in");
        assert_eq!(tun["settings"]["autoOutboundsInterface"], "Ethernet");
        assert_eq!(tun["settings"]["name"], "lvpn-tun");
    }

    #[test]
    fn process_patterns_use_forward_slashes() {
        let opts = ConfigOptions {
            process_exclusions: vec![r"C:\Program Files\SomeApp\app.exe".into()],
            ..ConfigOptions::default()
        };
        let cfg = generate(&sample(), &opts).unwrap();
        let rules = cfg["routing"]["rules"].as_array().unwrap();
        let rule = rules
            .iter()
            .find(|r| r["process"].is_array())
            .expect("process-правило");
        assert_eq!(rule["process"][0], "C:/Program Files/SomeApp/app.exe");
    }

    #[test]
    fn domain_rule_covers_bare_domain() {
        let opts = ConfigOptions {
            domain_exclusions: vec!["www.example.ru".into(), "*.example.org".into()],
            ..ConfigOptions::default()
        };
        let cfg = generate(&sample(), &opts).unwrap();
        let text = cfg["routing"]["rules"].to_string();
        assert!(
            text.contains("domain:example.ru"),
            "нет базового домена: {text}"
        );
        assert!(!text.contains("domain:www.example.ru"));
        assert!(text.contains("domain:example.org"));
    }

    #[test]
    fn direct_ru_is_a_geosite_rule_not_geoip() {
        // На Xray 26.12.22 geoip:ru не работает, работает geosite:category-ru.
        let cfg = generate(&sample(), &ConfigOptions::default()).unwrap();
        let text = cfg["routing"]["rules"].to_string();
        assert!(text.contains("geosite:category-ru"));
        assert!(!text.contains("geoip:ru"));
    }

    #[test]
    fn address_falls_back_to_sni_when_host_is_empty() {
        let mut server = sample();
        server.host = vec![];
        let cfg = generate(&server, &ConfigOptions::default()).unwrap();
        assert_eq!(
            cfg["outbounds"][0]["settings"]["address"],
            "node1.example.net"
        );
    }

    #[test]
    fn dial_address_prefers_saved_address_over_host_and_sni() {
        // host — HTTP Host для маскировки, sni — имя TLS. Подключаться нужно
        // к сохранённому адресу, иначе трафик уйдёт не на тот сервер.
        let mut server = sample();
        server.address = "real.example.net".into();
        server.host = vec!["camouflage.example.com".into()];
        server.sni = "sni.example.org".into();
        let cfg = generate(&server, &ConfigOptions::default()).unwrap();
        assert_eq!(
            cfg["outbounds"][0]["settings"]["address"],
            "real.example.net"
        );
    }

    #[test]
    fn unsupported_transport_is_rejected_before_start() {
        let mut server = sample();
        server.network = "quic".into();
        assert!(generate(&server, &ConfigOptions::default()).is_err());
    }

    #[test]
    fn xhttp_gets_mode_and_path() {
        let mut server = sample();
        server.network = "xhttp".into();
        server.path = "/path".into();
        server.params = vec![("mode".into(), vec!["packet-up".into()])];
        let cfg = generate(&server, &ConfigOptions::default()).unwrap();
        let xh = &cfg["outbounds"][0]["streamSettings"]["xhttpSettings"];
        assert_eq!(xh["mode"], "packet-up");
        assert_eq!(xh["path"], "/path");
    }
}
