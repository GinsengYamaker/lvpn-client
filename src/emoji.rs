//! Иконки стран и признаков вместо эмодзи.
//!
//! Почему не эмодзи-шрифт: флаг в Unicode — это ДВА символа (🇩🇪 = U+1F1E9 +
//! U+1F1EA), которые шрифт склеивает в один глиф через GSUB-лигатуру. egui не
//! делает shaping, поэтому склейка не происходит никогда, и флаг рисуется
//! двумя пустыми квадратами. Проверено живым прогоном: эмодзи-шрифт подключён
//! верно (попадает в цепочку), COLR-глифы есть, но результата нет. Поэтому
//! иконки рисуются заранее в PNG и грузятся как текстуры — вид стабильный и не
//! зависит от возможностей текстового стека.

use std::collections::HashMap;

use eframe::egui;

/// Ключ иконки для записи подписки.
///
/// Эмодзи из имени сервера разбираются по кодам, а не по тексту: в подписке
/// они приходят именно символами, и сопоставление по коду надёжнее.
pub fn icon_key(name: &str) -> &'static str {
    // Сначала страна по флагу (два региональных индикатора).
    let chars: Vec<char> = name.chars().collect();
    for window in chars.windows(2) {
        if let (Some(a), Some(b)) = (region_code(window[0]), region_code(window[1])) {
            let code = format!("{a}{b}");
            let key = match code.as_str() {
                "DE" => "de",
                "EE" => "ee",
                "NL" => "nl",
                "PL" => "pl",
                "KZ" => "kz",
                "US" => "us",
                "CA" => "ca",
                "JP" => "jp",
                "BY" => "by",
                "LV" => "lv",
                "IT" => "it",
                "FI" => "fi",
                "SE" => "se",
                "RU" => "ru",
                "LT" => "lt",
                "FR" => "fr",
                _ => "",
            };
            if !key.is_empty() {
                return key;
            }
        }
    }

    // Признак внутри имени.
    if name.contains('\u{1F310}') || name.contains("WiFi") {
        return "globe";
    }
    if name.contains('\u{1F535}') || name.contains("MLTE") {
        return "blue";
    }
    if name.contains('\u{26A1}') || name.contains("LTE") {
        return "bolt";
    }
    if name.contains('\u{2B50}') {
        return "star";
    }
    if name.contains('\u{2B07}') {
        return "down";
    }
    "unknown"
}

/// Убрать эмодзи из имени: иконка уже показывает страну и признак.
pub fn strip(name: &str) -> String {
    let cleaned: String = name
        .chars()
        .filter(|ch| {
            let cp = *ch as u32;
            !(matches!(cp,
                0x1F1E6..=0x1F1FF   // флаги
                | 0x1F300..=0x1FAFF // пиктограммы
                | 0x2600..=0x27BF   // разное
                | 0x2B00..=0x2BFF   // стрелки, звёзды (включая 0x2B50)
                | 0xFE0F
                | 0x200D)
                || cp == 0x2B50)
        })
        .collect();
    // схлопнуть пробелы, оставшиеся от вырезанных символов
    cleaned.split_whitespace().collect::<Vec<_>>().join(" ")
}

/// Номер страны из регионального индикатора (U+1F1E6..U+1F1FF → A..Z).
fn region_code(ch: char) -> Option<char> {
    let cp = ch as u32;
    if (0x1F1E6..=0x1F1FF).contains(&cp) {
        char::from_u32('A' as u32 + (cp - 0x1F1E6))
    } else {
        None
    }
}

/// Кэш текстур: файлы читаются один раз.
#[derive(Default)]
pub struct EmojiIcons {
    textures: HashMap<&'static str, egui::TextureHandle>,
}

impl EmojiIcons {
    /// Загрузить все иконки из папки assets/emoji.
    pub fn load(ctx: &egui::Context) -> Self {
        let mut textures = HashMap::new();
        for key in [
            "de", "ee", "nl", "pl", "kz", "us", "ca", "jp", "by", "lv", "it", "fi", "se", "ru",
            "lt", "fr", "globe", "bolt", "star", "blue", "down", "unknown",
        ] {
            let path = crate::asset(&format!("emoji/{key}.png"));
            let Ok(image) = image::open(&path) else {
                continue;
            };
            let rgba = image.to_rgba8();
            let (w, h) = rgba.dimensions();
            let color =
                egui::ColorImage::from_rgba_unmultiplied([w as usize, h as usize], rgba.as_raw());
            let handle =
                ctx.load_texture(format!("emoji_{key}"), color, egui::TextureOptions::LINEAR);
            textures.insert(key, handle);
        }
        EmojiIcons { textures }
    }

    /// Текстура для записи сервера.
    pub fn get(&self, key: &str) -> Option<&egui::TextureHandle> {
        self.textures.get(key)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn flag_gives_country_key() {
        // 🇩🇪 🌐 WiFi доступ
        assert_eq!(icon_key("\u{1F1E9}\u{1F1EA} \u{1F310} WiFi доступ"), "de");
        assert_eq!(icon_key("\u{1F1EA}\u{1F1EA} Эстония"), "ee");
        assert_eq!(icon_key("\u{1F1F0}\u{1F1FF} ⭐️Казахастан"), "kz");
        assert_eq!(icon_key("\u{1F1FA}\u{1F1F8} ⭐️США"), "us");
        assert_eq!(icon_key("\u{1F1E7}\u{1F1FE}⭐️ Беларусь"), "by");
    }

    #[test]
    fn marker_decides_when_no_flag() {
        assert_eq!(icon_key("\u{1F535} MLTE 3"), "blue");
        assert_eq!(icon_key("\u{26A1} LTE №1"), "bolt");
        assert_eq!(icon_key("\u{2B50} Латвия"), "star");
        assert_eq!(icon_key("Непонятный сервер"), "unknown");
    }

    #[test]
    fn wifi_gets_globe_without_emoji() {
        assert_eq!(icon_key("\u{1F1E9}\u{1F1EA} WiFi доступ"), "de");
        assert_eq!(icon_key("WiFi доступ"), "globe");
    }
}
