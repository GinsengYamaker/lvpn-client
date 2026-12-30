//! Чтение DPAPI-контейнеров клиента.
//!
//! Конверт — JSON `{version, kind, description, ciphertext(base64)}`, внутри
//! `CryptProtectData`. Ключ привязан к пользователю Windows, поэтому контейнер
//! нельзя расшифровать под другой учётной записью или на другой машине.

use base64::{engine::general_purpose::STANDARD as B64, Engine};
use serde::Deserialize;
use windows::Win32::Foundation::{LocalFree, HLOCAL};
use windows::Win32::Security::Cryptography::{
    CryptProtectData, CryptUnprotectData, CRYPTPROTECT_UI_FORBIDDEN, CRYPT_INTEGER_BLOB,
};

#[derive(Debug)]
pub enum SecretError {
    /// Файла нет — это штатное состояние, а не сбой.
    NotFound,
    Io(String),
    Format(String),
    Windows(String),
}

impl std::fmt::Display for SecretError {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        match self {
            SecretError::NotFound => write!(f, "файл не найден"),
            SecretError::Io(m) => write!(f, "файл недоступен: {m}"),
            SecretError::Format(m) => write!(f, "неверный формат контейнера: {m}"),
            SecretError::Windows(m) => write!(f, "ошибка Windows: {m}"),
        }
    }
}

/// Ошибку чтения приводим к типу: «нет файла» отделяем от сбоя доступа.
fn read_error(error: std::io::Error) -> SecretError {
    if error.kind() == std::io::ErrorKind::NotFound {
        SecretError::NotFound
    } else {
        SecretError::Io(error.to_string())
    }
}

#[derive(Deserialize)]
struct Envelope {
    version: u32,
    kind: String,
    #[serde(default)]
    #[allow(dead_code)]
    description: String,
    ciphertext: String,
}

/// Расшифровать DPAPI-блок (сырые байты из-под CryptProtectData).
pub fn unprotect(encrypted: &[u8]) -> Result<Vec<u8>, SecretError> {
    let input = CRYPT_INTEGER_BLOB {
        cbData: encrypted.len() as u32,
        pbData: encrypted.as_ptr() as *mut u8,
    };
    let mut output = CRYPT_INTEGER_BLOB::default();

    unsafe {
        CryptUnprotectData(
            &input,
            None,
            None,
            None,
            None,
            CRYPTPROTECT_UI_FORBIDDEN,
            &mut output,
        )
        .map_err(|e| SecretError::Windows(format!("CryptUnprotectData: {e}")))?;

        let slice = std::slice::from_raw_parts(output.pbData, output.cbData as usize).to_vec();
        let _ = LocalFree(Some(HLOCAL(output.pbData as *mut core::ffi::c_void)));
        Ok(slice)
    }
}

/// Зашифровать данные тем же ключом пользователя.
/// Нужен для записи настроек — понадобится при переносе управления ядром.
pub fn protect(plain: &[u8], description: &str) -> Result<Vec<u8>, SecretError> {
    let desc: Vec<u16> = description
        .encode_utf16()
        .chain(std::iter::once(0))
        .collect();
    let input = CRYPT_INTEGER_BLOB {
        cbData: plain.len() as u32,
        pbData: plain.as_ptr() as *mut u8,
    };
    let desc_blob = CRYPT_INTEGER_BLOB {
        cbData: (desc.len() * 2) as u32,
        pbData: desc.as_ptr() as *mut u8,
    };
    let mut output = CRYPT_INTEGER_BLOB::default();

    unsafe {
        CryptProtectData(
            &input,
            windows::core::PCWSTR(desc.as_ptr()),
            None,
            None,
            None,
            CRYPTPROTECT_UI_FORBIDDEN,
            &mut output,
        )
        .map_err(|e| SecretError::Windows(format!("CryptProtectData: {e}")))?;

        let slice = std::slice::from_raw_parts(output.pbData, output.cbData as usize).to_vec();
        let _ = LocalFree(Some(HLOCAL(output.pbData as *mut core::ffi::c_void)));
        let _ = desc_blob.cbData;
        Ok(slice)
    }
}

/// Записать данные в DPAPI-контейнер принятого формата.
///
/// Запись атомарная: сначала временный файл рядом, затем `rename`. Прямой
/// `write` оставлял усечённый контейнер при сбое питания или нехватке места,
/// и после этого подписка «пропадала» без возможности восстановления.
pub fn save_bytes(
    path: &std::path::Path,
    data: &[u8],
    description: &str,
) -> Result<(), SecretError> {
    let encrypted = protect(data, description)?;
    let envelope = serde_json::json!({
        "version": 1,
        "kind": "dpapi-user-v1",
        "description": description,
        "ciphertext": B64.encode(&encrypted),
    });
    if let Some(parent) = path.parent() {
        std::fs::create_dir_all(parent).map_err(|e| SecretError::Io(e.to_string()))?;
    }
    let text = serde_json::to_vec(&envelope).map_err(|e| SecretError::Format(e.to_string()))?;

    // Уникальное временное имя: два потока не должны писать в один файл.
    let stamp = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_nanos())
        .unwrap_or(0);
    let tmp = path.with_extension(format!("tmp-{}-{stamp}", std::process::id()));
    std::fs::write(&tmp, &text).map_err(|e| SecretError::Io(e.to_string()))?;
    if let Err(e) = std::fs::rename(&tmp, path) {
        let _ = std::fs::remove_file(&tmp);
        return Err(SecretError::Io(e.to_string()));
    }
    Ok(())
}

/// Прочитать контейнер и вернуть сырые расшифрованные байты.
pub fn load_bytes(path: &std::path::Path) -> Result<Vec<u8>, SecretError> {
    let raw = std::fs::read_to_string(path).map_err(read_error)?;
    let envelope: Envelope =
        serde_json::from_str(&raw).map_err(|e| SecretError::Format(e.to_string()))?;
    if envelope.version != 1 || envelope.kind != "dpapi-user-v1" {
        return Err(SecretError::Format(
            "неподдерживаемый контейнер".to_string(),
        ));
    }
    let encrypted = B64
        .decode(&envelope.ciphertext)
        .map_err(|e| SecretError::Format(e.to_string()))?;
    unprotect(&encrypted)
}

/// Прочитать JSON-контейнер клиента и расшифровать его.
pub fn load_json<T: for<'de> Deserialize<'de>>(path: &std::path::Path) -> Result<T, SecretError> {
    let raw = std::fs::read_to_string(path).map_err(read_error)?;
    let envelope: Envelope =
        serde_json::from_str(&raw).map_err(|e| SecretError::Format(e.to_string()))?;

    if envelope.version != 1 || envelope.kind != "dpapi-user-v1" {
        return Err(SecretError::Format(format!(
            "неподдерживаемый контейнер: version={} kind={}",
            envelope.version, envelope.kind
        )));
    }

    let encrypted = B64
        .decode(&envelope.ciphertext)
        .map_err(|e| SecretError::Format(e.to_string()))?;
    let plain = unprotect(&encrypted)?;

    serde_json::from_slice(&plain).map_err(|e| SecretError::Format(e.to_string()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn roundtrip_protect_unprotect() {
        let data = b"proverka kirillicy: Privet, mir";
        let enc = protect(data, "test").expect("protect");
        let dec = unprotect(&enc).expect("unprotect");
        assert_eq!(&dec, data);
    }
}
