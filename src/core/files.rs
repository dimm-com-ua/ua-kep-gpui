//! File writes that never leave a half-written document or vault behind.
use super::{Error, Result};
use std::{fs, io::Write, path::Path};

/// Largest document the signature library accepts.
pub const MAX_FILE: u64 = 64 * 1024 * 1024;

/// Read a file the user picked, refusing oversized ones before loading them.
pub fn read(path: &Path) -> Result<Vec<u8>> {
    read_up_to(path, MAX_FILE)
}

pub fn read_up_to(path: &Path, limit: u64) -> Result<Vec<u8>> {
    if fs::metadata(path)?.len() > limit {
        return Err(Error::TooLarge);
    }
    Ok(fs::read(path)?)
}

/// Replace `path` in one step. The file is readable by the current user only.
pub fn write(path: &Path, bytes: &[u8]) -> Result<()> {
    let dir = path.parent().ok_or(Error::NoHome)?;
    fs::create_dir_all(dir)?;
    // Temporary files are created with mode 0600 on Unix and keep it when renamed.
    let mut file = tempfile::NamedTempFile::new_in(dir)?;
    file.write_all(bytes)?;
    file.as_file().sync_all()?;
    file.persist(path).map_err(|e| e.error)?;
    Ok(())
}

pub fn create_private_dir(path: &Path) -> Result<()> {
    fs::create_dir_all(path)?;
    #[cfg(unix)]
    {
        use std::os::unix::fs::PermissionsExt;
        fs::set_permissions(path, fs::Permissions::from_mode(0o700))?;
    }
    Ok(())
}

/// Move a file or folder to the system trash.
pub fn trash(path: &Path) -> Result<()> {
    // Tests must not fill the trash of the developer.
    if cfg!(test) {
        let removed = if path.is_dir() { fs::remove_dir_all(path) } else { fs::remove_file(path) };
        return Ok(removed?);
    }
    #[allow(unused_mut)]
    let mut context = trash::TrashContext::new();
    #[cfg(target_os = "macos")]
    {
        use trash::macos::{DeleteMethod, TrashContextExtMacos};
        // The default asks Finder and needs an automation permission.
        context.set_delete_method(DeleteMethod::NsFileManager);
    }
    context.delete(path).map_err(|e| Error::Io(std::io::Error::other(e.to_string())))
}

/// A plain file name that is safe on macOS, Windows and Linux.
pub fn safe_name(name: &str) -> String {
    let clean: String = name
        .chars()
        .map(|c| match c {
            '/' | '\\' | ':' | '*' | '?' | '"' | '<' | '>' | '|' => '_',
            c if c.is_control() => '_',
            c => c,
        })
        .collect();
    // A leading dot would hide the file.
    let mut clean = clean.trim().trim_start_matches('.').to_owned();
    // File systems limit a name to 255 bytes. Leave room for ".p7s" and "(2)".
    while clean.len() > 200 {
        let dot = clean.rfind('.').filter(|d| clean.len() - d <= 16);
        let cut = clean[..dot.unwrap_or(clean.len())].char_indices().next_back().map_or(0, |(i, _)| i);
        let next = clean[cut..].chars().next().map_or(0, char::len_utf8);
        clean.replace_range(cut..cut + next, "");
    }
    if clean.is_empty() { "document".into() } else { clean }
}

/// ASiC-E accepts only plain ASCII names, so Ukrainian ones are transliterated
/// by the rules of the Cabinet of Ministers (resolution 55 of 2010).
pub fn ascii_name(name: &str) -> String {
    let mut out = String::new();
    let mut word_start = true;
    let mut previous = ' ';
    for c in name.chars() {
        let lower = c.to_lowercase().next().unwrap_or(c);
        let latin = match lower {
            'а' => "a",
            'б' => "b",
            'в' => "v",
            'г' if previous == 'з' => "gh",
            'г' => "h",
            'ґ' => "g",
            'д' => "d",
            'е' => "e",
            'є' => {
                if word_start {
                    "ye"
                } else {
                    "ie"
                }
            }
            'ж' => "zh",
            'з' => "z",
            'и' => "y",
            'і' => "i",
            'ї' => {
                if word_start {
                    "yi"
                } else {
                    "i"
                }
            }
            'й' => {
                if word_start {
                    "y"
                } else {
                    "i"
                }
            }
            'к' => "k",
            'л' => "l",
            'м' => "m",
            'н' => "n",
            'о' => "o",
            'п' => "p",
            'р' => "r",
            'с' => "s",
            'т' => "t",
            'у' => "u",
            'ф' => "f",
            'х' => "kh",
            'ц' => "ts",
            'ч' => "ch",
            'ш' => "sh",
            'щ' => "shch",
            'ю' => {
                if word_start {
                    "yu"
                } else {
                    "iu"
                }
            }
            'я' => {
                if word_start {
                    "ya"
                } else {
                    "ia"
                }
            }
            'ь' | '\'' | '’' | 'ʼ' => "",
            'ы' => "y",
            'э' => "e",
            'ё' => "e",
            'ъ' => "",
            _ => {
                let keep = c.is_ascii_alphanumeric() || "_-.~".contains(c);
                out.push(if keep { c } else { '_' });
                word_start = !c.is_alphanumeric();
                previous = lower;
                continue;
            }
        };
        let mut letters = latin.chars();
        if c != lower
            && let Some(first) = letters.next()
        {
            out.push(first.to_ascii_uppercase());
        }
        out.extend(letters);
        word_start = false;
        previous = lower;
    }
    let out = out.trim_start_matches('.');
    if out.is_empty() { "document".into() } else { out.into() }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn names_are_safe() {
        assert_eq!(safe_name("../../etc/passwd"), "_.._etc_passwd");
        assert_eq!(safe_name("  .hidden "), "hidden");
        assert_eq!(safe_name(""), "document");
        assert_eq!(safe_name("Договір №5.pdf"), "Договір №5.pdf");
        let long = safe_name(&format!("{}.pdf", "ї".repeat(300)));
        assert!(long.len() <= 200 && long.ends_with(".pdf"));
    }

    #[test]
    fn ukrainian_names_become_latin() {
        assert_eq!(ascii_name("Договір.pdf"), "Dohovir.pdf");
        assert_eq!(ascii_name("Згода Юрія.pdf"), "Zghoda_Yuriia.pdf");
        assert_eq!(ascii_name("Їжак і щастя"), "Yizhak_i_shchastia");
        assert_eq!(ascii_name("act-1.txt"), "act-1.txt");
        assert!(ascii_name("рахунок №7 (копія).xml").is_ascii());
    }
}
