//! Making this program open `.asice` and `.p7s` files in the system.
//!
//! macOS gives files only to application bundles, while cargo builds a bare program. So the
//! bundle is assembled here, in the applications folder of the user. Other systems are not
//! supported yet.
use super::{Error, Result, library::sha256, system};
use std::{
    fs,
    path::{Path, PathBuf},
    process::Command,
};

/// Extensions of signed files. The first one of a type gives it a name.
pub const EXTENSIONS: [&str; 3] = ["asice", "asics", "p7s"];
const BUNDLE: &str = "КЕП Документи.app";
const BUNDLE_ID: &str = "ua.kep.ua-kep-gpui";
const PROGRAM: &str = "ua-kep-gpui";
/// Drawn by `native/icon/draw.swift`.
const ICON: &[u8] = include_bytes!("../../native/icon/icon.icns");

#[derive(Clone, Copy, Debug, Default, PartialEq, Eq)]
pub struct State {
    /// The bundle opens the files.
    pub registered: bool,
    /// The bundle holds another build of the program than the one running now.
    pub outdated: bool,
}

pub fn is_supported() -> bool {
    cfg!(target_os = "macos")
}

fn applications() -> Result<PathBuf> {
    Ok(directories::UserDirs::new().ok_or(Error::NoHome)?.home_dir().join("Applications"))
}

/// The bundle this program was started from.
fn own_bundle(program: &Path) -> Option<PathBuf> {
    let bundle = program.ancestors().nth(3)?;
    (bundle.extension()? == "app" && program.starts_with(bundle.join("Contents/MacOS")))
        .then(|| bundle.into())
}

fn program_of(bundle: &Path) -> PathBuf {
    bundle.join("Contents/MacOS").join(PROGRAM)
}

/// Without a bundle the Dock would show a blank icon. Call after the start.
pub fn show_icon() {
    if std::env::current_exe().is_ok_and(|program| own_bundle(&program).is_none()) {
        system::set_icon(ICON);
    }
}

/// Blocking: compares the programs byte by byte.
pub fn state() -> State {
    let current = || -> Result<State> {
        let program = std::env::current_exe()?;
        let own = own_bundle(&program);
        let bundle = own.clone().map_or_else(|| applications().map(|a| a.join(BUNDLE)), Ok)?;
        if !bundle.exists() {
            return Ok(State::default());
        }
        let outdated = own.is_none() && fingerprint(&bundle) != Some(sha256(&fs::read(program)?));
        Ok(State { registered: system::opens_files(&bundle, &EXTENSIONS), outdated })
    };
    if is_supported() { current().unwrap_or_default() } else { State::default() }
}

/// Signing changes the copied program, so the hash of the original is kept next to it.
fn fingerprint(bundle: &Path) -> Option<String> {
    fs::read_to_string(bundle.join("Contents/Resources/build.sha256")).ok()
}

/// Install the bundle if needed and make it open signed files. Blocking.
/// Returns the bundle if this program does not run from it.
pub fn register() -> Result<Option<PathBuf>> {
    let program = std::env::current_exe()?;
    let (bundle, new) = match own_bundle(&program) {
        Some(bundle) => (bundle, false),
        None => (install(&program, &applications()?)?, true),
    };
    system::open_files_with(&bundle, &EXTENSIONS)?;
    Ok(new.then_some(bundle))
}

/// Put a bundle with this program into the folder, replacing only an older one of its own.
pub fn install(program: &Path, folder: &Path) -> Result<PathBuf> {
    fs::create_dir_all(folder)?;
    let target = folder.join(BUNDLE);
    if target.exists() {
        let plist = fs::read_to_string(target.join("Contents/Info.plist")).unwrap_or_default();
        if !plist.contains(&format!("<string>{BUNDLE_ID}</string>")) {
            return Err(Error::Unavailable("У теці «Програми» вже є інша програма з назвою «КЕП Документи»"));
        }
    }
    // Assembled aside, so an interrupted copy never takes the place of a working program.
    let work = tempfile::Builder::new().prefix(".ua-kep-gpui-").tempdir_in(folder)?;
    let bundle = work.path().join(BUNDLE);
    fs::create_dir_all(bundle.join("Contents/MacOS"))?;
    fs::create_dir_all(bundle.join("Contents/Resources"))?;
    fs::write(bundle.join("Contents/Info.plist"), plist())?;
    fs::write(bundle.join("Contents/Resources/icon.icns"), ICON)?;
    fs::write(bundle.join("Contents/Resources/build.sha256"), sha256(&fs::read(program)?))?;
    fs::copy(program, program_of(&bundle))?;
    let signed = Command::new("/usr/bin/codesign").args(["--force", "--sign", "-"]).arg(&bundle).output()?;
    if !signed.status.success() {
        return Err(Error::Damaged(String::from_utf8_lossy(&signed.stderr).trim().to_owned()));
    }
    let old = work.path().join("old.app");
    if target.exists() {
        fs::rename(&target, &old)?;
    }
    if let Err(e) = fs::rename(&bundle, &target) {
        if old.exists() {
            fs::rename(&old, &target).ok();
        }
        return Err(e.into());
    }
    Ok(target)
}

fn plist() -> String {
    let kind = |id: &str, name: &str, extensions: &[&str], mime: &str| {
        let list: String = extensions.iter().map(|e| format!("<string>{e}</string>")).collect();
        let document = format!(
            "<dict><key>CFBundleTypeName</key><string>{name}</string>\
             <key>CFBundleTypeRole</key><string>Viewer</string>\
             <key>LSHandlerRank</key><string>Default</string>\
             <key>LSItemContentTypes</key><array><string>{id}</string></array></dict>\n"
        );
        let declared = format!(
            "<dict><key>UTTypeIdentifier</key><string>{id}</string>\
             <key>UTTypeDescription</key><string>{name}</string>\
             <key>UTTypeConformsTo</key><array><string>public.data</string></array>\
             <key>UTTypeTagSpecification</key><dict>\
             <key>public.filename-extension</key><array>{list}</array>\
             <key>public.mime-type</key><array><string>{mime}</string></array></dict></dict>\n"
        );
        (document, declared)
    };
    let asic =
        kind("ua.kep.asic", "Підписаний архів ASiC", &["asice", "asics"], "application/vnd.etsi.asic-e+zip");
    let cms = kind("ua.kep.p7s", "Електронний підпис", &["p7s"], "application/pkcs7-signature");
    format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0"><dict>
<key>CFBundleIdentifier</key><string>{BUNDLE_ID}</string>
<key>CFBundleName</key><string>КЕП Документи</string>
<key>CFBundleDisplayName</key><string>КЕП Документи</string>
<key>CFBundleExecutable</key><string>{PROGRAM}</string>
<key>CFBundleIconFile</key><string>icon</string>
<key>CFBundlePackageType</key><string>APPL</string>
<key>CFBundleShortVersionString</key><string>{version}</string>
<key>CFBundleVersion</key><string>{version}</string>
<key>CFBundleDevelopmentRegion</key><string>uk</string>
<key>LSMinimumSystemVersion</key><string>13.0</string>
<key>NSHighResolutionCapable</key><true/>
<key>CFBundleDocumentTypes</key><array>
{}{}</array>
<key>UTImportedTypeDeclarations</key><array>
{}{}</array>
</dict></plist>
"#,
        asic.0,
        cms.0,
        asic.1,
        cms.1,
        version = env!("CARGO_PKG_VERSION"),
    )
}

/// The path from a `file://` address the system sends when files are opened.
pub fn path_from_url(url: &str) -> Option<PathBuf> {
    let rest = url.strip_prefix("file://")?;
    let path = &rest[rest.find('/')?..];
    let mut bytes = vec![];
    let mut left = path.bytes();
    while let Some(byte) = left.next() {
        bytes.push(match byte {
            b'%' => {
                let code = [left.next()?, left.next()?];
                u8::from_str_radix(std::str::from_utf8(&code).ok()?, 16).ok()?
            }
            _ => byte,
        });
    }
    Some(String::from_utf8(bytes).ok()?.into())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn reads_addresses() {
        let path = path_from_url("file:///a/%D0%90%20%25.asice").unwrap();
        assert_eq!(path, Path::new("/a/А %.asice"));
        assert_eq!(path_from_url("file://localhost/a").unwrap(), Path::new("/a"));
        for bad in ["https://a/b", "file:///a%2", "file:///%FF", "file://"] {
            assert!(path_from_url(bad).is_none(), "{bad}");
        }
    }

    #[test]
    fn knows_its_bundle() {
        let program = Path::new("/x/A.app/Contents/MacOS/a");
        assert_eq!(own_bundle(program).unwrap(), Path::new("/x/A.app"));
        assert!(own_bundle(Path::new("/x/target/release/a")).is_none());
    }

    #[cfg(target_os = "macos")]
    #[test]
    fn installs_a_valid_bundle_and_respects_others() {
        let dir = tempfile::tempdir().unwrap();
        let program = std::env::current_exe().unwrap();
        let bundle = install(&program, dir.path()).unwrap();
        // Replaces its own older copy.
        assert_eq!(install(&program, dir.path()).unwrap(), bundle);
        assert_eq!(fs::read_dir(dir.path()).unwrap().count(), 1);
        assert_eq!(fingerprint(&bundle), Some(sha256(&fs::read(&program).unwrap())));
        let ok = |command: &mut Command| command.output().unwrap().status.success();
        assert!(ok(Command::new("/usr/bin/plutil").arg("-lint").arg(bundle.join("Contents/Info.plist"))));
        assert!(ok(Command::new("/usr/bin/codesign").arg("--verify").arg(&bundle)));
        assert_eq!(fs::read(bundle.join("Contents/Resources/icon.icns")).unwrap(), ICON);

        fs::write(bundle.join("Contents/Info.plist"), "<string>other</string>").unwrap();
        assert!(install(&program, dir.path()).is_err());
    }
}
