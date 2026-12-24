use ua_kep::Error as Kep;

pub type Result<T> = std::result::Result<T, Error>;

/// Messages are shown to the user as they are.
#[derive(Debug, thiserror::Error)]
pub enum Error {
    #[error("Не вдалося визначити теку для даних програми")]
    NoHome,
    #[error("Програму вже відкрито. Закрийте інше вікно і спробуйте ще раз")]
    AlreadyRunning,
    #[error("Помилка доступу до файлу: {0}")]
    Io(#[from] std::io::Error),
    #[error("Файл даних програми пошкоджено: {0}")]
    Damaged(String),
    #[error("Файл більший за 64 МБ")]
    TooLarge,
    #[error("Документ не знайдено у сховищі")]
    NoDocument,
    #[error("Неправильний пароль сховища або файл сховища пошкоджено")]
    VaultPassword,
    #[error("Пароль сховища має містити щонайменше {0} символів")]
    WeakPassword(usize),
    #[error("Не вдалося зашифрувати сховище")]
    Crypto,
    #[error("Цей ключ уже є у сховищі")]
    DuplicateKey,
    #[error("Ключ не знайдено у сховищі")]
    NoKey,
    #[error("Введіть пароль ключа")]
    KeyPassword,
    #[error("У файлі немає сертифікатів")]
    NoCertificates,
    #[error("Файл збережено після підписання іншим вмістом. Підпис не додано")]
    SelfCheck,
    #[error("{0}")]
    Unavailable(&'static str),
    #[error("Цієї теки вже немає")]
    NoFolder,
    #[error("Не вдалося відкрити засобами системи. Введіть пароль сховища")]
    SystemUnlock,
    #[error("Не вдалося завантажити: {0}")]
    Download(String),
    #[error("{}", explain(.0))]
    Kep(#[from] Kep),
}

fn explain(error: &Kep) -> String {
    match error {
        Kep::MissingCertificate | Kep::NoSigningCertificate => {
            "Немає сертифіката для цього ключа. Знайдіть його на сторінці ключів або додайте файл .cer чи .p7b".into()
        }
        Kep::ExpiredCertificate => "Строк дії сертифіката закінчився".into(),
        Kep::NotYetValid => "Сертифікат ще не почав діяти".into(),
        Kep::SigningUsage => "Цей сертифікат призначений не для підписання".into(),
        Kep::ContainerIntegrity | Kep::ProtectedKeyBag => {
            "Неправильний пароль ключа або файл ключа пошкоджено".into()
        }
        Kep::Key | Kep::KeyEncoding => "Не вдалося відкрити ключ. Перевірте пароль і файл ключа".into(),
        Kep::InvalidSignature => "Підпис не відповідає документу".into(),
        Kep::Revoked => "Сертифікат відкликано".into(),
        Kep::Unsupported => "Цей формат або алгоритм не підтримується".into(),
        Kep::Trust(reason) => format!("Не вдалося підтвердити довіру: {reason}"),
        Kep::Path(reason) => format!("Не вдалося перевірити ланцюжок сертифікатів: {reason}"),
        Kep::Package(reason) => format!("Архів ASiC не підтримується або пошкоджений: {reason}"),
        Kep::Der(_) => "Файл пошкоджено або це не підпис".into(),
        other => other.to_string(),
    }
}
