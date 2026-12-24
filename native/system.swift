// Access to the system lock from Rust: Secure Enclave with Touch ID, and screen lock events.
//
// The vault key is encrypted to a key that lives in the Secure Enclave and works only after
// macOS has checked the user. So the check cannot be skipped by changing this program.
import AppKit
import CryptoKit
import Foundation
import LocalAuthentication
import Security
import UniformTypeIdentifiers

private let info = Data("ua-kep-gpui vault key v1".utf8)

private enum Code: Int32 {
    case failed = -1
    case cancelled = -2
    case unavailable = -3
}

/// 0: not available, 1: only the password of the Mac, 2: Touch ID too.
@_cdecl("kep_system_kind")
public func systemKind() -> Int32 {
    let context = LAContext()
    guard SecureEnclave.isAvailable, context.canEvaluatePolicy(.deviceOwnerAuthentication, error: nil) else {
        return 0
    }
    return context.canEvaluatePolicy(.deviceOwnerAuthenticationWithBiometrics, error: nil) ? 2 : 1
}

private func symmetric(_ secret: SharedSecret, _ ephemeral: Data) -> SymmetricKey {
    secret.hkdfDerivedSymmetricKey(using: SHA256.self, salt: ephemeral, sharedInfo: info, outputByteCount: 32)
}

private func copy(_ data: Data, _ out: UnsafeMutablePointer<UInt8>, _ capacity: Int) -> Int32 {
    guard data.count <= capacity else { return Code.failed.rawValue }
    data.copyBytes(to: out, count: data.count)
    return Int32(data.count)
}

/// Encrypts a secret so that only this Mac can open it. Needs no confirmation.
/// Layout: length of the enclave key (2 bytes), enclave key, ephemeral public key (64), sealed box.
@_cdecl("kep_system_seal")
public func seal(
    _ secret: UnsafePointer<UInt8>, _ length: Int, _ out: UnsafeMutablePointer<UInt8>, _ capacity: Int
) -> Int32 {
    guard SecureEnclave.isAvailable,
        let access = SecAccessControlCreateWithFlags(
            nil, kSecAttrAccessibleWhenUnlockedThisDeviceOnly, [.privateKeyUsage, .userPresence], nil)
    else { return Code.unavailable.rawValue }
    do {
        let enclave = try SecureEnclave.P256.KeyAgreement.PrivateKey(accessControl: access)
        let ephemeral = P256.KeyAgreement.PrivateKey()
        let point = ephemeral.publicKey.rawRepresentation
        let shared = try ephemeral.sharedSecretFromKeyAgreement(with: enclave.publicKey)
        let box = try AES.GCM.seal(
            UnsafeRawBufferPointer(start: secret, count: length), using: symmetric(shared, point))
        guard let sealed = box.combined else { return Code.failed.rawValue }
        let key = enclave.dataRepresentation
        guard key.count <= Int(UInt16.max) else { return Code.failed.rawValue }
        var result = Data([UInt8(key.count >> 8), UInt8(key.count & 0xff)])
        result.append(key)
        result.append(point)
        result.append(sealed)
        return copy(result, out, capacity)
    } catch {
        return Code.failed.rawValue
    }
}

/// Shows the system prompt and decrypts. Blocks until the user answers.
@_cdecl("kep_system_open")
public func open(
    _ blob: UnsafePointer<UInt8>, _ length: Int, _ reason: UnsafePointer<CChar>, _ interactive: Bool,
    _ out: UnsafeMutablePointer<UInt8>, _ capacity: Int
) -> Int32 {
    let data = Data(bytes: blob, count: length)
    guard length > 2 else { return Code.failed.rawValue }
    let size = Int(data[0]) << 8 | Int(data[1])
    guard length > 2 + size + 64 else { return Code.failed.rawValue }
    let key = data[2..<(2 + size)]
    let point = Data(data[(2 + size)..<(2 + size + 64)])
    let sealed = data[(2 + size + 64)...]
    let context = LAContext()
    context.localizedReason = String(cString: reason)
    context.interactionNotAllowed = !interactive
    do {
        let enclave = try SecureEnclave.P256.KeyAgreement.PrivateKey(
            dataRepresentation: Data(key), authenticationContext: context)
        let shared = try enclave.sharedSecretFromKeyAgreement(
            with: P256.KeyAgreement.PublicKey(rawRepresentation: point))
        let secret = try AES.GCM.open(AES.GCM.SealedBox(combined: sealed), using: symmetric(shared, point))
        return copy(secret, out, capacity)
    } catch let error as LAError where [.userCancel, .appCancel, .systemCancel].contains(error.code) {
        return Code.cancelled.rawValue
    } catch {
        let code = (error as NSError).code
        // The enclave reports a cancelled prompt with its own domain as well.
        let cancelled = code == Int(errSecUserCanceled) || code == LAError.userCancel.rawValue
        return (cancelled ? Code.cancelled : Code.failed).rawValue
    }
}

/// Calls back on the main thread when the screen is locked, the Mac sleeps or users switch.
@_cdecl("kep_system_watch")
public func watch(_ callback: @escaping @convention(c) () -> Void) {
    DistributedNotificationCenter.default().addObserver(
        forName: .init("com.apple.screenIsLocked"), object: nil, queue: .main) { _ in callback() }
    for name in [NSWorkspace.willSleepNotification, NSWorkspace.sessionDidResignActiveNotification] {
        NSWorkspace.shared.notificationCenter.addObserver(forName: name, object: nil, queue: .main) { _ in
            callback()
        }
    }
}

private func contentTypes(_ list: UnsafePointer<CChar>) -> [UTType] {
    // Another program may have declared the same extension, so there can be several types.
    String(cString: list).split(separator: ",").flatMap {
        UTType.types(tag: String($0), tagClass: .filenameExtension, conformingTo: nil)
    }
}

/// Makes an application open files with these extensions, separated by commas.
/// Waits for the system, which may ask the user. Must not be called on the main thread.
@_cdecl("kep_system_open_files_with")
public func openFiles(_ bundle: UnsafePointer<CChar>, _ extensions: UnsafePointer<CChar>) -> Int32 {
    let app = URL(fileURLWithPath: String(cString: bundle), isDirectory: true)
    guard LSRegisterURL(app as CFURL, true) == noErr else { return Code.failed.rawValue }
    var result: Int32 = 0
    for type in contentTypes(extensions) {
        let done = DispatchSemaphore(value: 0)
        DispatchQueue.main.async {
            NSWorkspace.shared.setDefaultApplication(at: app, toOpen: type) { error in
                if let error = error as? NSError {
                    let cancelled = error.code == NSUserCancelledError
                    result = (cancelled ? Code.cancelled : Code.failed).rawValue
                }
                done.signal()
            }
        }
        done.wait()
        if result != 0 { return result }
    }
    return result
}

/// Whether the application opens all these files now.
@_cdecl("kep_system_opens_files")
public func opensFiles(_ bundle: UnsafePointer<CChar>, _ extensions: UnsafePointer<CChar>) -> Bool {
    let app = URL(fileURLWithPath: String(cString: bundle), isDirectory: true).resolvingSymlinksInPath().path
    let types = contentTypes(extensions)
    return !types.isEmpty && types.allSatisfy {
        NSWorkspace.shared.urlForApplication(toOpen: $0)?.resolvingSymlinksInPath().path == app
    }
}

/// Shows a picture in the Dock while the program runs.
@_cdecl("kep_system_set_icon")
public func setIcon(_ data: UnsafePointer<UInt8>, _ length: Int) {
    guard let image = NSImage(data: Data(bytes: data, count: length)) else { return }
    // `MainActor.assumeIsolated` would need the concurrency library next to the program.
    DispatchQueue.main.async { NSApplication.shared.applicationIconImage = image }
}
