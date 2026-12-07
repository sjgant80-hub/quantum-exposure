import CryptoKit
import Foundation
import Security

/// Per-install identity that signs every sync request, so the server can tell this
/// install apart from a copied session token. On hardware with a Secure Enclave the
/// key is made there and never leaves it.
final class DeviceIdentity {
    enum IdentityError: Error {
        case accessControl
        case notLoaded
    }

    private let account = "device-identity.v1"
    private let keychain: KeychainStore
    private var enclaveKey: SecureEnclave.P256.Signing.PrivateKey?
    private var softwareKey: P256.Signing.PrivateKey?

    init(keychain: KeychainStore = .shared) {
        self.keychain = keychain
    }

    /// Loads the existing key or creates one. Returns the public key to register with the server.
    func loadOrCreate() throws -> P256.Signing.PublicKey {
        if SecureEnclave.isAvailable {
            if let blob = keychain.data(for: account) {
                let key = try SecureEnclave.P256.Signing.PrivateKey(dataRepresentation: blob)
                enclaveKey = key
                return key.publicKey
            }
            guard let access = SecAccessControlCreateWithFlags(
                nil,
                kSecAttrAccessibleAfterFirstUnlockThisDeviceOnly,
                .privateKeyUsage,
                nil
            ) else {
                throw IdentityError.accessControl
            }
            let key = try SecureEnclave.P256.Signing.PrivateKey(accessControl: access)
            try keychain.set(key.dataRepresentation, for: account)
            enclaveKey = key
            return key.publicKey
        }

        // Simulator, and older iPads without an enclave.
        if let raw = keychain.data(for: account) {
            let key = try P256.Signing.PrivateKey(rawRepresentation: raw)
            softwareKey = key
            return key.publicKey
        }
        let key = P256.Signing.PrivateKey()
        try keychain.set(key.rawRepresentation, for: account)
        softwareKey = key
        return key.publicKey
    }

    /// Value of the X-Device-Signature header: base64 of the DER signature over
    /// method, path, timestamp and body.
    func signatureHeader(method: String, path: String, timestamp: Int, body: Data) throws -> String {
        var message = Data("\(method)\n\(path)\n\(timestamp)\n".utf8)
        message.append(body)

        let signature: P256.Signing.ECDSASignature
        if let key = enclaveKey {
            signature = try key.signature(for: message)
        } else if let key = softwareKey {
            signature = try key.signature(for: message)
        } else {
            throw IdentityError.notLoaded
        }
        return signature.derRepresentation.base64EncodedString()
    }
}
