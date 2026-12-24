// The Secure Enclave part of the macOS key store (spec/07 KS-26…KS-30): CryptoKit has no C or Objective-C interface.
// Built by `go generate` into libsymbolonenclave.a, which enclave_darwin_arm64.go links.
// Every function drains its own autorelease pool: a thread of Go has none, and the objects would stay until it ends.
import CryptoKit
import CryptoTokenKit
import Foundation
import LocalAuthentication
import Security

// Results of the functions, as in enclave_darwin_arm64.go.
private let resultCancelled: Int32 = -1
private let resultCorrupt: Int32 = -2
private let resultUnavailable: Int32 = -3

private func result(_ error: Error) -> Int32 {
  if let e = error as? LAError {
    switch e.code {
    case .userCancel, .systemCancel, .appCancel, .invalidContext, .authenticationFailed: return resultCancelled
    default: return resultUnavailable
    }
  }
  if let e = error as? TKError {
    switch e.code {
    case .canceledByUser, .authenticationFailed: return resultCancelled
    case .corruptedData, .objectNotFound, .badParameter: return resultCorrupt
    default: return resultUnavailable
    }
  }
  return error is CryptoKitError ? resultCorrupt : resultUnavailable
}

private func copy(_ s: SharedSecret, _ out: UnsafeMutableRawPointer) {
  s.withUnsafeBytes { out.copyMemory(from: $0.baseAddress!, byteCount: 32) }
}

/// Creates the key (at most `cap` bytes; returns its length), the peer (65 bytes) and their secret (32 bytes).
@_cdecl("symbolon_enclave_create")
public func create(_ key: UnsafeMutableRawPointer, _ cap: Int, _ peer: UnsafeMutableRawPointer,
                   _ secret: UnsafeMutableRawPointer) -> Int32 {
  autoreleasepool {
    guard SecureEnclave.isAvailable,
      let access = SecAccessControlCreateWithFlags(nil, kSecAttrAccessibleWhenUnlockedThisDeviceOnly,
                                                   [.privateKeyUsage, .userPresence], nil)
    else { return resultUnavailable }
    do {
      let k = try SecureEnclave.P256.KeyAgreement.PrivateKey(accessControl: access)
      let sealed = k.dataRepresentation
      guard sealed.count <= cap else { return resultUnavailable }
      let p = P256.KeyAgreement.PrivateKey()
      copy(try p.sharedSecretFromKeyAgreement(with: k.publicKey), secret)
      p.publicKey.x963Representation.withUnsafeBytes { peer.copyMemory(from: $0.baseAddress!, byteCount: 65) }
      sealed.withUnsafeBytes { key.copyMemory(from: $0.baseAddress!, byteCount: $0.count) }
      return Int32(sealed.count)
    } catch { return result(error) }
  }
}

/// A prompt: `cancel` ends it from another thread, `free` releases it.
@_cdecl("symbolon_enclave_prompt")
public func prompt() -> UnsafeMutableRawPointer {
  autoreleasepool {
    let c = LAContext()
    c.localizedReason = "den Tresor zu entsperren"
    return Unmanaged.passRetained(c).toOpaque()
  }
}

@_cdecl("symbolon_enclave_cancel")
public func cancel(_ prompt: UnsafeMutableRawPointer) {
  autoreleasepool {
    Unmanaged<LAContext>.fromOpaque(prompt).takeUnretainedValue().invalidate()
  }
}

@_cdecl("symbolon_enclave_free")
public func free(_ prompt: UnsafeMutableRawPointer) {
  autoreleasepool {
    Unmanaged<LAContext>.fromOpaque(prompt).release()
  }
}

/// Shows the prompt and writes the secret of `key` and `peer` (32 bytes). Returns 0 or a result.
@_cdecl("symbolon_enclave_agree")
public func agree(_ prompt: UnsafeMutableRawPointer, _ key: UnsafeRawPointer, _ keyLen: Int, _ peer: UnsafeRawPointer,
                  _ peerLen: Int, _ secret: UnsafeMutableRawPointer) -> Int32 {
  autoreleasepool {
    guard SecureEnclave.isAvailable else { return resultUnavailable }
    guard let p = try? P256.KeyAgreement.PublicKey(x963Representation: Data(bytes: peer, count: peerLen))
    else { return resultCorrupt }
    do {
      let c = Unmanaged<LAContext>.fromOpaque(prompt).takeUnretainedValue()
      let k = try SecureEnclave.P256.KeyAgreement.PrivateKey(dataRepresentation: Data(bytes: key, count: keyLen),
                                                             authenticationContext: c)
      copy(try k.sharedSecretFromKeyAgreement(with: p), secret)
      return 0
    } catch { return result(error) }
  }
}
