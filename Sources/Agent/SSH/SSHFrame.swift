// SPDX-License-Identifier: Apache-2.0
import Foundation

enum SSHFrame {
  static let maximum = 262144
  static func number(_ n: Int) -> Data {
    withUnsafeBytes(of: UInt32(n).bigEndian) { Data($0) }
  }
  static func field(_ bytes: Data) -> Data { number(bytes.count) + bytes }
  static func length(_ input: Data) -> Int { input.prefix(4).reduce(0) { ($0 << 8) | Int($1) } }
  static func route(_ request: Data, keys: [SSHIdentity], sign: (SSHIdentity, Data) throws -> Data)
    throws -> Data
  {
    if request == Data([11]) {
      var result = Data([12]) + number(keys.count)
      for key in keys { result += field(key.blob) + field(Data(key.name.utf8)) }
      try require(result.count <= maximum, "Identity list too large")
      return result
    }
    guard request.first == 13, request.count >= 13 else { return Data([5]) }
    let size = length(request.dropFirst())
    guard size <= 8192 && size <= request.count - 13,
      let key = keys.first(where: { $0.blob == request.dropFirst(5).prefix(size) })
    else { return Data([5]) }
    let tail = request.dropFirst(5 + size)
    let flags = length(tail.suffix(4))
    let isRSA = key.algorithm == "ssh-rsa" || key.algorithm == "ssh-rsa-cert-v01@openssh.com"
    guard length(tail) == tail.count - 8,
      isRSA ? (flags == 2 || flags == 4) : flags == 0
    else { return Data([5]) }
    return try sign(key, request)
  }
  static func response(_ request: Data, publicKey: Data, sign: (Data) throws -> Data) throws -> Data
  {
    if request == Data([11]) {
      return Data([12]) + number(1) + field(publicKey) + field(Data("SecureKeyAgent".utf8))
    }
    let prefix = Data([13]) + field(publicKey)
    // Only accept this identity, one length-delimited message, and zero signature flags.
    let rest = request.dropFirst(prefix.count)
    guard request.starts(with: prefix), rest.count >= 8, length(rest) == rest.count - 8,
      rest.suffix(4) == number(0)
    else { return Data([5]) }
    return try sign(request)
  }
}
