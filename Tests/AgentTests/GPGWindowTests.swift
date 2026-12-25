// SPDX-License-Identifier: Apache-2.0
import Foundation
import Testing

@testable import SecureKeyAgent

private let grip1 = String(repeating: "A", count: 40)
private let grip2 = String(repeating: "B", count: 40)
private func command(_ s: String) -> Data { Data(s.utf8) }
private func accept(_ s: String, _ state: inout GPGRequest) throws {
  try state.command(command(s))
  _ = try state.reply(command("OK"))
}
@Test func classifyCompoundDecryption() throws {
  var state = GPGRequest()
  _ = try state.reply(command("OK ready"))
  try accept("SETKEY " + grip1, &state)
  try accept("SETKEY --another " + grip2, &state)
  try accept("SETKEYDESC arbitrary", &state)
  let started = try state.command(command("PKDECRYPT --kem=PQC-PGP"))
  #expect(started == true)
  let expected = GPGOperation(purpose: .decrypt, grips: [grip1, grip2])
  #expect(state.operation == expected)
  // Comments or empty lines while active must be rejected so staging cannot re-trigger.
  #expect(throws: Failure.self) { try state.command(command("# comment")) }

  // Verify INQUIRE -> D -> END returns false (never re-triggers key staging or second auth).
  var decrypt = GPGRequest()
  _ = try decrypt.reply(command("OK ready"))
  try accept("SETKEY " + grip1, &decrypt)
  try accept("SETKEY --another " + grip2, &decrypt)
  #expect(try decrypt.command(command("PKDECRYPT --kem=PQC-PGP")) == true)
  _ = try decrypt.reply(command("INQUIRE CIPHERTEXT"))
  #expect(try decrypt.command(command("D data")) == false)
  #expect(try decrypt.command(command("END")) == false)
  #expect(decrypt.operation == expected)
  #expect(try decrypt.reply(command("OK")) == true)
  #expect(decrypt.operation == nil)
}
@Test func classifySigningAndIsolation() throws {
  var state = GPGRequest()
  _ = try state.reply(command("OK ready"))
  try accept("SIGKEY " + grip1.lowercased(), &state)
  try accept("SETHASH 10 1234", &state)
  try state.command(command("PKSIGN"))
  #expect(state.operation == GPGOperation(purpose: .sign, grips: [grip1]))
  #expect(try state.reply(command("ERR 1")) == false)
  #expect(state.operation == nil)
  let a = TerminalSession(uid: 501, sid: 10, tty: 11, seconds: 300, micros: 20)
  let b = TerminalSession(uid: 501, sid: 11, tty: 12, seconds: 400, micros: 20)
  let op = GPGOperation(purpose: .sign, grips: [grip1])
  let s = GPGScope(terminal: a, operation: op)
  #expect(s != GPGScope(terminal: b, operation: op))
  #expect(s != GPGScope(terminal: a, operation: .init(purpose: .decrypt, grips: [grip1])))
  #expect(s != GPGScope(terminal: a, operation: .init(purpose: .sign, grips: [grip2])))
}
@Test func neverReuseForOtherActions() throws {
  for verb in ["RESET", "GETINFO version", "NOP"] {
    var state = GPGRequest()
    _ = try state.reply(command("OK"))
    try accept("SIGKEY " + grip1, &state)
    try state.command(command(verb))
    #expect(state.operation == nil)
    _ = try state.reply(command("OK"))
    #expect(state.permittedAction == nil)
    #expect(throws: Failure.self) { try state.command(command("PKSIGN")) }
  }
  // Disallowed management, smartcard, and arbitrary verbs must be rejected outright.
  for disallowed in [
    "EXPORT_KEY " + grip1, "PASSWD " + grip1, "GENKEY", "IMPORT_KEY", "DELETE_KEY " + grip1,
    "SCD APDU 00", "SCD PKSIGN", "KEYTOCARD " + grip1, "OTHER",
  ] {
    var state = GPGRequest()
    _ = try state.reply(command("OK"))
    try accept("SIGKEY " + grip1, &state)
    #expect(throws: Failure.self) { try state.command(command(disallowed)) }
    #expect(state.permittedAction == nil)
  }
}
@Test func requireAcknowledgedSelection() throws {
  var state = GPGRequest()
  _ = try state.reply(command("OK"))
  try state.command(command("SIGKEY " + grip1))
  _ = try state.reply(command("ERR 1"))
  #expect(throws: Failure.self) { try state.command(command("PKSIGN")) }
  #expect(state.operation == nil)
}
@Test func oneCommandAtATime() throws {
  var state = GPGRequest()
  _ = try state.reply(command("OK"))
  try accept("SIGKEY " + grip1, &state)
  try state.command(command("PKSIGN"))
  #expect(state.permittedAction == .sign)
  #expect(throws: Failure.self) { try state.command(command("RESET")) }
  #expect(state.permittedAction == nil)
  #expect(throws: Failure.self) { try state.reply(command("OK")) }
}
@Test func onlyClassifiedTransactionsCanPrompt() throws {
  var state = GPGRequest()
  #expect(state.permittedAction == nil)
  _ = try state.reply(command("OK"))
  try state.command(command("GETINFO version"))
  #expect(state.permittedAction == nil)
  _ = try state.reply(command("OK"))
  #expect(throws: Failure.self) { try state.command(command("GET_PASSPHRASE")) }
  #expect(state.permittedAction == nil)
}
@Test func lineBoundariesAndBinaryData() throws {
  var framer = AssuanLines()
  var lines = [Data]()
  func feed(_ data: Data) throws {
    try data.withUnsafeBytes { try framer.feed($0) { lines.append($0) } }
  }
  try feed(Data("O".utf8))
  #expect(lines.isEmpty)
  try feed(Data([75, 13, 10, 68, 32, 0, 1, 10]))
  #expect(lines == [command("OK"), Data([68, 32, 0, 1])])
  #expect(throws: Failure.self) { try feed(Data(repeating: 1, count: 1001)) }
}
