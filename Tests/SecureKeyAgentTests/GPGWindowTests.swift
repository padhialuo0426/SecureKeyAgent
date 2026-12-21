// SPDX-License-Identifier: Apache-2.0
import Foundation
import Testing

@testable import SecureKeyAgent

private let grip1 = String(repeating: "A", count: 40)
private let grip2 = String(repeating: "B", count: 40)
private func command(_ s: String) -> Data { Data(s.utf8) }
private func accept(_ s: String, _ state: inout GPGRequest) {
  state.command(command(s))
  _ = state.reply(command("OK"))
}
@Test func classifyCompoundDecryption() {
  var state = GPGRequest()
  accept("SETKEY " + grip1, &state)
  accept("SETKEY --another " + grip2, &state)
  accept("SETKEYDESC arbitrary", &state)
  state.command(command("PKDECRYPT --kem=PQC-PGP"))
  let expected = GPGOperation(purpose: .decrypt, grips: [grip1, grip2])
  #expect(state.operation == expected)
  _ = state.reply(command("INQUIRE CIPHERTEXT"))
  state.command(command("D data"))
  state.command(command("END"))
  #expect(state.operation == expected)
  #expect(state.reply(command("OK")) == true)
  #expect(state.operation == nil)
}
@Test func classifySigningAndIsolation() {
  var state = GPGRequest()
  accept("SIGKEY " + grip1.lowercased(), &state)
  accept("SETHASH 10 1234", &state)
  state.command(command("PKSIGN"))
  #expect(state.operation == GPGOperation(purpose: .sign, grips: [grip1]))
  #expect(state.reply(command("ERR 1")) == false)
  #expect(state.operation == nil)
  let a = TerminalSession(uid: 501, sid: 10, tty: 11, seconds: 300, micros: 20)
  let b = TerminalSession(uid: 501, sid: 11, tty: 12, seconds: 400, micros: 20)
  let op = GPGOperation(purpose: .sign, grips: [grip1])
  let s = GPGScope(terminal: a, operation: op)
  #expect(s != GPGScope(terminal: b, operation: op))
  #expect(s != GPGScope(terminal: a, operation: .init(purpose: .decrypt, grips: [grip1])))
  #expect(s != GPGScope(terminal: a, operation: .init(purpose: .sign, grips: [grip2])))
}
@Test func neverReuseForOtherActions() {
  for action in [
    "EXPORT_KEY " + grip1, "PASSWD " + grip1, "GENKEY", "GET_PASSPHRASE --data X X X X", "RESET",
  ] {
    var state = GPGRequest()
    accept("SIGKEY " + grip1, &state)
    state.command(command(action))
    #expect(state.operation == nil)
    _ = state.reply(command("OK"))
    state.command(command("PKSIGN"))
    #expect(state.operation == nil)
  }
  var state = GPGRequest()
  state.command(command("SIGKEY " + grip1))
  _ = state.reply(command("ERR 1"))
  state.command(command("PKSIGN"))
  #expect(state.operation == nil)
}
