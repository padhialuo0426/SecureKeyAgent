// SPDX-License-Identifier: Apache-2.0
import Foundation
import KeyModel
import Testing

@testable import KeyManager

@Test func localExpiryBoundaries() throws {
  var calendar = Calendar(identifier: .gregorian)
  calendar.timeZone = try #require(TimeZone(identifier: "America/Los_Angeles"))
  let now = try #require(
    calendar.date(from: DateComponents(year: 2026, month: 3, day: 1, hour: 23, minute: 59)))
  func status(_ date: Date) -> ExpiryStatus {
    .status(Int(date.timeIntervalSince1970), now: now, calendar: calendar)
  }
  #expect(ExpiryStatus.status(nil, now: now) == .never)
  #expect(ExpiryStatus.status(0, now: now) == .never)
  #expect(status(now) == .expired)
  #expect(status(now.addingTimeInterval(120)) == .soon)
  let edge = try #require(calendar.date(byAdding: .day, value: 30, to: now))
  #expect(status(edge) == .soon)
  #expect(status(edge.addingTimeInterval(60)) == .current)
}

@MainActor @Test func accessShowsOnlyLiveApprovals() {
  let now = Date.now
  let auto = KeyInfo("a", .ssh, "a", "RSA", "A", ["sign"], "named", "auto")
  var session = KeyInfo("s", .gpg, "s", "GPG", "S", ["encr"], "gpg", "session")
  #expect(LibraryOverview.active([auto, session], at: now).map(\.id) == ["a"])
  session.sessions = [.init(purpose: "decrypt", expires: now.addingTimeInterval(1))]
  #expect(LibraryOverview.active([auto, session], at: now).map(\.id) == ["a", "s"])
  #expect(LibraryOverview.active([session], at: now.addingTimeInterval(1)).isEmpty)
}

@Test func inspectionDistinguishesCertificateAndPrivateMaterial() {
  let archive = BackupReport(privateKeys: ["A"], publicOnly: ["B"], deviceBound: ["H"])
  let keys = ["A", "B", "C", "H"].map {
    KeyInfo($0, .gpg, $0, "RSA", $0, ["sign"], "gpg", "always")
  }
  let comparison = InspectionResult(file: URL(filePath: "sample"), report: archive, keys: keys)
  #expect(comparison.missing == ["B", "C"])
}
