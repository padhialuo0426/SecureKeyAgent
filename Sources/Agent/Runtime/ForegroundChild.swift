// SPDX-License-Identifier: Apache-2.0
import Darwin
import Foundation

// Process.run gives a child its own process group on macOS. OpenSSH must remain
// in the foreground group to ask for an existing passphrase via /dev/tty.
final class ForegroundChild {
  private(set) var pid: pid_t = 0

  init(_ file: String, _ args: [String], env: [String: String], input: Int32) throws {
    var actions: posix_spawn_file_actions_t?
    var attr: posix_spawnattr_t?
    try require(posix_spawn_file_actions_init(&actions) == 0, "Cannot allocate file actions")
    defer { posix_spawn_file_actions_destroy(&actions) }
    try require(posix_spawnattr_init(&attr) == 0, "Cannot allocate process attributes")
    defer { posix_spawnattr_destroy(&attr) }
    try require(
      posix_spawnattr_setflags(&attr, Int16(POSIX_SPAWN_CLOEXEC_DEFAULT)) == 0
        && posix_spawn_file_actions_adddup2(&actions, input, 0) == 0
        && posix_spawn_file_actions_addopen(&actions, 1, "/dev/null", O_WRONLY, 0) == 0
        && posix_spawn_file_actions_addinherit_np(&actions, 2) == 0,
      "Cannot prepare process descriptors")
    let argv = ([file] + args).map { strdup($0) } + [nil]
    let envp = env.map { strdup($0.key + "=" + $0.value) } + [nil]
    defer { for ptr in argv + envp { free(ptr) } }
    let status = posix_spawn(&pid, file, &actions, &attr, argv, envp)
    try require(status == 0, "Unable to start \(file)")
  }
  func wait(_ seconds: Double) throws {
    let end = ProcessInfo.processInfo.systemUptime + seconds
    while stopping == 0 && ProcessInfo.processInfo.systemUptime < end {
      var status: Int32 = 0
      let result = waitpid(pid, &status, WNOHANG)
      if result == pid {
        pid = 0
        try require(status == 0, "Key operation failed")
        return
      }
      if result < 0 && errno != EINTR {
        pid = 0
        throw Failure("Child unavailable")
      }
      usleep(20000)
    }
    throw Failure("Interrupted or timed out")
  }
  deinit {
    if pid > 0 {
      kill(pid, SIGTERM)
      for _ in 0..<100 {
        if waitpid(pid, nil, WNOHANG) == pid { return }
        usleep(10000)
      }
      kill(pid, SIGKILL)
      while waitpid(pid, nil, 0) < 0 && errno == EINTR {}
    }
  }
}
