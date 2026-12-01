// runCmd (src/server.js) resolves {code, output, signal}. A child killed by a signal closes with code null; that used to be reported as
// code 0, so a killed `openclaw config set` counted as success (applyAgentAdminTools and applyProtectionPlugins trust code === 0).
// A signal now reports the shell's own convention, 128 + the signal number (SIGKILL 137, SIGTERM 143); `signal` is still returned.
import os from "node:os";

/** The exit code of a closed child: its own code, else 128 + signal number, else 1 (never 0 for a child that did not exit normally). */
export function exitCodeOf(code, signal) {
  if (typeof code === "number") return code;
  const n = typeof signal === "string" ? os.constants.signals[signal] : undefined;
  return typeof n === "number" ? 128 + n : 1;
}
