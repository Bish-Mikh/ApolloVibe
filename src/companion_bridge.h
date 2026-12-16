#pragma once

namespace companion_bridge {

#ifdef _WIN32
  /**
   * Early CLI handler for `sunshine.exe --send-file <path1> [path2 ...]`.
   * Sends the file list to the running ApolloVibe native companion server
   * on 127.0.0.1:47998 and returns an exit code immediately without starting Apollo.
   */
  int run_send_file_cli();

  /**
   * Early CLI handler for `sunshine.exe --companion-worker [--parent-pid <pid>]`.
   * Runs the companion HTTP/clipboard/file-share server inside the active user's
   * Medium-IL desktop session (WinSta0\Default) so Win+V, HWND clipboard ownership,
   * Known Folders, and file ownership work natively.
   */
  int run_worker_cli();

  /**
   * Starts the native companion bridge:
   * - When running as SYSTEM service, supervises a Medium-IL user-session worker.
   * - When running directly as a desktop user, starts the bridge in-process.
   */
  void start();

  /**
   * Stops the native companion server / supervised worker and removes any SendTo shortcut.
   */
  void stop();
#else
  inline int run_send_file_cli() { return 0; }
  inline int run_worker_cli() { return 0; }
  inline void start() {}
  inline void stop() {}
#endif

}  // namespace companion_bridge