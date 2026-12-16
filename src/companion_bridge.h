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
   * Starts the native Session-1 clipboard & file-sharing companion server on port 47998
   * along with the lightweight Win+V clipboard history watcher.
   */
  void start();

  /**
   * Stops the native companion server and removes any temporary SendTo shortcut.
   */
  void stop();
#else
  inline int run_send_file_cli() { return 0; }
  inline void start() {}
  inline void stop() {}
#endif

}  // namespace companion_bridge
