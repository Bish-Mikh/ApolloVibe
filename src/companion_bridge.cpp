#ifdef _WIN32

#include "companion_bridge.h"

#include <algorithm>
#include <atomic>
#include <chrono>
#include <cmath>
#include <cstdint>
#include <cstring>
#include <deque>
#include <filesystem>
#include <fstream>
#include <iomanip>
#include <map>
#include <memory>
#include <mutex>
#include <sstream>
#include <string>
#include <thread>
#include <vector>

#include <winsock2.h>
#include <ws2tcpip.h>
#include <windows.h>
#include <tlhelp32.h>
#include <userenv.h>
#include <objidl.h>
#include <shlobj.h>
#include <shobjidl.h>
#include <shellapi.h>
#include <wtsapi32.h>
#include <gdiplus.h>

#include <boost/asio.hpp>
#include <nlohmann/json.hpp>
#include <openssl/sha.h>

#include "logging.h"

#ifndef PROC_THREAD_ATTRIBUTE_JOB_LIST
  #define PROC_THREAD_ATTRIBUTE_JOB_LIST ProcThreadAttributeValue(13, FALSE, TRUE, FALSE)
#endif

namespace companion_bridge {
  namespace fs = std::filesystem;
  namespace asio = boost::asio;
  using tcp = asio::ip::tcp;

  namespace {
    constexpr uint16_t kBridgePort = 47998;
    constexpr size_t kMaxClipboardBytes = 25 * 1024 * 1024;
    constexpr size_t kStreamChunkBytes = 512 * 1024;
    constexpr size_t kHistoryMax = 20;

    constexpr UINT WM_APP_CLIP_READ = WM_APP + 101;
    constexpr UINT WM_APP_CLIP_WRITE = WM_APP + 102;
    constexpr UINT WM_APP_CLIP_STOP = WM_APP + 103;

    std::atomic<bool> g_running {false};
    std::atomic<bool> g_supervisor_running {false};
    std::atomic<bool> g_supervisor_mode {false};

    std::thread g_server_thread;
    std::thread g_clip_sta_thread;
    std::thread g_supervisor_thread;

    std::unique_ptr<asio::io_context> g_ioc;
    std::unique_ptr<tcp::acceptor> g_acceptor;
    ULONG_PTR g_gdiplus_token = 0;

    HWND g_clip_hwnd = nullptr;
    HANDLE g_clip_ready_evt = nullptr;

    std::mutex g_clip_mtx;
    std::mutex g_hist_mtx;
    std::mutex g_client_mtx;

    struct ClipItem {
      uint64_t seq = 0;
      std::string type;   // "text" or "image"
      std::string text;
      std::string base64;
      std::string mime;
      std::string hash;
    };

    std::deque<ClipItem> g_history;
    uint64_t g_history_seq = 0;
    DWORD g_last_os_seq = 0;
    std::string g_last_remote_hash;
    UINT g_cf_png = 0;

    struct ActiveClient {
      std::string ip;
      uint16_t port = 47997;
      std::string name;
      int64_t ts = 0;
      bool valid = false;
    };
    ActiveClient g_active_client;

    // -------------------------------------------------------------------------
    // String / Encoding / Hashing helpers
    // -------------------------------------------------------------------------
    std::string wide_to_utf8(const std::wstring &ws) {
      if (ws.empty()) return {};
      int sz = WideCharToMultiByte(CP_UTF8, 0, ws.data(), (int) ws.size(), nullptr, 0, nullptr, nullptr);
      std::string out(sz, '\0');
      WideCharToMultiByte(CP_UTF8, 0, ws.data(), (int) ws.size(), out.data(), sz, nullptr, nullptr);
      return out;
    }

    std::wstring utf8_to_wide(const std::string &s) {
      if (s.empty()) return {};
      int sz = MultiByteToWideChar(CP_UTF8, 0, s.data(), (int) s.size(), nullptr, 0);
      std::wstring out(sz, L'\0');
      MultiByteToWideChar(CP_UTF8, 0, s.data(), (int) s.size(), out.data(), sz);
      return out;
    }

    std::string sha256_short(const void *data, size_t len) {
      unsigned char digest[SHA256_DIGEST_LENGTH];
      SHA256(reinterpret_cast<const unsigned char *>(data), len, digest);
      std::ostringstream oss;
      oss << std::hex << std::setfill('0');
      for (int i = 0; i < 8; ++i) {
        oss << std::setw(2) << (int) digest[i];
      }
      return oss.str();
    }

    static const char kB64Table[] = "ABCDEFGHIJKLMNOPQRSTUVWXYZabcdefghijklmnopqrstuvwxyz0123456789+/";

    std::string base64_encode(const uint8_t *data, size_t len) {
      std::string out;
      out.reserve(((len + 2) / 3) * 4);
      for (size_t i = 0; i < len; i += 3) {
        uint32_t v = (uint32_t) data[i] << 16;
        if (i + 1 < len) v |= (uint32_t) data[i + 1] << 8;
        if (i + 2 < len) v |= (uint32_t) data[i + 2];
        out.push_back(kB64Table[(v >> 18) & 0x3F]);
        out.push_back(kB64Table[(v >> 12) & 0x3F]);
        out.push_back(i + 1 < len ? kB64Table[(v >> 6) & 0x3F] : '=');
        out.push_back(i + 2 < len ? kB64Table[v & 0x3F] : '=');
      }
      return out;
    }

    std::vector<uint8_t> base64_decode(const std::string &in) {
      static int8_t dec[256];
      static bool inited = false;
      if (!inited) {
        std::memset(dec, -1, sizeof(dec));
        for (int i = 0; i < 64; ++i) dec[(uint8_t) kB64Table[i]] = (int8_t) i;
        inited = true;
      }
      std::vector<uint8_t> out;
      out.reserve((in.size() * 3) / 4);
      uint32_t val = 0;
      int valb = -8;
      for (unsigned char c : in) {
        int8_t d = dec[c];
        if (d == -1) {
          if (c == '=') break;
          continue;
        }
        val = (val << 6) + d;
        valb += 6;
        if (valb >= 0) {
          out.push_back((uint8_t) ((val >> valb) & 0xFF));
          valb -= 8;
        }
      }
      return out;
    }

    std::string url_decode(const std::string &s) {
      std::string out;
      out.reserve(s.size());
      for (size_t i = 0; i < s.size(); ++i) {
        if (s[i] == '%' && i + 2 < s.size()) {
          char hex[3] = {s[i + 1], s[i + 2], 0};
          char *end = nullptr;
          long v = std::strtol(hex, &end, 16);
          if (end == hex + 2) {
            out.push_back((char) v);
            i += 2;
            continue;
          }
        } else if (s[i] == '+') {
          out.push_back(' ');
          continue;
        }
        out.push_back(s[i]);
      }
      return out;
    }

    std::string url_encode(const std::string &s) {
      std::ostringstream oss;
      oss << std::hex << std::uppercase << std::setfill('0');
      for (unsigned char c : s) {
        if ((c >= 'A' && c <= 'Z') || (c >= 'a' && c <= 'z') || (c >= '0' && c <= '9') ||
            c == '-' || c == '_' || c == '.' || c == '~') {
          oss << (char) c;
        } else {
          oss << '%' << std::setw(2) << (int) c;
        }
      }
      return oss.str();
    }

    std::string to_lower_ascii(std::string s) {
      for (char &c : s) {
        if (c >= 'A' && c <= 'Z') c = (char) (c - 'A' + 'a');
      }
      return s;
    }

    // -------------------------------------------------------------------------
    // Privilege / System Detection / Medium-IL Active User Token
    // -------------------------------------------------------------------------
    bool is_running_as_system_proc() {
      SID_IDENTIFIER_AUTHORITY nt_auth = SECURITY_NT_AUTHORITY;
      PSID sys_sid = nullptr;
      BOOL is_sys = FALSE;
      if (AllocateAndInitializeSid(&nt_auth, 1, SECURITY_LOCAL_SYSTEM_RID, 0, 0, 0, 0, 0, 0, 0, &sys_sid)) {
        CheckTokenMembership(nullptr, sys_sid, &is_sys);
        FreeSid(sys_sid);
      }
      return is_sys == TRUE;
    }

    void enable_privilege_ansi(const char *priv_name) {
      HANDLE htok = nullptr;
      if (!OpenProcessToken(GetCurrentProcess(), TOKEN_ADJUST_PRIVILEGES | TOKEN_QUERY, &htok)) return;
      LUID luid {};
      if (LookupPrivilegeValueA(nullptr, priv_name, &luid)) {
        TOKEN_PRIVILEGES tp {};
        tp.PrivilegeCount = 1;
        tp.Privileges[0].Luid = luid;
        tp.Privileges[0].Attributes = SE_PRIVILEGE_ENABLED;
        AdjustTokenPrivileges(htok, FALSE, &tp, sizeof(tp), nullptr, nullptr);
      }
      CloseHandle(htok);
    }

    // Returns a Medium-IL user token for the active console session (never linked elevated token).
    HANDLE query_active_medium_user_token(DWORD sid) {
      if (sid == 0xFFFFFFFF) return nullptr;
      enable_privilege_ansi(SE_TCB_NAME);
      enable_privilege_ansi(SE_ASSIGNPRIMARYTOKEN_NAME);
      enable_privilege_ansi(SE_INCREASE_QUOTA_NAME);

      HANDLE tok = nullptr;
      if (WTSQueryUserToken(sid, &tok)) {
        return tok;
      }

      // Fallback: duplicate explorer.exe token in the same console session
      HANDLE snap = CreateToolhelp32Snapshot(TH32CS_SNAPPROCESS, 0);
      if (snap != INVALID_HANDLE_VALUE) {
        PROCESSENTRY32W pe {};
        pe.dwSize = sizeof(pe);
        if (Process32FirstW(snap, &pe)) {
          do {
            if (_wcsicmp(pe.szExeFile, L"explorer.exe") == 0) {
              DWORD proc_sid = 0;
              if (ProcessIdToSessionId(pe.th32ProcessID, &proc_sid) && proc_sid == sid) {
                HANDLE hproc = OpenProcess(PROCESS_QUERY_LIMITED_INFORMATION, FALSE, pe.th32ProcessID);
                if (hproc) {
                  HANDLE ptok = nullptr;
                  if (OpenProcessToken(hproc, TOKEN_DUPLICATE | TOKEN_QUERY, &ptok)) {
                    tok = ptok;
                  }
                  CloseHandle(hproc);
                  if (tok) break;
                }
              }
            }
          } while (Process32NextW(snap, &pe));
        }
        CloseHandle(snap);
      }
      return tok;
    }

    fs::path get_user_known_folder(const KNOWNFOLDERID &rfid) {
      HANDLE tok = nullptr;
      if (is_running_as_system_proc()) {
        tok = query_active_medium_user_token(WTSGetActiveConsoleSessionId());
      }
      PWSTR wpath = nullptr;
      HRESULT hr = SHGetKnownFolderPath(rfid, 0, tok, &wpath);
      if (FAILED(hr) && tok != nullptr) {
        hr = SHGetKnownFolderPath(rfid, 0, nullptr, &wpath);
      }
      if (tok) CloseHandle(tok);
      fs::path res;
      if (SUCCEEDED(hr) && wpath) {
        res = fs::path(wpath);
        CoTaskMemFree(wpath);
      }
      return res;
    }

    fs::path resolve_receive_dir(const std::string &dir_spec) {
      std::string spec = dir_spec;
      while (!spec.empty() && (spec.front() == ' ' || spec.front() == '"' || spec.front() == '\'')) spec.erase(spec.begin());
      while (!spec.empty() && (spec.back() == ' ' || spec.back() == '"' || spec.back() == '\'')) spec.pop_back();
      std::string low = to_lower_ascii(spec);

      if (low.empty() || low == "desktop") {
        auto p = get_user_known_folder(FOLDERID_Desktop);
        if (!p.empty()) return p;
      } else if (low == "downloads") {
        auto p = get_user_known_folder(FOLDERID_Downloads);
        if (!p.empty()) return p;
      } else if (low == "documents") {
        auto p = get_user_known_folder(FOLDERID_Documents);
        if (!p.empty()) return p;
      }

      fs::path p(utf8_to_wide(spec));
      if (!p.is_absolute()) {
        auto home = get_user_known_folder(FOLDERID_Profile);
        if (!home.empty()) p = home / p;
      }
      return p;
    }

    fs::path safe_unique_path(const std::string &raw_name, const std::string &dir_spec) {
      fs::path base_dir = resolve_receive_dir(dir_spec);
      std::error_code ec;
      fs::create_directories(base_dir, ec);

      std::string name = raw_name;
      for (char &c : name) {
        if (c == '\\') c = '/';
      }
      auto slash = name.rfind('/');
      if (slash != std::string::npos) name = name.substr(slash + 1);
      while (!name.empty() && name.front() == ' ') name.erase(name.begin());
      while (!name.empty() && name.back() == ' ') name.pop_back();
      if (name.empty() || name == "." || name == "..") {
        name = "shared_" + std::to_string(std::time(nullptr)) + ".bin";
      }
      for (char &c : name) {
        if (c == '<' || c == '>' || c == ':' || c == '"' || c == '/' || c == '\\' || c == '|' || c == '?' || c == '*') {
          c = '_';
        }
      }

      fs::path target = base_dir / fs::path(utf8_to_wide(name));
      if (!fs::exists(target, ec)) return target;

      std::wstring stem = target.stem().wstring();
      std::wstring ext = target.extension().wstring();
      for (int idx = 1; idx < 10000; ++idx) {
        fs::path cand = base_dir / (stem + L" (" + std::to_wstring(idx) + L")" + ext);
        if (!fs::exists(cand, ec)) return cand;
      }
      return target;
    }

    // -------------------------------------------------------------------------
    // Dynamic SendTo Shortcut (Native COM IShellLinkW)
    // -------------------------------------------------------------------------
    void sync_sendto_shortcut(bool enabled) {
      fs::path sendto_dir = get_user_known_folder(FOLDERID_SendTo);
      if (sendto_dir.empty()) return;
      fs::path lnk_path = sendto_dir / L"Super-Artemis.lnk";

      if (!enabled) {
        std::error_code ec;
        fs::remove(lnk_path, ec);
        return;
      }

      wchar_t exe_buf[MAX_PATH] = {};
      if (!GetModuleFileNameW(nullptr, exe_buf, MAX_PATH)) return;
      std::wstring exe_path(exe_buf);
      std::wstring work_dir = fs::path(exe_path).parent_path().wstring();

      HRESULT hr_co = CoInitializeEx(nullptr, COINIT_APARTMENTTHREADED);
      IShellLinkW *psl = nullptr;
      if (SUCCEEDED(CoCreateInstance(CLSID_ShellLink, nullptr, CLSCTX_INPROC_SERVER, IID_IShellLinkW, (void **) &psl))) {
        psl->SetPath(exe_path.c_str());
        psl->SetArguments(L"--send-file");
        psl->SetWorkingDirectory(work_dir.c_str());
        psl->SetDescription(L"Send to active Super-Artemis session");
        psl->SetIconLocation(exe_path.c_str(), 0);
        psl->SetShowCmd(SW_SHOWMINNOACTIVE);

        IPersistFile *ppf = nullptr;
        if (SUCCEEDED(psl->QueryInterface(IID_IPersistFile, (void **) &ppf))) {
          ppf->Save(lnk_path.c_str(), TRUE);
          ppf->Release();
        }
        psl->Release();
      }
      if (SUCCEEDED(hr_co)) CoUninitialize();
    }

    // -------------------------------------------------------------------------
    // Native GDI+ Image Encoding/Decoding (PNG <-> DIB + fast 1920px resize)
    // -------------------------------------------------------------------------
    bool get_encoder_clsid(const wchar_t *mime, CLSID *out_clsid) {
      UINT num = 0, size = 0;
      Gdiplus::GetImageEncodersSize(&num, &size);
      if (size == 0) return false;
      std::vector<uint8_t> buf(size);
      auto *codecs = reinterpret_cast<Gdiplus::ImageCodecInfo *>(buf.data());
      if (Gdiplus::GetImageEncoders(num, size, codecs) != Gdiplus::Ok) return false;
      for (UINT i = 0; i < num; ++i) {
        if (codecs[i].MimeType && wcscmp(codecs[i].MimeType, mime) == 0) {
          *out_clsid = codecs[i].Clsid;
          return true;
        }
      }
      return false;
    }

    std::vector<uint8_t> encode_bitmap(Gdiplus::Bitmap *bmp, const wchar_t *mime) {
      CLSID clsid {};
      if (!get_encoder_clsid(mime, &clsid)) return {};
      IStream *stream = nullptr;
      if (FAILED(CreateStreamOnHGlobal(nullptr, TRUE, &stream))) return {};
      std::vector<uint8_t> out;
      if (bmp->Save(stream, &clsid, nullptr) == Gdiplus::Ok) {
        HGLOBAL hg = nullptr;
        if (SUCCEEDED(GetHGlobalFromStream(stream, &hg)) && hg) {
          SIZE_T sz = GlobalSize(hg);
          void *ptr = GlobalLock(hg);
          if (ptr && sz > 0) {
            out.assign(reinterpret_cast<uint8_t *>(ptr), reinterpret_cast<uint8_t *>(ptr) + sz);
          }
          if (ptr) GlobalUnlock(hg);
        }
      }
      stream->Release();
      return out;
    }

    std::unique_ptr<Gdiplus::Bitmap> load_bitmap_from_bytes(const uint8_t *data, size_t len) {
      HGLOBAL hg = GlobalAlloc(GMEM_MOVEABLE, len);
      if (!hg) return nullptr;
      void *ptr = GlobalLock(hg);
      if (!ptr) {
        GlobalFree(hg);
        return nullptr;
      }
      std::memcpy(ptr, data, len);
      GlobalUnlock(hg);

      IStream *stream = nullptr;
      if (FAILED(CreateStreamOnHGlobal(hg, TRUE, &stream))) {
        GlobalFree(hg);
        return nullptr;
      }
      std::unique_ptr<Gdiplus::Bitmap> src(Gdiplus::Bitmap::FromStream(stream));
      if (!src || src->GetLastStatus() != Gdiplus::Ok) {
        stream->Release();
        return nullptr;
      }
      UINT w = src->GetWidth();
      UINT h = src->GetHeight();
      auto copy = std::make_unique<Gdiplus::Bitmap>(w, h, PixelFormat24bppRGB);
      Gdiplus::Graphics g(copy.get());
      g.DrawImage(src.get(), 0, 0, (int) w, (int) h);
      src.reset();
      stream->Release();
      return copy;
    }

    std::unique_ptr<Gdiplus::Bitmap> resize_bitmap_fast(Gdiplus::Bitmap *src, UINT new_w, UINT new_h) {
      auto dst = std::make_unique<Gdiplus::Bitmap>(new_w, new_h, PixelFormat24bppRGB);
      Gdiplus::Graphics g(dst.get());
      g.SetInterpolationMode(Gdiplus::InterpolationModeBilinear);
      g.SetCompositingMode(Gdiplus::CompositingModeSourceCopy);
      g.DrawImage(src, 0, 0, (int) new_w, (int) new_h);
      return dst;
    }

    std::vector<uint8_t> dib_to_png(const uint8_t *dib, size_t len) {
      if (len < 40) return {};
      uint32_t hdr_size = 0, compression = 0;
      std::memcpy(&hdr_size, dib, 4);
      std::memcpy(&compression, dib + 16, 4);
      uint32_t pixel_offset = hdr_size + ((compression == 3 && hdr_size == 40) ? 12 : 0);

      std::vector<uint8_t> bmp_file(14 + len);
      bmp_file[0] = 'B';
      bmp_file[1] = 'M';
      uint32_t file_size = (uint32_t) (14 + len);
      uint32_t off_bits = 14 + pixel_offset;
      std::memcpy(bmp_file.data() + 2, &file_size, 4);
      std::memset(bmp_file.data() + 6, 0, 4);
      std::memcpy(bmp_file.data() + 10, &off_bits, 4);
      std::memcpy(bmp_file.data() + 14, dib, len);

      auto bmp = load_bitmap_from_bytes(bmp_file.data(), bmp_file.size());
      if (!bmp) return {};
      return encode_bitmap(bmp.get(), L"image/png");
    }

    // -------------------------------------------------------------------------
    // STA Clipboard Thread with Hidden Top-Level HWND + AddClipboardFormatListener
    // -------------------------------------------------------------------------
    bool open_clipboard_retry(HWND hwnd) {
      for (int attempt = 0; attempt < 5; ++attempt) {
        if (OpenClipboard(hwnd)) return true;
        Sleep(25);
      }
      return false;
    }

    ClipItem read_windows_clipboard_on_hwnd(HWND hwnd) {
      ClipItem item;
      item.type = "empty";
      std::lock_guard<std::mutex> lk(g_clip_mtx);
      if (!open_clipboard_retry(hwnd)) return item;

      struct Guard { ~Guard() { CloseClipboard(); } } guard;

      if (IsClipboardFormatAvailable(CF_UNICODETEXT)) {
        HANDLE h = GetClipboardData(CF_UNICODETEXT);
        if (h) {
          const wchar_t *ptr = reinterpret_cast<const wchar_t *>(GlobalLock(h));
          if (ptr) {
            std::wstring ws(ptr);
            GlobalUnlock(h);
            if (!ws.empty()) {
              item.type = "text";
              item.text = wide_to_utf8(ws);
              item.hash = sha256_short(item.text.data(), item.text.size());
              return item;
            }
          }
        }
      }

      if (g_cf_png && IsClipboardFormatAvailable(g_cf_png)) {
        HANDLE h = GetClipboardData(g_cf_png);
        if (h) {
          SIZE_T sz = GlobalSize(h);
          const uint8_t *ptr = reinterpret_cast<const uint8_t *>(GlobalLock(h));
          if (ptr && sz > 0 && sz <= kMaxClipboardBytes) {
            std::vector<uint8_t> png(ptr, ptr + sz);
            GlobalUnlock(h);
            item.type = "image";
            item.mime = "image/png";
            item.hash = sha256_short(png.data(), png.size());
            item.base64 = base64_encode(png.data(), png.size());
            return item;
          }
          if (ptr) GlobalUnlock(h);
        }
      }

      if (IsClipboardFormatAvailable(CF_DIB)) {
        HANDLE h = GetClipboardData(CF_DIB);
        if (h) {
          SIZE_T sz = GlobalSize(h);
          const uint8_t *ptr = reinterpret_cast<const uint8_t *>(GlobalLock(h));
          if (ptr && sz > 40 && sz <= kMaxClipboardBytes * 2) {
            std::vector<uint8_t> dib(ptr, ptr + sz);
            GlobalUnlock(h);
            auto png = dib_to_png(dib.data(), dib.size());
            if (!png.empty()) {
              item.type = "image";
              item.mime = "image/png";
              item.hash = sha256_short(png.data(), png.size());
              item.base64 = base64_encode(png.data(), png.size());
              return item;
            }
          } else if (ptr) {
            GlobalUnlock(h);
          }
        }
      }
      return item;
    }

    bool write_windows_clipboard_on_hwnd(HWND hwnd, const nlohmann::json &payload) {
      std::string ctype = payload.value("type", "text");
      std::lock_guard<std::mutex> lk(g_clip_mtx);
      if (!open_clipboard_retry(hwnd)) return false;

      bool ok = false;
      EmptyClipboard();

      if (ctype == "text") {
        std::string text = payload.value("text", "");
        std::string norm;
        norm.reserve(text.size() + 16);
        for (size_t i = 0; i < text.size(); ++i) {
          if (text[i] == '\r' && i + 1 < text.size() && text[i + 1] == '\n') {
            norm += "\r\n";
            ++i;
          } else if (text[i] == '\n') {
            norm += "\r\n";
          } else {
            norm.push_back(text[i]);
          }
        }
        std::wstring ws = utf8_to_wide(norm);
        size_t bytes = (ws.size() + 1) * sizeof(wchar_t);
        HGLOBAL h = GlobalAlloc(GMEM_MOVEABLE, bytes);
        if (h) {
          void *ptr = GlobalLock(h);
          if (ptr) {
            std::memcpy(ptr, ws.c_str(), bytes);
            GlobalUnlock(h);
            if (SetClipboardData(CF_UNICODETEXT, h)) {
              ok = true;
              g_last_remote_hash = sha256_short(norm.data(), norm.size());
            } else {
              GlobalFree(h);
            }
          } else {
            GlobalFree(h);
          }
        }
      } else if (ctype == "image") {
        std::string b64 = payload.value("base64", "");
        if (b64.empty()) b64 = payload.value("data", "");
        if (!b64.empty()) {
          auto raw_img = base64_decode(b64);
          auto bmp = load_bitmap_from_bytes(raw_img.data(), raw_img.size());
          if (bmp) {
            UINT w = bmp->GetWidth();
            UINT h = bmp->GetHeight();
            UINT max_dim = std::max(w, h);
            if (max_dim > 1600) {
              double scale = 1600.0 / (double) max_dim;
              bmp = resize_bitmap_fast(bmp.get(), std::max(1u, (UINT) (w * scale)), std::max(1u, (UINT) (h * scale)));
            }
            auto png_norm = encode_bitmap(bmp.get(), L"image/png");
            while (png_norm.size() > 2200000 && bmp->GetWidth() > 720 && bmp->GetHeight() > 540) {
              bmp = resize_bitmap_fast(bmp.get(), (UINT) (bmp->GetWidth() * 0.8), (UINT) (bmp->GetHeight() * 0.8));
              png_norm = encode_bitmap(bmp.get(), L"image/png");
            }
            auto bmp_bytes = encode_bitmap(bmp.get(), L"image/bmp");

            if (g_cf_png && !png_norm.empty()) {
              HGLOBAL hp = GlobalAlloc(GMEM_MOVEABLE, png_norm.size());
              if (hp) {
                void *pptr = GlobalLock(hp);
                if (pptr) {
                  std::memcpy(pptr, png_norm.data(), png_norm.size());
                  GlobalUnlock(hp);
                  if (SetClipboardData(g_cf_png, hp)) ok = true;
                  else GlobalFree(hp);
                } else {
                  GlobalFree(hp);
                }
              }
            }
            if (bmp_bytes.size() > 14) {
              size_t dib_len = bmp_bytes.size() - 14;
              HGLOBAL hd = GlobalAlloc(GMEM_MOVEABLE, dib_len);
              if (hd) {
                void *dptr = GlobalLock(hd);
                if (dptr) {
                  std::memcpy(dptr, bmp_bytes.data() + 14, dib_len);
                  GlobalUnlock(hd);
                  if (SetClipboardData(CF_DIB, hd)) ok = true;
                  else GlobalFree(hd);
                } else {
                  GlobalFree(hd);
                }
              }
            }
            if (ok && !png_norm.empty()) {
              g_last_remote_hash = sha256_short(png_norm.data(), png_norm.size());
            }
          }
        }
      }

      CloseClipboard();
      g_last_os_seq = GetClipboardSequenceNumber();
      return ok;
    }

    struct WriteClipboardReq {
      const nlohmann::json *payload = nullptr;
      bool ok = false;
    };

    LRESULT CALLBACK clip_wnd_proc(HWND hwnd, UINT msg, WPARAM wparam, LPARAM lparam) {
      switch (msg) {
        case WM_CLIPBOARDUPDATE: {
          DWORD cur_seq = GetClipboardSequenceNumber();
          if (cur_seq != g_last_os_seq) {
            g_last_os_seq = cur_seq;
            ClipItem item = read_windows_clipboard_on_hwnd(hwnd);
            if ((item.type == "text" || item.type == "image") && !item.hash.empty() && item.hash != g_last_remote_hash) {
              std::lock_guard<std::mutex> lk(g_hist_mtx);
              if (g_history.empty() || g_history.back().hash != item.hash) {
                item.seq = ++g_history_seq;
                if (g_history.size() >= kHistoryMax) g_history.pop_front();
                g_history.push_back(std::move(item));
              }
            }
          }
          return 0;
        }
        case WM_APP_CLIP_READ: {
          auto *out = reinterpret_cast<ClipItem *>(lparam);
          if (out) *out = read_windows_clipboard_on_hwnd(hwnd);
          return 0;
        }
        case WM_APP_CLIP_WRITE: {
          auto *req = reinterpret_cast<WriteClipboardReq *>(lparam);
          if (req && req->payload) {
            req->ok = write_windows_clipboard_on_hwnd(hwnd, *req->payload);
          }
          return 0;
        }
        case WM_APP_CLIP_STOP: {
          RemoveClipboardFormatListener(hwnd);
          DestroyWindow(hwnd);
          PostQuitMessage(0);
          return 0;
        }
        case WM_QUERYENDSESSION:
          return TRUE;
        case WM_ENDSESSION:
          if (wparam) {
            g_running.store(false);
            sync_sendto_shortcut(false);
            RemoveClipboardFormatListener(hwnd);
            DestroyWindow(hwnd);
            PostQuitMessage(0);
          }
          return 0;
        case WM_DESTROY:
          PostQuitMessage(0);
          return 0;
      }
      return DefWindowProcW(hwnd, msg, wparam, lparam);
    }

    void clipboard_sta_loop() {
      HINSTANCE hinst = GetModuleHandleW(nullptr);
      WNDCLASSEXW wc {};
      wc.cbSize = sizeof(wc);
      wc.lpfnWndProc = clip_wnd_proc;
      wc.hInstance = hinst;
      wc.lpszClassName = L"ApolloVibeClipboardClass";
      RegisterClassExW(&wc);

      HWND hwnd = CreateWindowExW(
        0,
        L"ApolloVibeClipboardClass",
        L"ApolloVibeClipboard",
        WS_OVERLAPPEDWINDOW,
        0, 0, 0, 0,
        nullptr,
        nullptr,
        hinst,
        nullptr
      );

      if (hwnd) {
        AddClipboardFormatListener(hwnd);
        g_last_os_seq = GetClipboardSequenceNumber();
        g_clip_hwnd = hwnd;
      }
      if (g_clip_ready_evt) SetEvent(g_clip_ready_evt);

      if (hwnd) {
        MSG msg {};
        while (GetMessageW(&msg, nullptr, 0, 0) > 0) {
          TranslateMessage(&msg);
          DispatchMessageW(&msg);
        }
      }
      g_clip_hwnd = nullptr;
      UnregisterClassW(L"ApolloVibeClipboardClass", hinst);
    }

    ClipItem read_windows_clipboard() {
      HWND hwnd = g_clip_hwnd;
      if (!hwnd) return read_windows_clipboard_on_hwnd(nullptr);
      ClipItem item;
      SendMessageW(hwnd, WM_APP_CLIP_READ, 0, reinterpret_cast<LPARAM>(&item));
      return item;
    }

    bool write_windows_clipboard(const nlohmann::json &payload) {
      HWND hwnd = g_clip_hwnd;
      if (!hwnd) return write_windows_clipboard_on_hwnd(nullptr, payload);
      WriteClipboardReq req {&payload, false};
      SendMessageW(hwnd, WM_APP_CLIP_WRITE, 0, reinterpret_cast<LPARAM>(&req));
      return req.ok;
    }

    // -------------------------------------------------------------------------
    // Outbound File Streaming (PC -> Active Super-Artemis Client)
    // -------------------------------------------------------------------------
    bool stream_file_to_client(const ActiveClient &client, const fs::path &filepath) {
      std::error_code ec;
      if (!fs::is_regular_file(filepath, ec)) return false;
      uint64_t file_size = fs::file_size(filepath, ec);
      if (ec) return false;

      std::string fname = wide_to_utf8(filepath.filename().wstring());
      std::string encoded_name = url_encode(fname);

      asio::io_context ioc;
      tcp::socket sock(ioc);
      tcp::resolver resolver(ioc);
      boost::system::error_code bec;
      auto endpoints = resolver.resolve(client.ip, std::to_string(client.port), bec);
      if (bec) return false;
      asio::connect(sock, endpoints, bec);
      if (bec) return false;
      sock.set_option(tcp::no_delay(true), bec);

      std::ostringstream req;
      req << "PUT /receive-file?name=" << encoded_name << " HTTP/1.1\r\n"
          << "Host: " << client.ip << ":" << client.port << "\r\n"
          << "Content-Type: application/octet-stream\r\n"
          << "Content-Length: " << file_size << "\r\n"
          << "Connection: close\r\n\r\n";
      std::string hdr = req.str();
      asio::write(sock, asio::buffer(hdr), bec);
      if (bec) return false;

      std::ifstream ifs(filepath, std::ios::binary);
      if (!ifs) return false;
      std::vector<char> buf(kStreamChunkBytes);
      while (ifs) {
        ifs.read(buf.data(), (std::streamsize) buf.size());
        std::streamsize got = ifs.gcount();
        if (got > 0) {
          asio::write(sock, asio::buffer(buf.data(), (size_t) got), bec);
          if (bec) return false;
        }
      }

      asio::streambuf resp_buf;
      asio::read_until(sock, resp_buf, "\r\n", bec);
      if (bec) return false;
      std::istream is(&resp_buf);
      std::string status_line;
      std::getline(is, status_line);
      return status_line.find(" 200 ") != std::string::npos;
    }

    // -------------------------------------------------------------------------
    // Lightweight Streaming HTTP/1.1 Request Handler (supports unlimited GB!)
    // -------------------------------------------------------------------------
    void send_json_response(tcp::socket &sock, int code, const nlohmann::json &j) {
      std::string body = j.dump();
      const char *reason = (code == 200) ? "OK" : (code == 400) ? "Bad Request" : (code == 404) ? "Not Found" : (code == 413) ? "Payload Too Large" : "Internal Server Error";
      std::ostringstream oss;
      oss << "HTTP/1.1 " << code << " " << reason << "\r\n"
          << "Content-Type: application/json; charset=utf-8\r\n"
          << "Content-Length: " << body.size() << "\r\n"
          << "Connection: close\r\n\r\n"
          << body;
      std::string raw = oss.str();
      boost::system::error_code ec;
      asio::write(sock, asio::buffer(raw), ec);
    }

    std::string get_query_param(const std::string &query, const std::string &key) {
      size_t pos = 0;
      while (pos < query.size()) {
        size_t amp = query.find('&', pos);
        std::string pair = (amp == std::string::npos) ? query.substr(pos) : query.substr(pos, amp - pos);
        size_t eq = pair.find('=');
        if (eq != std::string::npos && pair.substr(0, eq) == key) {
          return url_decode(pair.substr(eq + 1));
        }
        if (amp == std::string::npos) break;
        pos = amp + 1;
      }
      return {};
    }

    void handle_connection(std::shared_ptr<tcp::socket> sock_ptr) {
      tcp::socket &sock = *sock_ptr;
      boost::system::error_code ec;
      sock.set_option(tcp::no_delay(true), ec);

      asio::streambuf sbuf;
      asio::read_until(sock, sbuf, "\r\n\r\n", ec);
      if (ec) return;

      std::istream is(&sbuf);
      std::string req_line;
      if (!std::getline(is, req_line)) return;
      if (!req_line.empty() && req_line.back() == '\r') req_line.pop_back();

      std::istringstream rl(req_line);
      std::string method, target, http_ver;
      rl >> method >> target >> http_ver;

      std::string path = target;
      std::string query;
      auto qpos = target.find('?');
      if (qpos != std::string::npos) {
        path = target.substr(0, qpos);
        query = target.substr(qpos + 1);
      }

      std::map<std::string, std::string> headers;
      std::string hline;
      while (std::getline(is, hline)) {
        if (!hline.empty() && hline.back() == '\r') hline.pop_back();
        if (hline.empty()) break;
        auto colon = hline.find(':');
        if (colon != std::string::npos) {
          std::string k = to_lower_ascii(hline.substr(0, colon));
          std::string v = hline.substr(colon + 1);
          while (!v.empty() && v.front() == ' ') v.erase(v.begin());
          headers[k] = v;
        }
      }

      auto read_exact_body = [&](size_t max_len, std::string &out) -> bool {
        auto it = headers.find("content-length");
        if (it == headers.end()) return true;
        uint64_t clen = std::strtoull(it->second.c_str(), nullptr, 10);
        if (clen > max_len) return false;
        out.resize((size_t) clen);
        size_t copied = 0;
        if (sbuf.size() > 0) {
          size_t take = std::min((size_t) clen, sbuf.size());
          is.read(out.data(), (std::streamsize) take);
          copied = take;
        }
        while (copied < clen) {
          size_t n = sock.read_some(asio::buffer(out.data() + copied, (size_t) clen - copied), ec);
          if (ec || n == 0) return false;
          copied += n;
        }
        return true;
      };

      // ---- GET /health ----
      if (method == "GET" && path == "/health") {
        uint64_t seq = 0;
        {
          std::lock_guard<std::mutex> lk(g_hist_mtx);
          seq = g_history_seq;
        }
        send_json_response(sock, 200, {
          {"ok", true},
          {"version", 4},
          {"engine", "apollovibe-native"},
          {"features", {"text", "image", "history", "file-share"}},
          {"seq", seq}
        });
        return;
      }

      // ---- GET /active-client ----
      if (method == "GET" && path == "/active-client") {
        std::lock_guard<std::mutex> lk(g_client_mtx);
        if (g_active_client.valid) {
          send_json_response(sock, 200, {
            {"ip", g_active_client.ip},
            {"port", g_active_client.port},
            {"name", g_active_client.name},
            {"ts", g_active_client.ts}
          });
        } else {
          send_json_response(sock, 200, nlohmann::json::object());
        }
        return;
      }

      // ---- GET /clipboard ----
      if (method == "GET" && path == "/clipboard") {
        std::string since_str = get_query_param(query, "since");
        if (!since_str.empty()) {
          uint64_t since = std::strtoull(since_str.c_str(), nullptr, 10);
          nlohmann::json items = nlohmann::json::array();
          uint64_t cur_seq = 0;
          {
            std::lock_guard<std::mutex> lk(g_hist_mtx);
            cur_seq = g_history_seq;
            for (const auto &it : g_history) {
              if (it.seq > since) {
                nlohmann::json entry = {{"seq", it.seq}, {"type", it.type}, {"hash", it.hash}};
                if (it.type == "text") entry["text"] = it.text;
                else {
                  entry["mime"] = it.mime;
                  entry["base64"] = it.base64;
                }
                items.push_back(std::move(entry));
              }
            }
          }
          send_json_response(sock, 200, {{"seq", cur_seq}, {"items", items}});
        } else {
          ClipItem item = read_windows_clipboard();
          uint64_t cur_seq = 0;
          {
            std::lock_guard<std::mutex> lk(g_hist_mtx);
            cur_seq = g_history_seq;
          }
          nlohmann::json res = {{"type", item.type}, {"seq", cur_seq}};
          if (item.type == "text") {
            res["text"] = item.text;
            res["hash"] = item.hash;
          } else if (item.type == "image") {
            res["mime"] = item.mime;
            res["base64"] = item.base64;
            res["hash"] = item.hash;
          }
          send_json_response(sock, 200, res);
        }
        return;
      }

      // ---- POST /clipboard ----
      if (method == "POST" && path == "/clipboard") {
        std::string body;
        if (!read_exact_body(kMaxClipboardBytes, body) || body.empty()) {
          send_json_response(sock, 413, {{"error", "invalid payload size"}});
          return;
        }
        try {
          auto j = nlohmann::json::parse(body);
          bool ok = write_windows_clipboard(j);
          uint64_t cur_seq = 0;
          {
            std::lock_guard<std::mutex> lk(g_hist_mtx);
            cur_seq = g_history_seq;
          }
          send_json_response(sock, ok ? 200 : 500, {{"ok", ok}, {"seq", cur_seq}});
        } catch (const std::exception &e) {
          send_json_response(sock, 400, {{"error", e.what()}});
        }
        return;
      }

      // ---- POST /register-client ----
      if (method == "POST" && path == "/register-client") {
        std::string body;
        if (!read_exact_body(65536, body)) {
          send_json_response(sock, 400, {{"ok", false}});
          return;
        }
        try {
          auto j = body.empty() ? nlohmann::json::object() : nlohmann::json::parse(body);
          std::string peer_ip = sock.remote_endpoint(ec).address().to_string();
          std::string ip = j.value("ip", "");
          if (ip.empty()) ip = peer_ip;
          uint16_t port = (uint16_t) j.value("port", 47997);
          std::string name = j.value("name", ip);
          bool allow_send = j.value(
            "allowSendToClient",
            j.value("allow_send_to_client", j.value("allow_file_download", true))
          );

          {
            std::lock_guard<std::mutex> lk(g_client_mtx);
            g_active_client = {ip, port, name, (int64_t) std::time(nullptr), true};
          }
          sync_sendto_shortcut(allow_send);
          send_json_response(sock, 200, {
            {"ok", true},
            {"client", {{"ip", ip}, {"port", port}, {"name", name}}}
          });
        } catch (const std::exception &e) {
          send_json_response(sock, 400, {{"ok", false}, {"error", e.what()}});
        }
        return;
      }

      // ---- POST /unregister-client ----
      if (method == "POST" && path == "/unregister-client") {
        {
          std::lock_guard<std::mutex> lk(g_client_mtx);
          g_active_client = {};
        }
        sync_sendto_shortcut(false);
        send_json_response(sock, 200, {{"ok", true}});
        return;
      }

      // ---- POST /send-to-client (local loopback from sunshine.exe --send-file) ----
      if (method == "POST" && path == "/send-to-client") {
        std::string peer_ip = sock.remote_endpoint(ec).address().to_string();
        if (peer_ip != "127.0.0.1" && peer_ip != "::1") {
          send_json_response(sock, 403, {{"ok", false}, {"error", "loopback only"}});
          return;
        }
        std::string body;
        if (!read_exact_body(1024 * 1024, body)) {
          send_json_response(sock, 400, {{"ok", false}});
          return;
        }
        ActiveClient client;
        {
          std::lock_guard<std::mutex> lk(g_client_mtx);
          client = g_active_client;
        }
        if (!client.valid) {
          send_json_response(sock, 404, {{"ok", false}, {"error", "no active client"}});
          return;
        }
        try {
          auto j = nlohmann::json::parse(body);
          int sent = 0;
          for (const auto &fp_val : j.value("files", nlohmann::json::array())) {
            fs::path fp(utf8_to_wide(fp_val.get<std::string>()));
            if (stream_file_to_client(client, fp)) ++sent;
          }
          send_json_response(sock, 200, {{"ok", sent > 0}, {"sent", sent}});
        } catch (const std::exception &e) {
          send_json_response(sock, 400, {{"ok", false}, {"error", e.what()}});
        }
        return;
      }

      // ---- PUT/POST /upload-file (streaming unlimited GB) ----
      if ((method == "PUT" || method == "POST") && path == "/upload-file") {
        std::string raw_name = get_query_param(query, "name");
        if (raw_name.empty()) {
          auto it = headers.find("x-file-name");
          if (it != headers.end()) raw_name = url_decode(it->second);
          else raw_name = "shared_file.bin";
        }
        std::string dir_spec = get_query_param(query, "dir");
        if (dir_spec.empty()) {
          auto it = headers.find("x-receive-dir");
          if (it != headers.end()) dir_spec = url_decode(it->second);
          else dir_spec = "Desktop";
        }

        fs::path target = safe_unique_path(raw_name, dir_spec);
        fs::path tmp = target;
        tmp += L".part";

        auto t0 = std::chrono::steady_clock::now();
        uint64_t total_written = 0;
        bool ok = true;

        try {
          std::ofstream ofs(tmp, std::ios::binary);
          if (!ofs) throw std::runtime_error("cannot open output file");
          std::vector<char> buf(kStreamChunkBytes);

          bool is_chunked = false;
          auto te_it = headers.find("transfer-encoding");
          if (te_it != headers.end() && to_lower_ascii(te_it->second).find("chunked") != std::string::npos) {
            is_chunked = true;
          }

          auto read_more = [&](char *dst, size_t want) -> size_t {
            if (sbuf.size() > 0) {
              size_t take = std::min(want, sbuf.size());
              is.read(dst, (std::streamsize) take);
              return take;
            }
            size_t n = sock.read_some(asio::buffer(dst, want), ec);
            return ec ? 0 : n;
          };

          if (is_chunked) {
            while (true) {
              if (sbuf.size() == 0) {
                asio::read_until(sock, sbuf, "\r\n", ec);
                if (ec) { ok = false; break; }
              }
              std::string sz_line;
              std::getline(is, sz_line);
              if (!sz_line.empty() && sz_line.back() == '\r') sz_line.pop_back();
              auto semi = sz_line.find(';');
              if (semi != std::string::npos) sz_line.resize(semi);
              if (sz_line.empty()) continue;
              uint64_t chunk_sz = std::strtoull(sz_line.c_str(), nullptr, 16);
              if (chunk_sz == 0) break;
              uint64_t rem = chunk_sz;
              while (rem > 0) {
                size_t got = read_more(buf.data(), (size_t) std::min<uint64_t>(buf.size(), rem));
                if (got == 0) { ok = false; break; }
                ofs.write(buf.data(), (std::streamsize) got);
                total_written += got;
                rem -= got;
              }
              if (!ok) break;
              char crlf[2];
              size_t need = 2;
              while (need > 0) {
                size_t got = read_more(crlf, need);
                if (got == 0) break;
                need -= got;
              }
            }
          } else {
            uint64_t clen = 0;
            auto cl_it = headers.find("content-length");
            if (cl_it != headers.end()) clen = std::strtoull(cl_it->second.c_str(), nullptr, 10);
            uint64_t rem = clen;
            while (rem > 0) {
              size_t got = read_more(buf.data(), (size_t) std::min<uint64_t>(buf.size(), rem));
              if (got == 0) { ok = false; break; }
              ofs.write(buf.data(), (std::streamsize) got);
              total_written += got;
              rem -= got;
            }
          }
          ofs.close();

          if (ok) {
            std::error_code rec;
            fs::rename(tmp, target, rec);
            if (rec) {
              fs::remove(tmp, rec);
              throw std::runtime_error("failed to finalize file");
            }
            double elapsed = std::max(0.001, std::chrono::duration<double>(std::chrono::steady_clock::now() - t0).count());
            double mbps = std::round(((double) total_written / (1024.0 * 1024.0)) / elapsed * 10.0) / 10.0;
            send_json_response(sock, 200, {
              {"ok", true},
              {"name", wide_to_utf8(target.filename().wstring())},
              {"path", wide_to_utf8(target.wstring())},
              {"bytes", total_written},
              {"mbps", mbps}
            });
          } else {
            std::error_code rec;
            fs::remove(tmp, rec);
            send_json_response(sock, 500, {{"ok", false}, {"error", "incomplete upload"}});
          }
        } catch (const std::exception &e) {
          std::error_code rec;
          fs::remove(tmp, rec);
          send_json_response(sock, 500, {{"ok", false}, {"error", e.what()}});
        }
        return;
      }

      send_json_response(sock, 404, {{"error", "not found"}});
    }

    void do_accept() {
      if (!g_running.load() || !g_acceptor) return;
      auto sock = std::make_shared<tcp::socket>(*g_ioc);
      g_acceptor->async_accept(*sock, [sock](const boost::system::error_code &ec) {
        if (!ec && g_running.load()) {
          std::thread([sock]() { handle_connection(sock); }).detach();
        }
        if (g_running.load()) do_accept();
      });
    }

    bool start_inprocess(bool log_errors) {
      if (g_running.exchange(true)) return true;

      Gdiplus::GdiplusStartupInput gdip_in;
      Gdiplus::GdiplusStartup(&g_gdiplus_token, &gdip_in, nullptr);
      g_cf_png = RegisterClipboardFormatW(L"PNG");

      g_clip_ready_evt = CreateEventW(nullptr, TRUE, FALSE, nullptr);
      g_clip_sta_thread = std::thread(clipboard_sta_loop);
      if (g_clip_ready_evt) {
        WaitForSingleObject(g_clip_ready_evt, 3000);
        CloseHandle(g_clip_ready_evt);
        g_clip_ready_evt = nullptr;
      }

      std::atomic<bool> bind_ok {false};
      HANDLE srv_ready = CreateEventW(nullptr, TRUE, FALSE, nullptr);
      g_server_thread = std::thread([&]() {
        try {
          g_ioc = std::make_unique<asio::io_context>();
          g_acceptor = std::make_unique<tcp::acceptor>(*g_ioc);
          tcp::endpoint ep(tcp::v4(), kBridgePort);
          g_acceptor->open(ep.protocol());
          g_acceptor->set_option(asio::socket_base::reuse_address(true));
          g_acceptor->bind(ep);
          g_acceptor->listen();
          bind_ok.store(true);
          if (log_errors) {
            BOOST_LOG(info) << "ApolloVibe native companion bridge listening on port " << kBridgePort;
          }
          if (srv_ready) SetEvent(srv_ready);
          do_accept();
          g_ioc->run();
        } catch (const std::exception &e) {
          if (log_errors) {
            BOOST_LOG(warning) << "ApolloVibe native companion bridge error: " << e.what();
          }
          if (srv_ready) SetEvent(srv_ready);
        }
      });

      if (srv_ready) {
        WaitForSingleObject(srv_ready, 3000);
        CloseHandle(srv_ready);
      }
      return bind_ok.load();
    }

    void stop_inprocess() {
      if (!g_running.exchange(false)) return;
      sync_sendto_shortcut(false);
      if (g_acceptor) {
        boost::system::error_code ec;
        g_acceptor->close(ec);
      }
      if (g_ioc) g_ioc->stop();
      if (g_server_thread.joinable()) g_server_thread.join();

      if (g_clip_hwnd) {
        PostMessageW(g_clip_hwnd, WM_APP_CLIP_STOP, 0, 0);
      }
      if (g_clip_sta_thread.joinable()) g_clip_sta_thread.join();

      g_acceptor.reset();
      g_ioc.reset();
      if (g_gdiplus_token) {
        Gdiplus::GdiplusShutdown(g_gdiplus_token);
        g_gdiplus_token = 0;
      }
    }

    // -------------------------------------------------------------------------
    // Supervisor Loop (runs inside SYSTEM Sunshine.exe -> launches Medium-IL worker)
    // -------------------------------------------------------------------------
    void supervisor_loop() {
      wchar_t exe_buf[MAX_PATH] = {};
      if (!GetModuleFileNameW(nullptr, exe_buf, MAX_PATH)) return;
      std::wstring work_dir = fs::path(exe_buf).parent_path().wstring();
      DWORD self_pid = GetCurrentProcessId();
      std::wstring stop_evt_name = L"Local\\ApolloVibeCompanionStop_" + std::to_wstring(self_pid);

      int backoff_ms = 1000;

      while (g_supervisor_running.load()) {
        DWORD sid = WTSGetActiveConsoleSessionId();
        if (sid == 0xFFFFFFFF) {
          Sleep(1000);
          continue;
        }

        HANDLE raw_tok = query_active_medium_user_token(sid);
        if (!raw_tok) {
          Sleep(1500);
          continue;
        }

        HANDLE primary_tok = nullptr;
        BOOL dup_ok = DuplicateTokenEx(
          raw_tok,
          MAXIMUM_ALLOWED,
          nullptr,
          SecurityImpersonation,
          TokenPrimary,
          &primary_tok
        );
        CloseHandle(raw_tok);
        if (!dup_ok || !primary_tok) {
          Sleep(1500);
          continue;
        }

        LPVOID env_block = nullptr;
        CreateEnvironmentBlock(&env_block, primary_tok, FALSE);

        // Nested Job Object with KILL_ON_JOB_CLOSE so no orphan worker ever holds port 47998
        HANDLE hJob = CreateJobObjectW(nullptr, nullptr);
        if (hJob) {
          JOBOBJECT_EXTENDED_LIMIT_INFORMATION jeli {};
          jeli.BasicLimitInformation.LimitFlags = JOB_OBJECT_LIMIT_KILL_ON_JOB_CLOSE;
          SetInformationJobObject(hJob, JobObjectExtendedLimitInformation, &jeli, sizeof(jeli));
        }

        SECURITY_DESCRIPTOR stop_sd {};
        InitializeSecurityDescriptor(&stop_sd, SECURITY_DESCRIPTOR_REVISION);
        SetSecurityDescriptorDacl(&stop_sd, TRUE, nullptr, FALSE);
        SECURITY_ATTRIBUTES stop_sa {};
        stop_sa.nLength = sizeof(stop_sa);
        stop_sa.lpSecurityDescriptor = &stop_sd;
        stop_sa.bInheritHandle = FALSE;
        HANDLE hStopEvt = CreateEventW(&stop_sa, TRUE, FALSE, stop_evt_name.c_str());

        SIZE_T attr_size = 0;
        InitializeProcThreadAttributeList(nullptr, 1, 0, &attr_size);
        std::vector<uint8_t> attr_buf(attr_size);
        LPPROC_THREAD_ATTRIBUTE_LIST attr_list = reinterpret_cast<LPPROC_THREAD_ATTRIBUTE_LIST>(attr_buf.data());
        bool has_attr_list = false;
        if (attr_size > 0 && InitializeProcThreadAttributeList(attr_list, 1, 0, &attr_size)) {
          has_attr_list = true;
          if (hJob) {
            UpdateProcThreadAttribute(attr_list, 0, PROC_THREAD_ATTRIBUTE_JOB_LIST, &hJob, sizeof(hJob), nullptr, nullptr);
          }
        }

        STARTUPINFOEXW si {};
        si.StartupInfo.cb = sizeof(si);
        si.StartupInfo.lpDesktop = const_cast<LPWSTR>(L"winsta0\\default");
        si.StartupInfo.dwFlags = STARTF_USESHOWWINDOW;
        si.StartupInfo.wShowWindow = SW_HIDE;
        si.lpAttributeList = has_attr_list ? attr_list : nullptr;

        std::wstring cmd = L"\"" + std::wstring(exe_buf) + L"\" --companion-worker --parent-pid " + std::to_wstring(self_pid);
        DWORD flags = CREATE_NO_WINDOW | (has_attr_list ? EXTENDED_STARTUPINFO_PRESENT : 0) |
                      (env_block ? CREATE_UNICODE_ENVIRONMENT : 0);

        PROCESS_INFORMATION pi {};
        BOOL ok = CreateProcessAsUserW(
          primary_tok,
          exe_buf,
          cmd.data(),
          nullptr,
          nullptr,
          FALSE,
          flags,
          env_block,
          work_dir.c_str(),
          reinterpret_cast<LPSTARTUPINFOW>(&si),
          &pi
        );
        DWORD launch_err = ok ? 0 : GetLastError();

        if (has_attr_list) DeleteProcThreadAttributeList(attr_list);
        if (env_block) DestroyEnvironmentBlock(env_block);
        CloseHandle(primary_tok);

        if (!ok) {
          BOOST_LOG(warning) << "Failed to launch ApolloVibe companion worker in session " << sid << " (err=" << launch_err << ")";
          if (hStopEvt) CloseHandle(hStopEvt);
          if (hJob) CloseHandle(hJob);
          Sleep(backoff_ms);
          backoff_ms = std::min(8000, backoff_ms * 2);
          continue;
        }

        CloseHandle(pi.hThread);
        auto t_start = std::chrono::steady_clock::now();
        BOOST_LOG(info) << "Launched ApolloVibe native companion worker (PID " << pi.dwProcessId << ", session " << sid << ")";

        bool session_changed = false;
        while (g_supervisor_running.load()) {
          DWORD wait_res = WaitForSingleObject(pi.hProcess, 500);
          if (wait_res == WAIT_OBJECT_0) {
            break;
          }
          if (WTSGetActiveConsoleSessionId() != sid) {
            session_changed = true;
            break;
          }
        }

        if (!g_supervisor_running.load() || session_changed) {
          if (hStopEvt) SetEvent(hStopEvt);
          WaitForSingleObject(pi.hProcess, 2000);
          CloseHandle(pi.hProcess);
          if (hStopEvt) CloseHandle(hStopEvt);
          if (hJob) CloseHandle(hJob);
          backoff_ms = 1000;
          continue;
        }

        DWORD exit_code = 0;
        GetExitCodeProcess(pi.hProcess, &exit_code);
        CloseHandle(pi.hProcess);
        if (hStopEvt) CloseHandle(hStopEvt);
        if (hJob) CloseHandle(hJob);

        auto alive_ms = std::chrono::duration_cast<std::chrono::milliseconds>(std::chrono::steady_clock::now() - t_start).count();
        if (alive_ms >= 15000) backoff_ms = 1000;
        BOOST_LOG(warning) << "ApolloVibe companion worker exited unexpectedly (code=" << exit_code << ", alive=" << alive_ms << "ms); restarting in " << backoff_ms << "ms";
        Sleep(backoff_ms);
        backoff_ms = std::min(8000, backoff_ms * 2);
      }
    }
  }  // namespace

  int run_send_file_cli() {
    int wargc = 0;
    LPWSTR *wargv = CommandLineToArgvW(GetCommandLineW(), &wargc);
    if (!wargv) return 1;

    nlohmann::json files = nlohmann::json::array();
    for (int i = 2; i < wargc; ++i) {
      files.push_back(wide_to_utf8(wargv[i]));
    }
    LocalFree(wargv);
    if (files.empty()) return 0;

    std::string body = nlohmann::json {{"files", files}}.dump();
    try {
      asio::io_context ioc;
      tcp::socket sock(ioc);
      sock.connect(tcp::endpoint(asio::ip::make_address("127.0.0.1"), kBridgePort));
      std::ostringstream req;
      req << "POST /send-to-client HTTP/1.1\r\n"
          << "Host: 127.0.0.1:" << kBridgePort << "\r\n"
          << "Content-Type: application/json\r\n"
          << "Content-Length: " << body.size() << "\r\n"
          << "Connection: close\r\n\r\n"
          << body;
      std::string raw = req.str();
      asio::write(sock, asio::buffer(raw));
      boost::system::error_code ec;
      char drain[512];
      while (sock.read_some(asio::buffer(drain), ec) > 0 && !ec) {}
      return 0;
    } catch (...) {
      return 1;
    }
  }

  int run_worker_cli() {
    DWORD parent_pid = 0;
    int wargc = 0;
    LPWSTR *wargv = CommandLineToArgvW(GetCommandLineW(), &wargc);
    if (wargv) {
      for (int i = 2; i + 1 < wargc; ++i) {
        if (wcscmp(wargv[i], L"--parent-pid") == 0) {
          parent_pid = (DWORD) _wtoi(wargv[i + 1]);
        }
      }
      LocalFree(wargv);
    }

    // Single-instance mutex (wait briefly if an older worker is draining)
    HANDLE hMutex = nullptr;
    for (int attempt = 0; attempt < 20; ++attempt) {
      hMutex = CreateMutexW(nullptr, TRUE, L"Local\\ApolloVibeCompanionWorker");
      if (hMutex && GetLastError() != ERROR_ALREADY_EXISTS) break;
      if (hMutex) {
        CloseHandle(hMutex);
        hMutex = nullptr;
      }
      Sleep(100);
    }
    if (!hMutex) return 0;

    if (!start_inprocess(false)) {
      stop_inprocess();
      ReleaseMutex(hMutex);
      CloseHandle(hMutex);
      return 3;
    }

    HANDLE wait_handles[2] = {};
    DWORD wait_count = 0;
    HANDLE hStopEvt = nullptr;
    HANDLE hParent = nullptr;

    if (parent_pid != 0) {
      std::wstring stop_evt_name = L"Local\\ApolloVibeCompanionStop_" + std::to_wstring(parent_pid);
      hStopEvt = OpenEventW(SYNCHRONIZE, FALSE, stop_evt_name.c_str());
      if (hStopEvt) wait_handles[wait_count++] = hStopEvt;
      hParent = OpenProcess(SYNCHRONIZE, FALSE, parent_pid);
      if (hParent) wait_handles[wait_count++] = hParent;
    }

    while (g_running.load()) {
      if (wait_count > 0) {
        DWORD res = WaitForMultipleObjects(wait_count, wait_handles, FALSE, 500);
        if (res >= WAIT_OBJECT_0 && res < WAIT_OBJECT_0 + wait_count) {
          break;
        }
      } else {
        Sleep(500);
      }
    }

    if (hStopEvt) CloseHandle(hStopEvt);
    if (hParent) CloseHandle(hParent);

    stop_inprocess();
    ReleaseMutex(hMutex);
    CloseHandle(hMutex);
    return 0;
  }

  void start() {
    if (is_running_as_system_proc()) {
      if (g_supervisor_running.exchange(true)) return;
      g_supervisor_mode.store(true);
      g_supervisor_thread = std::thread(supervisor_loop);
    } else {
      g_supervisor_mode.store(false);
      start_inprocess(true);
    }
  }

  void stop() {
    if (g_supervisor_mode.load()) {
      if (!g_supervisor_running.exchange(false)) return;
      if (g_supervisor_thread.joinable()) g_supervisor_thread.join();
    } else {
      stop_inprocess();
    }
  }

}  // namespace companion_bridge

#endif  // _WIN32
