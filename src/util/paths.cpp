#include <cstring>
#include <elf.h>
#include <fcntl.h>
#include <fstream>
#include <gelf.h>
#include <glob.h>
#include <iostream>
#include <regex>
#include <sys/stat.h>
#include <unistd.h>

#include "log.h"
#include "scopeguard.h"
#include "util/paths.h"
#include "util/result.h"
#include "util/strings.h"

namespace bpftrace::util {

// Determines if the target process is in a different mount namespace from
// bpftrace.
//
// If a process is in a different mount namespace (eg, container) it is very
// likely that any references to local paths will not be valid, and that paths
// need to be made relative to the PID.
//
// If an invalid PID is specified or doesn't exist, it returns false. An error
// will be returned if either mount namespace cannot be read.
static Result<bool> pid_in_different_mountns(int pid)
{
  if (pid <= 0)
    return false;

  std::error_code ec;
  std::filesystem::path self_path{ "/proc/self/ns/mnt" };
  std::filesystem::path target_path{ "/proc" };
  target_path /= std::to_string(pid);
  target_path /= "ns/mnt";

  if (!std::filesystem::exists(self_path, ec)) {
    return make_error<SystemError>("Failed to lookup mount namespace",
                                   ec.value());
  }

  if (!std::filesystem::exists(target_path, ec)) {
    return make_error<SystemError>("Failed to find target mount namespace",
                                   ec.value());
  }

  bool result = !std::filesystem::equivalent(self_path, target_path, ec);
  if (ec) {
    return make_error<SystemError>("Failed to compare mount namespaces",
                                   ec.value());
  }

  return result;
}

static bool has_exec_permission(const std::string &path)
{
  using std::filesystem::perms;

  constexpr auto exec = perms::owner_exec | perms::group_exec |
                        perms::others_exec;
  return (std::filesystem::status(path).permissions() & exec) != perms::none;
}

// Check whether 'path' refers to a ELF file. Errors are swallowed silently and
// result in return of 'nullopt'. On success, the ELF type (e.g., ET_DYN) is
// returned.
static std::optional<int> is_elf(const std::string &path)
{
  int fd;
  Elf *elf;
  GElf_Ehdr ehdr;

  if (elf_version(EV_CURRENT) == EV_NONE) {
    return std::nullopt;
  }

  fd = open(path.c_str(), O_RDONLY, 0);
  if (fd < 0) {
    return std::nullopt;
  }
  SCOPE_EXIT
  {
    ::close(fd);
  };

  elf = elf_begin(fd, ELF_C_READ, nullptr);
  if (elf == nullptr) {
    return std::nullopt;
  }
  SCOPE_EXIT
  {
    ::elf_end(elf);
  };

  if (elf_kind(elf) != ELF_K_ELF) {
    return std::nullopt;
  }

  if (!gelf_getehdr(elf, &ehdr)) {
    return std::nullopt;
  }

  return ehdr.e_type;
}

static Result<std::vector<std::string>> expand_wildcard_path(
    const std::string &path)
{
  glob_t glob_result;
  memset(&glob_result, 0, sizeof(glob_result));

  if (glob(path.c_str(), GLOB_NOCHECK, nullptr, &glob_result)) {
    globfree(&glob_result);
    return make_error<SystemError>("glob() failed");
  }

  std::vector<std::string> matching_paths;
  for (size_t i = 0; i < glob_result.gl_pathc; ++i) {
    matching_paths.emplace_back(glob_result.gl_pathv[i]);
  }

  globfree(&glob_result);
  return matching_paths;
}

static std::vector<std::string> expand_wildcard_paths(
    const std::vector<std::string> &paths)
{
  std::vector<std::string> expanded_paths;
  for (const auto &p : paths) {
    // Ignore errors from individual expansions, just expand
    // to all valid paths that we can find.
    auto ep = expand_wildcard_path(p);
    if (ep) {
      expanded_paths.insert(expanded_paths.end(), ep->begin(), ep->end());
    }
  }
  return expanded_paths;
}

// Private interface to resolve_binary_path, used for the exposed variants
// above, allowing for a PID whose mount namespace should be optionally
// considered.
static std::vector<std::string> resolve_binary_path(const std::string &cmd,
                                                    const char *env_paths,
                                                    std::optional<int> pid,
                                                    bool safe_mode)
{
  std::vector<std::string> candidate_paths = { cmd };

  if (env_paths != nullptr && cmd.find("/") == std::string::npos)
    for (const auto &path : split_string(env_paths, ':'))
      candidate_paths.push_back(path + "/" + cmd);

  const bool has_wildcard = cmd.find("*") != std::string::npos;
  if (has_wildcard)
    candidate_paths = expand_wildcard_paths(candidate_paths);

  std::vector<std::string> valid_executable_paths;
  for (const auto &path : candidate_paths) {
    std::string rel_path;

    if (pid.has_value()) {
      auto pidns_different = pid_in_different_mountns(*pid);
      // Note that pidns_different is a Result<bool>, and we
      // intenionally ignore errors. An error implies that we
      // weren't able to compare the mount namespaces, and in
      // that case we simply use the local namespace path.
      if (pidns_different && *pidns_different) {
        rel_path = path_for_pid_mountns(*pid, path);
      } else {
        rel_path = path;
      }
    } else {
      rel_path = path;
    }

    std::error_code ec;
    if (!safe_mode && !has_wildcard && std::filesystem::exists(rel_path, ec)) {
      // In unsafe mode, if a single path was provided by the user, only check
      // if the file exists. This allows probing non-ELF files containing
      // executable code, e.g. JIT caches.
      valid_executable_paths.push_back(rel_path);
    } else if (is_archive_path(rel_path)) {
      // Binary contained in a ZIP file (uncompressed and page aligned).
      valid_executable_paths.push_back(rel_path);
    } else if (auto e_type = is_elf(rel_path)) {
      // Both executables and shared objects are game.
      if ((e_type == ET_EXEC && has_exec_permission(rel_path)) ||
          e_type == ET_DYN) {
        valid_executable_paths.push_back(rel_path);
      }
    }
  }

  return valid_executable_paths;
}

// If a pid is specified, the binary path is taken relative to its own PATH if
// it is in a different mount namespace.
std::vector<std::string> resolve_binary_path(const std::string &cmd,
                                             std::optional<int> pid,
                                             bool safe_mode)
{
  std::string env_paths;
  std::ostringstream pid_environ_path;

  if (pid.has_value() && pid_in_different_mountns(*pid)) {
    pid_environ_path << "/proc/" << *pid << "/environ";
    std::ifstream environ(pid_environ_path.str());

    if (environ) {
      std::string env_var;
      std::string pathstr = "PATH=";
      while (std::getline(environ, env_var, '\0')) {
        if (env_var.find(pathstr) != std::string::npos) {
          env_paths = env_var.substr(pathstr.length());
          break;
        }
      }
    }
    return resolve_binary_path(cmd, env_paths.c_str(), pid, safe_mode);
  } else {
    return resolve_binary_path(cmd, getenv("PATH"), pid, safe_mode);
  }
}

std::optional<std::filesystem::path> find_in_path(std::string_view name)
{
  std::error_code ec;

  const char *path_env = std::getenv("PATH");
  if (!path_env)
    return std::nullopt;

  auto paths = split_string(path_env, ':', true);
  for (const auto &path : paths) {
    auto fpath = std::filesystem::path(path) / name;
    if (std::filesystem::exists(fpath, ec))
      return fpath;
  }

  return std::nullopt;
}

std::optional<std::filesystem::path> find_near_self(std::string_view filename)
{
  std::error_code ec;
  auto exe = std::filesystem::read_symlink("/proc/self/exe", ec);
  if (ec) {
    LOG(WARNING) << "Failed to resolve /proc/self/exe: " << ec;
    return std::nullopt;
  }

  exe.replace_filename(filename);
  bool exists = std::filesystem::exists(exe, ec);
  if (!exists) {
    if (ec)
      LOG(WARNING) << "Failed to resolve stat " << exe << ": " << ec;
    return std::nullopt;
  }

  return exe;
}

// Return 0 if failed, Otherwise, return inode number.
unsigned long file_ino(const std::string &path)
{
  int fd, err;
  struct stat stbuf;

  fd = open(path.c_str(), O_RDONLY, 0);
  if (fd < 0) {
    return 0;
  }
  SCOPE_EXIT
  {
    ::close(fd);
  };

  err = stat(path.c_str(), &stbuf);
  if (err == -1) {
    return 0;
  }

  return stbuf.st_ino;
}

bool is_dir(const std::string &path)
{
  std::error_code ec;
  std::filesystem::path buf{ path };
  return std::filesystem::is_directory(buf, ec);
}

// Check whether 'path' refers to an executable ELF file.
bool is_exe(const std::string &path)
{
  if (auto e_type = is_elf(path)) {
    return e_type == ET_EXEC && has_exec_permission(path);
  }
  return false;
}

std::optional<std::string> abs_path(const std::string &rel_path)
{
  // filesystem::canonical does not work very well with /proc/<pid>/root paths
  // of processes in a different mount namespace (than the one bpftrace is
  // running in), failing during canonicalization. See bpftrace:bpftrace#1595
  static auto re = std::regex("^/proc/\\d+/root/.*");
  if (!std::regex_match(rel_path, re)) {
    try {
      auto p = std::filesystem::path(rel_path);
      return std::filesystem::canonical(std::filesystem::absolute(p)).string();
    } catch (std::filesystem::filesystem_error &) {
      return {};
    }
  } else {
    return rel_path;
  }
}

std::string path_for_pid_mountns(int pid, const std::string &path)
{
  std::ostringstream pid_relative_path;
  char pid_root[64];

  snprintf(pid_root, sizeof(pid_root), "/proc/%d/root", pid);

  if (!path.starts_with(pid_root)) {
    std::string sep = (!path.empty() && path.at(0) == '/') ? "" : "/";
    pid_relative_path << pid_root << sep << path;
  } else {
    // The path is already relative to the pid's root
    pid_relative_path << path;
  }
  return pid_relative_path.str();
}

bool is_archive_path(const std::string &path)
{
  // Check if the path refers to a binary within an archive. If so, the two are
  // separated by "!/", e.g. "/system/app/Foo/foo.apk!/lib/arm64-v8a/libfoo.so".
  auto idx = path.find("!/");
  if (idx == std::string::npos) {
    return false;
  }

  std::string archive = path.substr(0, idx);
  std::error_code ec;

  return std::filesystem::exists(archive, ec);
}

// Returns true if the given pattern (e.g. file name, relative/absolute path)
// matches the tail of the path. Comparison order is done from the file name
// towards the root dir, comparing each path element.
//
// Paths passed as parameters are *expected* to be
// normalised beforehand, i.e. this function doesn't normalise given paths.
bool path_ends_with(const std::filesystem::path &path,
                    const std::filesystem::path &pattern)
{
  // Early exit on empty paths
  if (path.empty() && pattern.empty()) {
    return true;
  }
  if (path.empty() || pattern.empty()) {
    return false;
  }

  // Iterate backwards, i.e. from file name
  auto path_it = path.end();
  auto pattern_it = pattern.end();

  // According to the standard, end() returns an iterator one
  // past the last element of the path. Dereferencing it is undefined
  // behavior, so we decrement first.
  // https://en.cppreference.com/w/cpp/filesystem/path/begin.html
  --path_it;
  --pattern_it;

  for (; pattern_it != pattern.begin(); pattern_it--, path_it--) {
    // Path can't have less elements than pattern
    if (path_it == path.begin() || *pattern_it != *path_it) {
      return false;
    }
  }

  return *pattern_it == *path_it;
}

} // namespace bpftrace::util
