#include <climits>
#include <cstdlib>
#include <cstring>
#include <fcntl.h>
#include <filesystem>
#include <fstream>
#include <sstream>
#include <sys/stat.h>
#include <sys/types.h>
#include <unistd.h>

#include "symbols/kernel.h"
#include "util/bpf_names.h"
#include "util/cgroup.h"
#include "util/gfp_flags.h"
#include "util/math.h"
#include "util/paths.h"
#include "util/similar.h"
#include "util/strings.h"
#include "util/symbols.h"
#include "util/system.h"
#include "util/wildcard.h"
#include "gmock/gmock-matchers.h"
#include "gtest/gtest.h"

namespace bpftrace::test::utils {

using namespace bpftrace::util;
using namespace bpftrace::symbols;

TEST(utils, split_string)
{
  std::vector<std::string> tokens_empty = {};
  std::vector<std::string> tokens_one_empty = { "" };
  std::vector<std::string> tokens_two_empty = { "", "" };
  std::vector<std::string> tokens_f = { "", "f" };
  std::vector<std::string> tokens_foo_bar = { "foo", "bar" };
  std::vector<std::string> tokens_empty_foo_bar = { "", "foo", "bar" };
  std::vector<std::string> tokens_empty_foo_empty_bar = {
    "", "foo", "", "bar"
  };
  std::vector<std::string> tokens_empty_foo_bar_biz = {
    "", "foo", "bar", "biz"
  };

  EXPECT_EQ(split_string("", '-'), tokens_empty);
  EXPECT_EQ(split_string("-", '-'), tokens_one_empty);
  EXPECT_EQ(split_string("--", '-'), tokens_two_empty);
  EXPECT_EQ(split_string("--", '-', true), tokens_empty);
  EXPECT_EQ(split_string("-f-", '-'), tokens_f);
  EXPECT_EQ(split_string("-foo-bar-", '-'), tokens_empty_foo_bar);
  EXPECT_EQ(split_string("-foo--bar-", '-'), tokens_empty_foo_empty_bar);
  EXPECT_EQ(split_string("-foo-bar-biz-", '-'), tokens_empty_foo_bar_biz);
  EXPECT_EQ(split_string("-foo-bar", '-'), tokens_empty_foo_bar);
  EXPECT_EQ(split_string("foo-bar-", '-'), tokens_foo_bar);
  EXPECT_EQ(split_string("foo-bar", '-'), tokens_foo_bar);
}

TEST(utils, split_addrrange_symbol_module)
{
  std::tuple<std::string, std::string, std::string> tokens_ar_sym = {
    "0xffffffff85201511-0xffffffff8520152f", "first_nmi", "vmlinux"
  };
  std::tuple<std::string, std::string, std::string> tokens_ar_sym_mod = {
    "0xffffffffc17e9373-0xffffffffc17e94ff", "vmx_vmexit", "kvm_intel"
  };

  EXPECT_EQ(split_addrrange_symbol_module(
                "0xffffffff85201511-0xffffffff8520152f	first_nmi"),
            tokens_ar_sym);
  EXPECT_EQ(split_addrrange_symbol_module(
                "0xffffffffc17e9373-0xffffffffc17e94ff	vmx_vmexit "
                "[kvm_intel]"),
            tokens_ar_sym_mod);
}

TEST(utils, split_kallsyms_module)
{
  using Split = std::pair<std::string_view, std::string_view>;

  EXPECT_EQ(split_kallsyms_module("_stext"), Split("_stext", ""));
  EXPECT_EQ(split_kallsyms_module("nft_register_expr\t[nf_tables]"),
            Split("nft_register_expr", "nf_tables"));
  EXPECT_EQ(split_kallsyms_module("weird[1]"), Split("weird[1]", ""));
  EXPECT_EQ(split_kallsyms_module("foo [bar]"), Split("foo [bar]", ""));
  EXPECT_EQ(split_kallsyms_module("\t[bar]"), Split("\t[bar]", ""));
  EXPECT_EQ(split_kallsyms_module(""), Split("", ""));
}

static void expect_kallsyms_line(std::string_view line,
                                 uint64_t address,
                                 std::string_view name,
                                 std::string_view kernel_module)
{
  auto entry = parse_kallsyms_line(line);
  ASSERT_TRUE(entry.has_value()) << "failed to parse: " << line;
  EXPECT_EQ(entry->address, address);
  EXPECT_EQ(entry->name, name);
  EXPECT_EQ(entry->kernel_module, kernel_module);
}

TEST(utils, parse_kallsyms_line)
{
  expect_kallsyms_line(
      "ffffffff81000000 T _stext", 0xffffffff81000000, "_stext", "");
  expect_kallsyms_line("ffffffffc0ab8e18 b nfsd_filecache_count\t[nfsd]",
                       0xffffffffc0ab8e18,
                       "nfsd_filecache_count",
                       "nfsd");
  expect_kallsyms_line("ffffffffc0123456 t bpf_prog_6deef7357e7b4530\t[bpf]",
                       0xffffffffc0123456,
                       "bpf_prog_6deef7357e7b4530",
                       "bpf");
  expect_kallsyms_line(
      "ffffffff81000100 t weird[1]", 0xffffffff81000100, "weird[1]", "");
  expect_kallsyms_line(
      "0000000000000000 A fixed_percpu_data", 0, "fixed_percpu_data", "");

  EXPECT_FALSE(parse_kallsyms_line("").has_value());
  EXPECT_FALSE(parse_kallsyms_line("garbage").has_value());
  EXPECT_FALSE(parse_kallsyms_line("zzzz T foo").has_value());
  EXPECT_FALSE(parse_kallsyms_line("ffffffffg1000000 T foo").has_value());
  EXPECT_FALSE(parse_kallsyms_line("ffffffff81000000 T").has_value());
  EXPECT_FALSE(parse_kallsyms_line("ffffffff81000000 T ").has_value());
  EXPECT_FALSE(parse_kallsyms_line(" ffffffff81000000 T foo").has_value());
  EXPECT_FALSE(parse_kallsyms_line("ffffffff81000000 TT foo").has_value());
}

static void expect_kernel_release(const std::string &release,
                                  uint64_t major,
                                  uint64_t minor,
                                  uint64_t patch)
{
  auto version = parse_kernel_release(release);
  ASSERT_TRUE(version.has_value()) << release;
  EXPECT_EQ(version->major, major) << release;
  EXPECT_EQ(version->minor, minor) << release;
  EXPECT_EQ(version->patch, patch) << release;
}

TEST(utils, parse_kernel_release)
{
  expect_kernel_release("6.16.1-0_fbk5_0_g0e127f210adc", 6, 16, 1);
  expect_kernel_release("5.4.280", 5, 4, 280);
  expect_kernel_release("6.8.0-rc1", 6, 8, 0);
  expect_kernel_release("6.8-rc1", 6, 8, 0);
  expect_kernel_release("6", 6, 0, 0);
  expect_kernel_release("6.1.", 6, 1, 0);

  EXPECT_FALSE(parse_kernel_release("").has_value());
  EXPECT_FALSE(parse_kernel_release("garbage").has_value());
  EXPECT_FALSE(parse_kernel_release(".6.1").has_value());
}

TEST(utils, parse_kallsyms_modules)
{
  std::istringstream kallsyms("0000000000000000 A fixed_percpu_data\n"
                              "ffffffff81000000 T _stext\n"
                              "ffffffff81000100 T vfs_read\n"
                              "ffffffff82000000 D jiffies\n"
                              "ffffffffc0002040 t nft_do_chain\t[nf_tables]\n"
                              "ffffffffc0002000 t nft_register_expr\t"
                              "[nf_tables]\n"
                              "ffffffffc0005000 d nf_tables_net_id\t"
                              "[nf_tables]\n"
                              "ffffffffc0004000 t nfsd_open\t[nfsd]\n"
                              "ffffffffc0001000 t bpf_prog_6deef7357e7b4530\t"
                              "[bpf]\n"
                              "garbage\n");
  auto ranges = parse_kallsyms_modules(kallsyms);

  ASSERT_EQ(ranges.size(), 5);
  EXPECT_EQ(ranges[0].start, 0xffffffff81000000);
  EXPECT_EQ(ranges[0].kernel_module, "");
  EXPECT_EQ(ranges[1].start, 0xffffffffc0001000);
  EXPECT_EQ(ranges[1].kernel_module, "bpf");
  EXPECT_EQ(ranges[2].start, 0xffffffffc0002000);
  EXPECT_EQ(ranges[2].kernel_module, "nf_tables");
  EXPECT_EQ(ranges[3].start, 0xffffffffc0004000);
  EXPECT_EQ(ranges[3].kernel_module, "nfsd");
  EXPECT_EQ(ranges[4].start, 0xffffffffc0005000);
  EXPECT_EQ(ranges[4].kernel_module, "nf_tables");

  EXPECT_EQ(find_kallsyms_module(ranges, 0), std::nullopt);
  EXPECT_EQ(find_kallsyms_module(ranges, 0xffffffff80ffffff), std::nullopt);
  EXPECT_EQ(find_kallsyms_module(ranges, 0xffffffff81000000), "");
  EXPECT_EQ(find_kallsyms_module(ranges, 0xffffffff82000008), "");
  EXPECT_EQ(find_kallsyms_module(ranges, 0xffffffffc0001fff), "bpf");
  EXPECT_EQ(find_kallsyms_module(ranges, 0xffffffffc0002041), "nf_tables");
  EXPECT_EQ(find_kallsyms_module(ranges, 0xffffffffc0004000), "nfsd");
  EXPECT_EQ(find_kallsyms_module(ranges, 0xffffffffc0005010), "nf_tables");

  EXPECT_EQ(find_kallsyms_module({}, 0xffffffff81000000), std::nullopt);
}

static void test_erase_parameter_list(std::string input,
                                      std::string_view expected)
{
  erase_parameter_list(input);
  EXPECT_EQ(input, expected);
}

TEST(utils, erase_parameter_list)
{
  // Trivial cases
  test_erase_parameter_list("", "");
  test_erase_parameter_list("()", "");
  test_erase_parameter_list("void foo", "void foo");
  test_erase_parameter_list("void foo()", "void foo");
  test_erase_parameter_list("void foo(Bar &b)", "void foo");
  // Qualified functions
  //   we don't need to handle `noexcept` or trailing return type
  //   because they don't appear in the demangled function name
  test_erase_parameter_list("void foo() &&", "void foo");
  test_erase_parameter_list("void foo() const", "void foo");
  // Templated parameter/function
  test_erase_parameter_list("void foo(Bar<Baz> &b)", "void foo");
  test_erase_parameter_list("void foo(Bar<Baz()> &b)", "void foo");
  test_erase_parameter_list("void foo<Bar()>()", "void foo<Bar()>");
  test_erase_parameter_list("void foo<Bar()>::foo(Bar &b)",
                            "void foo<Bar()>::foo");
  // Function pointer
  test_erase_parameter_list("void foo(void (*func)(int))", "void foo");
  test_erase_parameter_list("void foo(void (*func)(int, Bar<Baz()>))",
                            "void foo");
  // Missing closing parenthesis
  test_erase_parameter_list("void foo(Bar &b", "void foo(Bar &b");
}

TEST(utils, wildcard_match)
{
  std::vector<std::string> tokens_not = { "not" };
  std::vector<std::string> tokens_bar = { "bar" };
  std::vector<std::string> tokens_bar_not = { "bar", "not" };
  std::vector<std::string> tokens_foo = { "foo" };
  std::vector<std::string> tokens_biz = { "biz" };
  std::vector<std::string> tokens_foo_biz = { "foo", "biz" };

  // start: true, end: true
  EXPECT_EQ(wildcard_match("foobarbiz", tokens_not, true, true), false);
  EXPECT_EQ(wildcard_match("foobarbiz", tokens_bar, true, true), true);
  EXPECT_EQ(wildcard_match("foobarbiz", tokens_bar_not, true, true), false);
  EXPECT_EQ(wildcard_match("foobarbiz", tokens_foo, true, true), true);
  EXPECT_EQ(wildcard_match("foobarbiz", tokens_biz, true, true), true);
  EXPECT_EQ(wildcard_match("foobarbiz", tokens_foo_biz, true, true), true);

  // start: false, end: true
  EXPECT_EQ(wildcard_match("foobarbiz", tokens_not, false, true), false);
  EXPECT_EQ(wildcard_match("foobarbiz", tokens_bar, false, true), false);
  EXPECT_EQ(wildcard_match("foobarbiz", tokens_bar_not, false, true), false);
  EXPECT_EQ(wildcard_match("foobarbiz", tokens_foo, false, true), true);
  EXPECT_EQ(wildcard_match("foobarbiz", tokens_biz, false, true), false);
  EXPECT_EQ(wildcard_match("foobarbiz", tokens_foo_biz, false, true), true);

  // start: true, end: false
  EXPECT_EQ(wildcard_match("foobarbiz", tokens_not, true, false), false);
  EXPECT_EQ(wildcard_match("foobarbiz", tokens_bar, true, false), false);
  EXPECT_EQ(wildcard_match("foobarbiz", tokens_bar_not, true, false), false);
  EXPECT_EQ(wildcard_match("foobarbiz", tokens_foo, true, false), false);
  EXPECT_EQ(wildcard_match("foobarbiz", tokens_biz, true, false), true);
  EXPECT_EQ(wildcard_match("foobarbiz", tokens_foo_biz, true, false), true);

  // start: false, end: false
  EXPECT_EQ(wildcard_match("foobarbiz", tokens_not, false, false), false);
  EXPECT_EQ(wildcard_match("foobarbiz", tokens_bar, false, false), false);
  EXPECT_EQ(wildcard_match("foobarbiz", tokens_bar_not, false, false), false);
  EXPECT_EQ(wildcard_match("foobarbiz", tokens_foo, false, false), false);
  EXPECT_EQ(wildcard_match("foobarbiz", tokens_biz, false, false), false);
  EXPECT_EQ(wildcard_match("foobarbiz", tokens_foo_biz, false, false), true);
}

TEST(utils, wildcard_suffix)
{
  EXPECT_TRUE(wildcard_match("foo_bar_bar", { "bar" }, true, false));
  EXPECT_TRUE(wildcard_match("foo_bar_bar", { "foo", "bar" }, false, false));
  EXPECT_TRUE(
      wildcard_match("foo_bar_bar_bar", { "foo", "bar", "bar" }, false, false));
  EXPECT_FALSE(wildcard_match("foo_bar_baz", { "foo", "bar" }, false, false));
  EXPECT_FALSE(wildcard_match("aba", { "ab", "ba" }, false, false));
  EXPECT_FALSE(wildcard_match("foofoo", { "foo" }, false, false));

  bool start = true, end = true;
  auto tokens = get_wildcard_tokens("", start, end);
  EXPECT_TRUE(wildcard_match("", tokens, start, end));
  EXPECT_FALSE(wildcard_match("foo", tokens, start, end));
  tokens = get_wildcard_tokens("**", start, end);
  EXPECT_TRUE(wildcard_match("foo", tokens, start, end));
}

static void symlink_test_binary(const std::string &destination)
{
  if (symlink("/proc/self/exe", destination.c_str())) {
    throw std::runtime_error("Couldn't symlink /proc/self/exe to " +
                             destination + ": " + strerror(errno));
  }
}

static std::string get_working_path()
{
  char cwd_path[PATH_MAX];
  if (::getcwd(cwd_path, PATH_MAX) == nullptr) {
    throw std::runtime_error(
        "getting current working directory for tests failed");
  }
  return cwd_path;
}

TEST(utils, resolve_binary_path)
{
  std::string path = "/tmp/bpftrace-test-utils-XXXXXX";
  if (::mkdtemp(path.data()) == nullptr) {
    throw std::runtime_error("creating temporary path for tests failed");
  }

  // We need real elf executables, linking test binary allows us to do that
  // without additional dependencies.
  symlink_test_binary(path + "/executable");
  symlink_test_binary(path + "/executable2");

  int fd;
  fd = open((path + "/nonexecutable").c_str(), O_CREAT, S_IRUSR);
  close(fd);
  fd = open((path + "/nonexecutable2").c_str(), O_CREAT, S_IRUSR);
  close(fd);

  std::vector<std::string> paths_empty = {};
  std::vector<std::string> paths_one_executable = { path + "/executable" };
  std::vector<std::string> paths_all_executables = { path + "/executable",
                                                     path + "/executable2" };
  std::vector<std::string> paths_nonexecutable = { path + "/nonexecutable" };
  std::vector<std::string> paths_in_archive = { path +
                                                "/nonexecutable!/libfoo.so" };

  EXPECT_EQ(resolve_binary_path(path + "/does/not/exist"), paths_empty);
  EXPECT_EQ(resolve_binary_path(path + "/does/not/exist*"), paths_empty);
  EXPECT_EQ(resolve_binary_path(path + "/nonexecutable"), paths_empty);
  EXPECT_EQ(resolve_binary_path(path + "/nonexecutable*"), paths_empty);
  EXPECT_EQ(resolve_binary_path(path + "/executable"), paths_one_executable);
  EXPECT_EQ(resolve_binary_path(path + "/executable*"), paths_all_executables);
  EXPECT_EQ(resolve_binary_path(path + "/*executable*"), paths_all_executables);
  EXPECT_EQ(resolve_binary_path(path + "/nonexecutable",
                                std::nullopt,
                                false /* safe_mode */),
            paths_nonexecutable);
  EXPECT_EQ(resolve_binary_path(path + "/nonexecutable*",
                                std::nullopt,
                                false /* safe_mode */),
            paths_empty);
  EXPECT_EQ(resolve_binary_path(paths_in_archive[0]), paths_in_archive);

  EXPECT_GT(std::filesystem::remove_all(path), 0);
}

TEST(utils, abs_path)
{
  std::string path = "/tmp/bpftrace-test-utils-XXXXXX";
  std::string rel_file = "bpftrace-test-utils-abs-path";
  if (::mkdtemp(path.data()) == nullptr) {
    throw std::runtime_error("creating temporary path for tests failed");
  }

  int fd;
  fd = open((path + "/somefile").c_str(), O_CREAT, S_IRUSR);
  close(fd);
  fd = open(rel_file.c_str(), O_CREAT, S_IRUSR);
  close(fd);

  // Translates absolute path with '../..'
  EXPECT_EQ(abs_path(path + "/../.." + path + "/somefile"), path + "/somefile");
  // Translates relative path with './'
  EXPECT_EQ(abs_path("./" + rel_file), get_working_path() + "/" + rel_file);

  // /proc/<pid>/root path returned as is (and doesn't throw)
  EXPECT_NO_THROW(
      abs_path(std::string("/proc/1/root/usr/local/bin/usdt_test.so")));
  EXPECT_EQ(abs_path(std::string("/proc/1/root/usr/local/bin/usdt_test.so")),
            std::string("/proc/1/root/usr/local/bin/usdt_test.so"));

  EXPECT_TRUE(std::filesystem::remove(rel_file));
  EXPECT_GT(std::filesystem::remove_all(path), 0);
}

TEST(utils, get_cgroup_hierarchy_roots)
{
  auto roots = get_cgroup_hierarchy_roots();

  // Check that each entry is a proper cgroup filesystem. The first set are
  // cgroupv1 results, and the second set are cgroupv2 results.
  for (auto root : roots[0]) {
    std::filesystem::path root_path(root);
    EXPECT_TRUE(std::filesystem::exists(root_path / "cgroup.procs"));
  }
  for (auto root : roots[1]) {
    std::filesystem::path root_path(root);
    EXPECT_TRUE(std::filesystem::exists(root_path / "cgroup.procs"));
  }
}

TEST(utils, get_cgroup_path_in_hierarchy)
{
  std::string tmpdir = "/tmp/bpftrace-test-utils-XXXXXX";

  if (::mkdtemp(tmpdir.data()) == nullptr) {
    throw std::runtime_error("creating temporary path for tests failed");
  }

  const std::filesystem::path path(tmpdir);
  const std::filesystem::path file_1 = path / "file1";
  const std::filesystem::path subdir = path / "subdir";
  const std::filesystem::path file_2 = subdir / "file2";

  // Make a few files in the directory to imitate cgroup files and get their
  // inodes
  if (!std::filesystem::create_directory(subdir)) {
    throw std::runtime_error("creating subdirectory for tests failed");
  }
  static_cast<std::ofstream &&>(std::ofstream(file_1) << "File 1 content")
      .close();
  static_cast<std::ofstream &&>(std::ofstream(file_2) << "File 2 content")
      .close();
  struct stat file_1_st, file_2_st;
  if (stat(file_1.c_str(), &file_1_st) < 0 ||
      stat(file_2.c_str(), &file_2_st) < 0) {
    throw std::runtime_error("stat on test files failed");
  }

  // Look for both "cgroup files" by their inode twice (to test caching)
  for (int i = 0; i < 2; i++) {
    EXPECT_EQ(get_cgroup_path_in_hierarchy(file_1_st.st_ino, tmpdir), "/file1");
    EXPECT_EQ(get_cgroup_path_in_hierarchy(file_2_st.st_ino, tmpdir),
              "/subdir/file2");
  }

  EXPECT_GT(std::filesystem::remove_all(tmpdir), 0);
}

TEST(utils, parse_kconfig)
{
  char path[] = "/tmp/configXXXXXX";
  int fd = mkstemp(path);
  const std::string config = "# Intro comment\n"
                             "CONFIG_YES=y\n"
                             "CONFIG_MOD=m\n"
                             "CONFIG_VAL=42\n"
                             "# CONFIG_NO is not set";
  EXPECT_EQ(write(fd, config.c_str(), config.length()), config.length());
  setenv("BPFTRACE_KCONFIG_TEST", path, true);
  close(fd);

  KConfig kconfig;
  ASSERT_TRUE(kconfig.has_value("CONFIG_YES", "y"));
  ASSERT_TRUE(kconfig.has_value("CONFIG_MOD", "m"));
  ASSERT_TRUE(kconfig.has_value("CONFIG_VAL", "42"));
  ASSERT_EQ(kconfig.config.find("CONFIG_NO"), kconfig.config.end());

  unlink(path);
}

TEST(utils, sanitiseBPFProgramName)
{
  const std::string name = "uprobe:/bin/bash:main+0x30";
  const std::string sanitised = sanitise_bpf_program_name(name);
  ASSERT_EQ(sanitised, "uprobe__bin_bash_main_0x30");

  const std::string long_name =
      "uretprobe:/this/is/a/very/long/path/to/a/binary/executable:"
      "this_is_a_very_long_function_name_which_exceeds_the_KSYM_NAME_LEN_"
      "limit_of_BPF_program_name";
  const std::string long_sanitised = sanitise_bpf_program_name(long_name);

  // Check that the sanitized name:
  // - is truncated to 127 characters
  // - starts with an expected prefix
  // - ends with a hash separated by an underscore
  // We can't check for the exact string match since the hash may differ across
  // architectures (some arches use different implementation of std::hash).
  ASSERT_EQ(long_sanitised.size(), 127U);

  const std::string expected_prefix =
      "uretprobe__this_is_a_very_long_path_to_a_binary_executable_this_"
      "is_a_very_long_function_name_which_exceeds_the";
  ASSERT_EQ(long_sanitised.substr(0, expected_prefix.size()), expected_prefix);

  std::string suffix = long_sanitised.substr(expected_prefix.size());
  ASSERT_EQ(suffix[0], '_');
  for (size_t i = 1; i < suffix.size(); ++i) {
    ASSERT_TRUE(isxdigit(suffix[i]));
  }
}

// Run a function with environment var set to specific value.
// Does its best to clean up env var so it doesn't leak between tests.
static void with_env(const std::string &key,
                     const std::string &val,
                     std::function<void()> fn)
{
  char *old_val_ptr = ::getenv(key.c_str());
  std::string old_val = {};

  // we must capture the existing key's value by value, since the invokd
  // function might modify the environment and invalidate old_val_ptr.
  if (old_val_ptr != nullptr) {
    old_val = old_val_ptr;
  }

  auto restore_key = [&key, &old_val]() {
    if (!old_val.empty()) {
      EXPECT_EQ(::setenv(key.c_str(), old_val.c_str(), 1), 0);
    } else {
      EXPECT_EQ(::unsetenv(key.c_str()), 0);
    }
  };

  EXPECT_EQ(::setenv(key.c_str(), val.c_str(), 1), 0);

  try {
    fn();
  } catch (const std::exception &ex) {
    restore_key();
    throw ex;
  }

  restore_key();
}

TEST(utils, with_env_nonexisting_key)
{
  // Test nonexisting variable
  const std::string nonexisting_key = "nonexisting_key";
  const std::string some_value = "some_value";

  with_env(nonexisting_key, some_value, [&]() {
    EXPECT_EQ(::getenv(nonexisting_key.c_str()), some_value);
  });

  EXPECT_EQ(::getenv(nonexisting_key.c_str()), nullptr);
}

TEST(utils, with_env_restoration)
{
  // Test that an existing variable is restored correctly,
  // even with nested environment mutation
  const std::string existing_key = "existing_key";
  const std::string existing_value = "existing_value";
  const std::string random_new_key = "random_new_key";
  const std::string random_new_value = "random_new_value";
  const std::string some_value = "some_value";

  ::setenv(existing_key.c_str(), existing_value.c_str(), 1);

  with_env(existing_key, some_value, [&]() {
    EXPECT_EQ(::getenv(existing_key.c_str()), some_value);
    ::unsetenv(existing_key.c_str());
    ::setenv(random_new_key.c_str(), random_new_value.c_str(), 1);
  });

  EXPECT_EQ(::getenv(existing_key.c_str()), existing_value);

  // Cleanup
  ::unsetenv(existing_key.c_str());
  ::unsetenv(random_new_key.c_str());
}

TEST(utils, find_in_path)
{
  std::string tmpdir = "/tmp/bpftrace-test-utils-XXXXXX";
  ASSERT_TRUE(::mkdtemp(tmpdir.data()));

  // Create some directories
  const std::filesystem::path path(tmpdir);
  const std::filesystem::path usr_bin = path / "usr" / "bin";
  const std::filesystem::path usr_local_bin = path / "usr" / "local" / "bin";
  ASSERT_TRUE(std::filesystem::create_directories(usr_bin));
  ASSERT_TRUE(std::filesystem::create_directories(usr_local_bin));

  // Create some dummy binaries
  const std::filesystem::path usr_bin_echo = usr_bin / "echo";
  const std::filesystem::path usr_local_bin_echo = usr_local_bin / "echo";
  const std::filesystem::path usr_bin_cat = usr_bin / "cat";
  {
    std::ofstream(usr_bin_echo) << "zz";
    std::ofstream(usr_local_bin_echo) << "zz";
    std::ofstream(usr_bin_cat) << "zz";
  }

  // Test basic find
  with_env("PATH", usr_bin, [&]() {
    auto f = find_in_path("echo");
    ASSERT_TRUE(f.has_value());
    EXPECT_TRUE(f->native().find("/usr/bin/echo") != std::string::npos);
  });

  // Test no entries found
  with_env("PATH", usr_bin, [&]() {
    auto f = find_in_path("echoz");
    ASSERT_FALSE(f.has_value());
  });

  // Test precedence in find with two entries in $PATH
  auto two_path = usr_local_bin.native() + ":" + usr_bin.native();
  with_env("PATH", two_path, [&]() {
    auto f = find_in_path("echo");
    ASSERT_TRUE(f.has_value());
    EXPECT_TRUE(f->native().find("/usr/local/bin/echo") != std::string::npos);
  });

  // Test no entries found with two entries in $PATH
  with_env("PATH", two_path, [&]() {
    auto f = find_in_path("echoz");
    ASSERT_FALSE(f.has_value());
  });

  // Test empty $PATH
  with_env("PATH", "", [&]() {
    auto f = find_in_path("echo");
    ASSERT_FALSE(f.has_value());
  });

  // Cleanup
  EXPECT_TRUE(std::filesystem::remove_all(path));
}

// These tests are a bit hacky and rely on repository structure.
//
// They rely on the fact that the test binary is in the same directory
// as some of the other test binaries.
//
// Hopefully they are easy to maintain. If not, please delete.
TEST(utils, find_near_self)
{
  auto runtime_tests = find_near_self("near_self_file");
  // clang-tidy is not aware ASSERT_*() terminates testcase
  // NOLINTBEGIN(bugprone-unchecked-optional-access)
  ASSERT_TRUE(runtime_tests.has_value());
  EXPECT_TRUE(runtime_tests->filename() == "near_self_file");
  EXPECT_TRUE(std::filesystem::exists(*runtime_tests));
  // NOLINTEND(bugprone-unchecked-optional-access)

  EXPECT_FALSE(find_near_self("SHOULD_NOT_EXIST").has_value());
}

TEST(utils, get_pids_for_program)
{
  auto pids = get_pids_for_program("/proc/self/exe");
  ASSERT_TRUE(bool(pids));
  EXPECT_THAT(*pids, testing::Contains(getpid()));

  pids = get_pids_for_program("/doesnotexist");
  ASSERT_FALSE(bool(pids));
}

TEST(utils, round_up_to_next_power_of_two)
{
  // 2^31 = 2147483648 which is max power of 2 within uint32_t
  constexpr uint32_t max_power_of_two = 2147483648;
  ASSERT_EQ(round_up_to_next_power_of_two(0), 0);
  ASSERT_EQ(round_up_to_next_power_of_two(1), 1);
  ASSERT_EQ(round_up_to_next_power_of_two(7), 8);
  ASSERT_EQ(round_up_to_next_power_of_two(55), 64);
  ASSERT_EQ(round_up_to_next_power_of_two(128), 128);
  ASSERT_EQ(round_up_to_next_power_of_two(max_power_of_two - 1),
            max_power_of_two);
  ASSERT_EQ(round_up_to_next_power_of_two(max_power_of_two), max_power_of_two);
}

TEST(utils, similar)
{
  // This is not well-defined, and therefore we cannot include whitebox tests
  // that go into much detail. These tests provide a generic `very different`
  // versus `quite similar` sanity baseline.
  EXPECT_FALSE(is_similar("foo", "bar"));
  EXPECT_FALSE(is_similar("foo", "baz"));
  EXPECT_TRUE(is_similar("foo", "foofoo"));
  EXPECT_TRUE(is_similar("fo", "foo"));
  EXPECT_TRUE(is_similar("foobar", "fobar"));
}

TEST(utils, gfp_flags_format)
{
  // Test zero value
  EXPECT_EQ(GFPFlags::format(0), "0");

  // Test individual flags
  EXPECT_EQ(GFPFlags::format(0x02), "__GFP_HIGHMEM");
  EXPECT_EQ(GFPFlags::format(0x40), "__GFP_IO");
  EXPECT_EQ(GFPFlags::format(0x80), "__GFP_FS");

  // Test combined individual flags
  EXPECT_EQ(GFPFlags::format(0xC0), "__GFP_IO|__GFP_FS");

  // Test compound flags
  // if compound flag is present, it overrides individual flags of the same bits
  EXPECT_EQ(GFPFlags::format(0x820), "GFP_ATOMIC");
  EXPECT_EQ(GFPFlags::format(0x2800), "GFP_NOWAIT");
  EXPECT_EQ(GFPFlags::format(0x21C24CA), "GFP_TRANSHUGE");
  EXPECT_EQ(GFPFlags::format(0x21C20CA), "GFP_TRANSHUGE_LIGHT");
  EXPECT_EQ(GFPFlags::format(0x2100CCA), "GFP_HIGHUSER_MOVABLE");
  EXPECT_EQ(GFPFlags::format(0x100CC2), "GFP_HIGHUSER");
  EXPECT_EQ(GFPFlags::format(0x100CC0), "GFP_USER");
  EXPECT_EQ(GFPFlags::format(0x400CC0), "GFP_KERNEL_ACCOUNT");
  EXPECT_EQ(GFPFlags::format(0xCC0), "GFP_KERNEL");
  EXPECT_EQ(GFPFlags::format(0xC40), "GFP_NOFS");
  EXPECT_EQ(GFPFlags::format(0xC00), "GFP_NOIO");
  EXPECT_EQ(GFPFlags::format(0x01), "GFP_DMA");
  EXPECT_EQ(GFPFlags::format(0x04), "GFP_DMA32");

  // Test combined compound and individual flags
  EXPECT_EQ(GFPFlags::format(0xCE0), "GFP_KERNEL|__GFP_HIGH");
  EXPECT_EQ(GFPFlags::format(0x41), "GFP_DMA|__GFP_IO");

  // Test combined flag order
  // Match both GFP_NOIO|__GFP_NOWARN and GFP_NOWAIT|__GFP_DIRECT_RECLAIM
  EXPECT_EQ(GFPFlags::format(0x2c00), "GFP_NOIO|__GFP_NOWARN");

  // Test unrecognized bits
  EXPECT_EQ(GFPFlags::format(0x80000000), "0x80000000");

  // Test combination of known and unknown flags
  EXPECT_EQ(GFPFlags::format(0x80000001), "GFP_DMA|0x80000000");
}

TEST(utils, path_ends_with)
{
  EXPECT_TRUE(path_ends_with("", ""));
  EXPECT_TRUE(path_ends_with("/", "/"));
  EXPECT_TRUE(path_ends_with("/a", "/a"));
  EXPECT_TRUE(path_ends_with("/a/b/c", "c"));
  EXPECT_TRUE(path_ends_with("/a/b/c", "b/c"));
  EXPECT_TRUE(path_ends_with("/a/b/c", "a/b/c"));
  EXPECT_TRUE(path_ends_with("/a/b/c", "/a/b/c"));
  EXPECT_TRUE(path_ends_with("/lib64/libbpf.so", "libbpf.so"));
  EXPECT_TRUE(path_ends_with(".", "."));
  EXPECT_TRUE(path_ends_with("..", ".."));
  EXPECT_TRUE(path_ends_with("/b/./c", "./c"));
  EXPECT_TRUE(path_ends_with("/b/../c", "../c"));
  EXPECT_TRUE(path_ends_with("./a/b/c", "./a/b/c"));
  EXPECT_FALSE(path_ends_with("/", ""));
  EXPECT_FALSE(path_ends_with("", "/a"));
  EXPECT_FALSE(path_ends_with("/a/b/c", "x"));
  EXPECT_FALSE(path_ends_with("/a/b/c", "x/c"));
  EXPECT_FALSE(path_ends_with("/a/b/c", "x/b/c"));
  EXPECT_FALSE(path_ends_with("/a/b/c", "/a/x/c"));
  EXPECT_FALSE(path_ends_with("/lib64/libbpf.so", ""));
  EXPECT_FALSE(path_ends_with("..", "."));
  EXPECT_FALSE(path_ends_with(".", ".."));
  EXPECT_FALSE(path_ends_with("/a", "/a/b/.."));
}

} // namespace bpftrace::test::utils
