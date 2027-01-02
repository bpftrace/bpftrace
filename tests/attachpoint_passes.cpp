#include "ast/passes/attachpoint_passes.h"
#include "arch/arch.h"
#include "btf_common.h"
#include "mocks.h"
#include "parser.h"
#include "gtest/gtest.h"

#ifdef HAVE_LIBDW
#include "dwarf_common.h"
#endif // HAVE_LIBDW

namespace bpftrace::test {

namespace attachpoint_parser {

using ::testing::HasSubstr;

void test(const std::string& input, const std::string& error = "")
{
  auto mock_bpftrace = get_mock_bpftrace();
  BPFtrace& bpftrace = *mock_bpftrace;

  // The input provided here is embedded into an expression.
  ast::ASTContext ast("stdin", input);
  std::stringstream msg;
  msg << "\nInput:\n" << input << "\n\nOutput:\n";

  // N.B. No C macro or tracepoint expansion.
  auto ok = ast::PassManager()
                .put(ast)
                .put(bpftrace)
                .put(get_mock_function_info())
                .add(CreateParsePass())
                .add(ast::CreateParseAttachpointsPass())
                .run();

  std::ostringstream out;
  ast.diagnostics().emit(out);

  // Trim the prefix off the error, since it may come with a newline embedded
  // which will cause the test fail.
  std::string trimmed_error = error;
  if (!error.empty()) {
    trimmed_error = error.substr(error.find_first_not_of("\n"));
  }

  if (trimmed_error.empty()) {
    ASSERT_TRUE(ok && ast.diagnostics().ok()) << msg.str() << out.str();
  } else {
    ASSERT_FALSE(ok && ast.diagnostics().ok()) << msg.str() << out.str();
    EXPECT_THAT(out.str(), HasSubstr(trimmed_error)) << msg.str() << out.str();
  }
}

void test_error(const std::string& input, const std::string& error)
{
  test(input, error);
}

void test_uprobe_lang(const std::string& input, const std::string& lang = "")
{
  auto mock_bpftrace = get_mock_bpftrace();
  BPFtrace& bpftrace = *mock_bpftrace;

  // Valid PID to ensure util function proceeds.
  bpftrace.procmon_ = std::make_unique<MockProcMon>(getpid());
  ast::ASTContext ast("stdin", input);

  auto ok = ast::PassManager()
                .put(ast)
                .put(bpftrace)
                .put(get_mock_function_info())
                .add(CreateParsePass())
                .add(ast::CreateParseAttachpointsPass())
                .run();

  ASSERT_TRUE(ok && ast.diagnostics().ok());

  auto* ap = ast.root->probes.at(0)->attach_points.at(0);

  if (!lang.empty()) {
    ASSERT_EQ(ap->lang, lang);
  } else {
    ASSERT_TRUE(ap->lang.empty());
  }
}

void test_source_location_fields(const std::string& input,
                                 const std::string& target,
                                 const std::string& source_file,
                                 size_t line_num,
                                 size_t col_num = 0)
{
  auto mock_bpftrace = get_mock_bpftrace();
  BPFtrace& bpftrace = *mock_bpftrace;
  ast::ASTContext ast("stdin", input);

  auto ok = ast::PassManager()
                .put(ast)
                .put(bpftrace)
                .put(get_mock_function_info())
                .add(CreateParsePass())
                .add(ast::CreateParseAttachpointsPass())
                .run();

  ASSERT_FALSE(ok && ast.diagnostics().ok());
  ASSERT_NE(ast.root, nullptr);
  ASSERT_EQ(ast.root->probes.size(), 1);
  ASSERT_EQ(ast.root->probes.at(0)->attach_points.size(), 1);

  auto* ap = ast.root->probes.at(0)->attach_points.at(0);
  EXPECT_EQ(ap->provider, "kprobe");
  EXPECT_EQ(ap->target, target);
  EXPECT_EQ(ap->source_file, source_file);
  EXPECT_EQ(ap->line_num, line_num);
  EXPECT_EQ(ap->col_num, col_num);
}

TEST(attachpoint_parser, iter)
{
  test("iter:task { 1 }");
  test("iter:task:pin { 1 }");
  test("iter:task { 2 } iter:task_file { 1 }");
  test_error("iter:task* { 1 }",
             R"(iter probe type does not support wildcards)");
  test_error("iter:task:* { 1 }",
             R"(iter probe type does not support wildcards)");
  test_error("iter:task, iter:task_file { 1 }",
             R"(iter probe only supports one attach point)");
}

TEST(attachpoint_parser, uprobe_lang)
{
  test_uprobe_lang("uprobe:main { 1 }");
  test_uprobe_lang("uprobe:cpp:main { 1 }", "cpp");
}

TEST(attachpoint_parser, kprobe_src_loc)
{
  test_error("kprobe@fs/open.c:1077 { 1 }",
             "No DWARF debug info found for kernel, cannot attach by source "
             "code location.");
  test_source_location_fields("kprobe:my_module@src/test.c:1077 { 1 }",
                              "my_module",
                              "src/test.c",
                              1077);
  test_source_location_fields("kprobe:my_module@src/test.c:1077:7 { 1 }",
                              "my_module",
                              "src/test.c",
                              1077,
                              7);
  test_source_location_fields(
      "kprobe@src/test.c:1077 { 1 }", "", "src/test.c", 1077);

  test_error("kprobe:my_module@src/test.c: { 1 }",
             R"(Invalid kprobe arguments, expected format: )"
             R"(kprobe[:MODULE]@FILE:LINE[:COL])");
  test_error("kprobe:my_module@src/test.c:invalid { 1 }",
             R"(Invalid line number: invalid integer: invalid)");
  test_error("kprobe@fs/open.c: { 1 }",
             R"(Invalid kprobe arguments, expected format: )"
             R"(kprobe[:MODULE]@FILE:LINE[:COL])");
  test_error("kprobe@fs/open.c:1077:1:2 { 1 }",
             R"(Invalid kprobe arguments, expected format: )"
             R"(kprobe[:MODULE]@FILE:LINE[:COL])");
  test_error("kprobe@fs/open.c:invalid { 1 }",
             R"(Invalid line number: invalid integer: invalid)");
  test_error("kprobe@fs/open.c:1077:invalid { 1 }",
             R"(Invalid column number: invalid integer: invalid)");
  test_error("kprobe@fs/open.c:1077: { 1 }", R"(Invalid column number:)");
  test_error("kretprobe@fs/open.c:1077 { 1 }",
             R"(Source code location not allowed)");
}

void test_parsed_source_location(const std::vector<std::string>& parts,
                                 const std::string& kernel_module,
                                 const std::string& source_file,
                                 size_t line_num,
                                 size_t col_num = 0)
{
  auto location = ast::parse_source_location(parts);
  if (!location)
    FAIL() << llvm::toString(location.takeError());
  EXPECT_EQ(location->kernel_module, kernel_module);
  EXPECT_EQ(location->source_file, source_file);
  EXPECT_EQ(location->line_num, line_num);
  EXPECT_EQ(location->col_num, col_num);
}

void test_parsed_source_location_error(const std::vector<std::string>& parts,
                                       const std::string& error)
{
  auto location = ast::parse_source_location(parts);
  ASSERT_FALSE(bool(location));
  EXPECT_THAT(llvm::toString(location.takeError()), HasSubstr(error));
}

TEST(attachpoint_parser, parse_source_location)
{
  test_parsed_source_location(
      { "kprobe", "@", "fs/open.c", "1077" }, "", "fs/open.c", 1077);
  test_parsed_source_location(
      { "kprobe", "@", "fs/open.c", "1077", "7" }, "", "fs/open.c", 1077, 7);
  test_parsed_source_location(
      { "kprobe", "my_module", "@", "src/test.c", "1077" },
      "my_module",
      "src/test.c",
      1077);

  test_parsed_source_location_error({ "kprobe", "@", "fs/open.c", "*" },
                                    "Invalid line number");
  test_parsed_source_location_error(
      { "kprobe", "@", "fs/open.c" },
      "Invalid kprobe arguments, expected format: "
      "kprobe[:MODULE]@FILE:LINE[:COL]");
}

#ifdef HAVE_LIBDW

class attachpoint_parser_dwarf : public test_dwarf {};

TEST_F(attachpoint_parser_dwarf, uprobe)
{
  // Valid test executable to ensure DWARF function proceeds.
  // The line numbers used must be mappable to a present, valid statement within
  // the target executable. If the test executable/source-file is subject to
  // change, be sure to update these tests. Tests might also fail, if the file
  // 'data_source.c' is to be compiled elsewhere than in the 'data/' dir.
  std::string bin = std::string(bin_);
  std::string ap = "uprobe:" + bin;

  test(ap + "@data_source.c:208 { 1 }");
  test(ap + "@data_source.c:208:1 { 1 }");
  test(ap + "@data/data_source.c:208 { 1 }");
  test(ap + "@data/data_source.c:208:1 { 1 }");
  test(ap + "@data_source.c:208 / 1 / { 1 }");
  test(ap + "@data/data_source.c:208 / 1 / { 1 }");
  test("begin { @x = 1; } " + ap + "@data/data_source.c:208 / @x / { @x/1; }");
  test("begin { @x = 1; } " + ap + "@data/data_source.c:208 /@x/ { @x/1; }");
  test("begin { @data_source = 1; } " + ap +
       "@data_source.c:208 /@data_source/ { @data_source/1; }");
  test("begin { @data = 1; } " + ap +
       "@data/data_source.c:208 /@data/ { @data/1; }");

  // Quoted arguments
  test(ap + R"(@"data_source.c":208 { 1 })");
  test(ap + R"(@data_source.c:"208" { 1 })");
  test(ap + R"(@"data_source.c":"208" { 1 })");
  test(ap + R"(@"data_source.c":"208":"1" { 1 })");
  test(ap + R"(@data/"data_source.c":208 { 1 })");
  test(ap + R"(@"data/data_source.c":208 { 1 })");
  test(R"(uprobe:")" + bin + R"("@data_source.c:208 { 1 })");
  test(R"(uprobe:")" + bin + R"("@"data_source.c":208 { 1 })");
  test(R"(uprobe:")" + bin + R"("@"data/data_source.c":208 { 1 })");

  test_error("uretprobe:" + bin + "@data_source.c:208 { 1 }",
             R"(Source code location not allowed)");
  test_error("uprobe:*@data_source.c:208 { 1 }",
             R"(Cannot use wildcards with source code location)");
  test_error(
      ap + "@ { 1 }",
      R"(ERROR: Invalid uprobe arguments, expected format: uprobe:TARGET@FILE:LINE[:COL])");
  test_error(
      ap + "@: { 1 }",
      R"(ERROR: Invalid uprobe arguments, expected format: uprobe:TARGET@FILE:LINE[:COL])");
  test_error(
      ap + "@data_source.c: { 1 }",
      R"(Invalid uprobe arguments, expected format: uprobe:TARGET@FILE:LINE[:COL])");
  test_error(
      ap + "@:202 { 1 }",
      R"(ERROR: Invalid uprobe arguments, expected format: uprobe:TARGET@FILE:LINE[:COL])");
  test_error(
      ap + "@data_source.c:208:1:2:3 { 1 }",
      R"(Invalid uprobe arguments, expected format: uprobe:TARGET@FILE:LINE[:COL])");
  test_error(ap + "@data_source.c:invalid { 1 }", R"(Invalid line number: )");
  test_error(ap + "@data_source.c:208:invalid { 1 }",
             R"(Invalid column number: )");
  test_error(ap + "@data_source.c:208: { 1 }", R"(Invalid column number: )");
  test_error(ap + "@invalid.c:202 { 1 }",
             R"(No compilation unit matches invalid.c)");
  test_error(
      "uprobe:no_dwarf@main.c:123 { 1 }",
      R"(No DWARF debug info found for 'no_dwarf', cannot attach by source code location.)");
  test_error(
      "uprobe:@main.c:123 { 1 }",
      R"(Unspecified target binary, cannot attach by source code location.)");
}

#endif // HAVE_LIBDW

} // namespace attachpoint_parser

namespace attachpoint_checker {

using ::testing::HasSubstr;

void test(BPFtrace& bpftrace,
          const std::string& input,
          const std::string& error = "")
{
  // The input provided here is embedded into an expression.
  ast::ASTContext ast("stdin", input);
  std::stringstream msg;
  msg << "\nInput:\n" << input << "\n\nOutput:\n";

  // N.B. No C macro or tracepoint expansion.
  auto ok = ast::PassManager()
                .put(ast)
                .put(bpftrace)
                .put(get_mock_function_info())
                .add(CreateParsePass())
                .add(ast::CreateParseAttachpointsPass())
                .add(ast::CreateCheckAttachpointsPass())
                .run();

  std::ostringstream out;
  ast.diagnostics().emit(out);

  // See above.
  std::string trimmed_error = error;
  if (!error.empty()) {
    trimmed_error = error.substr(error.find_first_not_of("\n"));
  }

  if (trimmed_error.empty()) {
    ASSERT_TRUE(ok && ast.diagnostics().ok()) << msg.str() << out.str();
  } else {
    ASSERT_FALSE(ok && ast.diagnostics().ok()) << msg.str() << out.str();
    EXPECT_THAT(out.str(), HasSubstr(trimmed_error)) << msg.str() << out.str();
  }
}

void test(const std::string& input)
{
  auto mock_bpftrace = get_mock_bpftrace();
  BPFtrace& bpftrace = *mock_bpftrace;
  test(bpftrace, input);
}

void test_error(const std::string& input, std::string&& error = "ERROR")
{
  auto mock_bpftrace = get_mock_bpftrace();
  BPFtrace& bpftrace = *mock_bpftrace;
  test(bpftrace, input, error);
}

void test_error(BPFtrace& bpftrace,
                const std::string& input,
                std::string&& error = "ERROR")
{
  test(bpftrace, input, error);
}

TEST(attachpoint_checker, uprobe)
{
  test("uprobe:/bin/sh:f { 1 }");
  test("u:/bin/sh:f { 1 }");
  test("uprobe:/bin/sh:0x10 { 1 }");
  test("u:/bin/sh:0x10 { 1 }");
  test("uprobe:/bin/sh:f+0x10 { 1 }");
  test("u:/bin/sh:f+0x10 { 1 }");
  test("uprobe:sh:f { 1 }");
  test("uprobe:/bin/sh:cpp:f { 1 }");
  test_error("uprobe:/notexistfile:f { 1 }");
  test_error("uprobe:notexistfile:f { 1 }");
  test_error("uprobe:/bin/sh:nolang:f { 1 }");

  test("uretprobe:/bin/sh:f { 1 }");
  test("ur:/bin/sh:f { 1 }");
  test("uretprobe:sh:f { 1 }");
  test("ur:sh:f { 1 }");
  test("uretprobe:/bin/sh:0x10 { 1 }");
  test("ur:/bin/sh:0x10 { 1 }");
  test("uretprobe:/bin/sh:cpp:f { 1 }");
  test_error("uretprobe:/notexistfile:f { 1 }");
  test_error("uretprobe:notexistfile:f { 1 }");
  test_error("uretprobe:/bin/sh:nolang:f { 1 }");
}

TEST(attachpoint_checker, kprobe)
{
  test("kprobe:f { 1 }");
  test("kretprobe:f { 1 }");
}

TEST(attachpoint_checker, kprobe_addr)
{
  test_error("kprobe:0x12345678 { 1 }",
             "ERROR: Probing by address requires --unsafe");

  auto unsafe_bpftrace = get_mock_bpftrace();
  unsafe_bpftrace->safe_mode_ = false;
  test(*unsafe_bpftrace, "kprobe:0x12345678 { 1 }");
}

TEST(attachpoint_checker, usdt)
{
  test("usdt:/bin/sh:probe { 1 }");
  test("usdt:sh:probe { 1 }");
  test("usdt:/bin/sh:namespace:probe { 1 }");
  test_error("usdt:/notexistfile:namespace:probe { 1 }");
  test_error("usdt:notexistfile:namespace:probe { 1 }");
}

TEST(attachpoint_checker, begin_end_probes)
{
  test("begin { 1 }");
  test("begin { 1 } begin { 2 }");

  test("end { 1 }");
  test("end { 1 } end { 2 }");
}

TEST(attachpoint_checker, bench_probes)
{
  test("bench:a { 1 } bench:b { 2 }");
  test_error("bench: { 1 }", R"(
stdin:1:1-7: ERROR: bench probes must have a name
bench: { 1 }
~~~~~~
)");
  test_error("BENCH:a { 1 } BENCH:a { 2 }", R"(
stdin:1:15-22: ERROR: "a" was used as the name for more than one BENCH probe
BENCH:a { 1 } BENCH:a { 2 }
              ~~~~~~~
stdin:1:1-8: ERROR: this is the other instance
BENCH:a { 1 } BENCH:a { 2 }
~~~~~~~
)");
}

TEST(attachpoint_checker, self_probe)
{
  test("self:signal:SIGUSR1 { 1 }");

  test_error("self:signal:sighup { 1 }", R"(
stdin:1:1-19: ERROR: sighup is not a supported signal
self:signal:sighup { 1 }
~~~~~~~~~~~~~~~~~~
)");
  test_error("self:keypress:space { 1 }", R"(
stdin:1:1-20: ERROR: keypress is not a supported trigger
self:keypress:space { 1 }
~~~~~~~~~~~~~~~~~~~
)");
}

TEST(attachpoint_checker, tracepoint)
{
  test("tracepoint:category:event { 1 }");
}

class attachpoint_checker_btf : public test_btf {};

TEST_F(attachpoint_checker_btf, rawtracepoint)
{
  test("rawtracepoint:event_rt { 1 }");
  test("rawtracepoint:event_rt { arg0 }");
  test("rawtracepoint:vmlinux:event_rt { arg0 }");
}

TEST_F(attachpoint_checker_btf, lsm)
{
  test("lsm:file_open { 1 }");
  test("lsm:file_* { 1 }");
  test("lsm:* { 1 }");

  test_error("lsm:nonexistent { 1 }", R"(
ERROR: 'nonexistent' is not an attachable lsm hook
lsm:nonexistent { 1 }
~~~~~~~~~~~~~~~
HINT: Use 'bpftrace -l "lsm:*"' to list available hooks
)");

  test_error("lsm:vm_enough_memory { 1 }",
             R"(ERROR: 'vm_enough_memory' is not an attachable lsm hook)");

  test_error("lsm:func_proto { 1 }",
             R"(ERROR: 'func_proto' is not an attachable lsm hook)");

  auto bpftrace = get_mock_bpftrace();
  bpftrace->feature_ = std::make_unique<MockBPFfeature>(false);
  test(*bpftrace, "lsm:file_open { 1 }", R"(
ERROR: lsm probes require the BPF LSM to be enabled
lsm:file_open { 1 }
~~~~~~~~~~~~~
HINT: Make sure "bpf" is in /sys/kernel/security/lsm. It can be enabled with the "lsm=" kernel boot parameter.
)");
}

TEST(attachpoint_checker, watchpoint_invalid_modes)
{
  if (arch::Host::Machine != arch::ARM64 &&
      arch::Host::Machine != arch::X86_64 &&
      arch::Host::Machine != arch::PPC64) {
    GTEST_SKIP()
        << "Watchpoint tests are only supported on ARM64, X86_64 and PPC64";
  }

  auto mock_bpftrace = get_mock_bpftrace();
  BPFtrace& bpftrace = *mock_bpftrace;
  bpftrace.procmon_ = std::make_unique<MockProcMon>(123);

  if (arch::Host::Machine == arch::ARM64 ||
      arch::Host::Machine == arch::PPC64) {
    test(bpftrace, "watchpoint:0x1234:8:r { 1 }");
  } else {
    test_error(bpftrace, "watchpoint:0x1234:8:r { 1 }");
  }
  test_error(bpftrace, "watchpoint:0x1234:8:rx { 1 }");
  test_error(bpftrace, "watchpoint:0x1234:8:wx { 1 }");
  test_error(bpftrace, "watchpoint:0x1234:8:xw { 1 }");
  test_error(bpftrace, "watchpoint:0x1234:8:rwx { 1 }");
  test_error(bpftrace, "watchpoint:0x1234:8:xx { 1 }");
  test_error(bpftrace, "watchpoint:0x1234:8:b { 1 }");
}

TEST(attachpoint_checker, watchpoint_absolute)
{
  if (arch::Host::Machine != arch::ARM64 &&
      arch::Host::Machine != arch::X86_64 &&
      arch::Host::Machine != arch::PPC64) {
    GTEST_SKIP()
        << "Watchpoint tests are only supported on ARM64, X86_64 and PPC64";
  }

  auto mock_bpftrace = get_mock_bpftrace();
  BPFtrace& bpftrace = *mock_bpftrace;
  bpftrace.procmon_ = std::make_unique<MockProcMon>(123);

  test(bpftrace, "watchpoint:0x1234:8:rw { 1 }");
  test_error(bpftrace, "watchpoint:0x1234:9:rw { 1 }");
  test_error(bpftrace, "watchpoint:0x0:8:rw { 1 }");
}

TEST(attachpoint_checker, profile)
{
  test("profile:hz:997 { 1 }");
  test("profile:s:10 { 1 }");
  test("profile:ms:100 { 1 }");
  test("profile:us:100 { 1 }");
  test_error("profile:unit:100 { 1 }");
}

TEST(attachpoint_checker, interval)
{
  test("interval:hz:997 { 1 }");
  test("interval:s:10 { 1 }");
  test("interval:ms:100 { 1 }");
  test("interval:us:100 { 1 }");
  test_error("interval:unit:100 { 1 }");
}

TEST(attachpoint_checker, hardware)
{
  test("hardware:cpu-cycles:100000000 { 1 }");
  test_error("hardware:tomato:100000000 { 1 }");

  // Wildcard
  test_error("hardware:*:100000000 { 1 }");
}

TEST(attachpoint_checker, software)
{
  test("software:cpu-clock:100000000 { 1 }");
  test_error("software:tomato:100000000 { 1 }");

  // Wildcard
  test_error("software:*:100000000 { 1 }");
}

} // namespace attachpoint_checker

} // namespace bpftrace::test
