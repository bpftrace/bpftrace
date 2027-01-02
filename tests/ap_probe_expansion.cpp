#include "ast/passes/ap_probe_expansion.h"
#include "ast/passes/attachpoint_passes.h"
#include "ast/passes/fold_literals.h"
#include "ast_matchers.h"
#include "btf_common.h"
#include "mocks.h"
#include "parser.h"
#include "gtest/gtest.h"

namespace bpftrace::test::ap_probe_expansion {

using bpftrace::test::AssignScalarMapStatement;
using bpftrace::test::Block;
using bpftrace::test::Builtin;
using bpftrace::test::ExprStatement;
using bpftrace::test::If;
using bpftrace::test::Integer;
using bpftrace::test::KfuncCall;
using bpftrace::test::Map;
using bpftrace::test::Probe;
using bpftrace::test::Program;

template <typename MatcherT>
static void test(const std::string &prog,
                 const std::vector<std::string> &expected_aps,
                 const std::vector<std::set<std::string>> &expected_funcs,
                 const MatcherT &matcher,
                 bool features)
{
  auto mock_bpftrace = get_mock_bpftrace();
  mock_bpftrace->feature_ = std::make_unique<MockBPFfeature>(features);

  BPFtrace &bpftrace = *mock_bpftrace;
  ast::ASTContext ast("stdin", prog);

  ast::PassManager pm;
  pm.put(ast)
      .put(bpftrace)
      .put(get_mock_function_info())
      .add(CreateParsePass())
      .add(ast::CreateParseAttachpointsPass())
      .add(ast::CreateProbeAndApExpansionPass());
  auto result = pm.run();
  ASSERT_TRUE(result && ast.diagnostics().ok());

  if (!expected_aps.empty()) {
    ASSERT_EQ(ast.root->probes.size(), expected_aps.size());
    for (size_t i = 0; i < expected_aps.size(); i++) {
      ASSERT_EQ(ast.root->probes.at(i)->attach_points.at(0)->name(),
                expected_aps.at(i));
    }
  }

  if (!expected_funcs.empty()) {
    auto &expansions = result->get<ast::ExpansionResult>();
    ASSERT_EQ(ast.root->probes.size(), expected_funcs.size());
    for (size_t i = 0; i < expected_funcs.size(); i++) {
      auto *ap = ast.root->probes.at(i)->attach_points.at(0);
      ASSERT_EQ(expansions.get_expanded_funcs(*ap), expected_funcs.at(i));
    }
  }

  EXPECT_THAT(ast, matcher);
}

TEST(ap_probe_expansion, session_ast)
{
  test("kprobe:sys_* { @entry = 1 } kretprobe:sys_* { @exit = 1 }",
       {},
       {},
       Program().WithProbe(Probe(
           { "kprobe:sys_*" },
           { ExprStatement(
               If(KfuncCall(
                      "bpf_session_is_return",
                      { Cast(Typeof(ParsedType(ast::ParsedType::Kind::Pointer)),
                             Builtin("ctx")) }),
                  Block({ AssignScalarMapStatement(Map("@exit"), Integer(1)) },
                        None()),
                  Block({ AssignScalarMapStatement(Map("@entry"), Integer(1)) },
                        None()))) })),
       true);
}

TEST(ap_probe_expansion, kprobe_wildcard)
{
  // Disabled kprobe_multi - should get full expansion.
  test("kprobe:sys_read,kprobe:func_*,kprobe:sys_write {}",
       { "kprobe:sys_read",
         "kprobe:func_1",
         "kprobe:func_2",
         "kprobe:func_3",
         "kprobe:func_anon_struct",
         "kprobe:func_array_with_compound_data",
         "kprobe:func_arrays",
         "kprobe:sys_write" },
       {},
       _,
       false);
}

TEST(ap_probe_expansion, kprobe_multi_wildcard)
{
  test("kprobe:sys_read,kprobe:func_*,kprobe:sys_write {}",
       { "kprobe:sys_read", "kprobe:func_*", "kprobe:sys_write" },
       { {},
         { "func_1",
           "func_2",
           "func_3",
           "func_anon_struct",
           "func_array_with_compound_data",
           "func_arrays" },
         {} },
       _,
       true);
}

TEST(ap_probe_expansion, probe_builtin)
{
  // Even though kprobe_multi is enabled (by default), we should get full
  // expansion due to using the "probe" builtin.
  test("kprobe:sys_read,kprobe:func_*,kprobe:sys_write { __builtin_probe }",
       { "kprobe:sys_read",
         "kprobe:func_1",
         "kprobe:func_2",
         "kprobe:func_3",
         "kprobe:func_anon_struct",
         "kprobe:func_array_with_compound_data",
         "kprobe:func_arrays",
         "kprobe:sys_write" },
       {},
       _,
       true);
}

TEST(ap_probe_expansion, kprobe_wildcard_no_matches)
{
  test("kprobe:sys_read,kprobe:not_here_*,kprobe:sys_write {}",
       { "kprobe:sys_read", "kprobe:sys_write" },
       {},
       _,
       false);
}

TEST(ap_probe_expansion, krpobe_multi_wildcard_no_matches)
{
  test("kprobe:sys_read,kprobe:not_here_*,kprobe:sys_write {}",
       { "kprobe:sys_read", "kprobe:sys_write" },
       {},
       _,
       true);
}

TEST(ap_probe_expansion, kprobe_module_wildcard)
{
  // We leave kprobe_multi enabled here but it doesn't support the
  // module:function syntax so full expansion should be done anyways.
  test("kprobe:kernel_mod_*:* {}",
       { "kprobe:kernel_mod_1:mod_func_1",
         "kprobe:kernel_mod_1:mod_func_2",
         "kprobe:kernel_mod_2:mod_func_1" },
       {},
       _,
       true);
}

TEST(ap_probe_expansion, kprobe_module_function_wildcard)
{
  // We leave kprobe_multi enabled here but it doesn't support the
  // module:function syntax so full expansion should be done anyways.
  test("kprobe:kernel_mod_1:mod_func_* {}",
       { "kprobe:kernel_mod_1:mod_func_1", "kprobe:kernel_mod_1:mod_func_2" },
       {},
       _,
       true);
}

TEST(ap_probe_expansion, kprobe_multi_exact)
{
  // Exact function names start with NONE expansion but get promoted to SESSION
  // when merged with a matching kretprobe.
  test("kprobe:sys_read { @entry = 1 } kretprobe:sys_read { @exit = 1 }",
       { "kprobe:sys_read" },
       { { "sys_read" } },
       Program().WithProbe(Probe(
           { "kprobe:sys_read" },
           { ExprStatement(
               If(KfuncCall(
                      "bpf_session_is_return",
                      { Cast(Typeof(ParsedType(ast::ParsedType::Kind::Pointer)),
                             Builtin("ctx")) }),
                  Block({ AssignScalarMapStatement(Map("@exit"), Integer(1)) },
                        None()),
                  Block({ AssignScalarMapStatement(Map("@entry"), Integer(1)) },
                        None()))) })),
       true);
}

TEST(ap_probe_expansion, kprobe_offset_no_multi)
{
  // kprobe_multi does not support non-zero offsets, so even with
  // kprobe_multi enabled, an offset probe must not use multi expansion.
  test("kprobe:sys_read+10 {}", { "kprobe:sys_read+10" }, { {} }, _, true);
}

TEST(ap_probe_expansion, uprobe_wildcard)
{
  // Disabled uprobe_multi - should get full expansion
  test("uprobe:/bin/sh:*open {}",
       { "uprobe:/bin/sh:first_open", "uprobe:/bin/sh:second_open" },
       {},
       _,
       false);
}

TEST(ap_probe_expansion, uprobe_multi_wildcard)
{
  test("uprobe:/bin/sh:*open {}",
       { "uprobe:/bin/sh:*open" },
       { { "/bin/sh:first_open", "/bin/sh:second_open" } },
       _,
       true);
}

TEST(ap_probe_expansion, uprobe_wildcard_file)
{
  // Disabled uprobe_multi - should get full expansion
  test("uprobe:/bin/*sh:*open {}",
       { "uprobe:/bin/bash:first_open",
         "uprobe:/bin/sh:first_open",
         "uprobe:/bin/sh:second_open" },
       {},
       _,
       false);
}

TEST(ap_probe_expansion, uprobe_multi_wildcard_file)
{
  // Enabled uprobe_multi - targets should be expanded, functions shouldn't
  test("uprobe:/bin/*sh:*open {}",
       { "uprobe:/bin/sh:*open", "uprobe:/bin/bash:*open" },
       { { "/bin/sh:first_open", "/bin/sh:second_open" },
         { "/bin/bash:first_open" } },
       _,
       true);
}

TEST(ap_probe_expansion, uprobe_wildcard_no_matches)
{
  test("uprobe:/bin/sh:nonsense*,uprobe:/bin/sh:first_open {}",
       { "uprobe:/bin/sh:first_open" },
       {},
       _,
       false);
}

TEST(ap_probe_expansion, uprobe_wildcard_multi_no_matches)
{
  test("uprobe:/bin/sh:nonsense*,uprobe:/bin/sh:first_open {}",
       { "uprobe:/bin/sh:first_open" },
       {},
       _,
       false);
}

TEST(ap_probe_expansion, uprobe_cpp_symbol)
{
  test("uprobe:/bin/sh:cpp:cpp_mangled {}",
       { "uprobe:/bin/sh:cpp:_Z11cpp_mangledi",
         "uprobe:/bin/sh:cpp:_Z11cpp_mangledv",
         "uprobe:/bin/sh:cpp:cpp_mangled" },
       {},
       _,
       false);
}

TEST(ap_probe_expansion, uprobe_cpp_symbol_full)
{
  test("uprobe:/bin/sh:cpp:\"cpp_mangled(int)\" {}",
       { "uprobe:/bin/sh:cpp:_Z11cpp_mangledi" },
       {},
       _,
       false);
}

TEST(ap_probe_expansion, uprobe_cpp_symbol_wildcard)
{
  test("uprobe:/bin/sh:cpp:cpp_mangled* {}",
       { "uprobe:/bin/sh:cpp:_Z11cpp_mangledi",
         "uprobe:/bin/sh:cpp:_Z11cpp_mangledv",
         "uprobe:/bin/sh:cpp:_Z18cpp_mangled_suffixv",
         "uprobe:/bin/sh:cpp:cpp_mangled" },
       {},
       _,
       false);
}

TEST(ap_probe_expansion, uprobe_no_demangling)
{
  // Without the :cpp prefix, only look for non-mangled "cpp_mangled" symbol
  test("uprobe:/bin/sh:cpp_mangled* {}",
       { "uprobe:/bin/sh:cpp_mangled" },
       {},
       _,
       false);
}

TEST(ap_probe_expansion, usdt_wildcard)
{
  test("usdt:/bin/*sh:prov*:tp* {}",
       { "usdt:/bin/bash:prov1:tp3",
         "usdt:/bin/sh:prov1:tp1",
         "usdt:/bin/sh:prov1:tp2",
         "usdt:/bin/sh:prov2:tp" },
       {},
       _,
       true);
}

TEST(ap_probe_expansion, usdt_empty_namespace)
{
  test("usdt:/bin/sh:tp1 {}", { "usdt:/bin/sh:prov1:tp1" }, {}, _, true);
}

TEST(ap_probe_expansion, tracepoint_wildcard)
{
  test("tracepoint:sched:sched_* {}",
       { "tracepoint:sched:sched_one", "tracepoint:sched:sched_two" },
       {},
       _,
       true);
}

TEST(ap_probe_expansion, tracepoint_category_wildcard)
{
  test("tracepoint:sched*:sched_* {}",
       { "tracepoint:sched:sched_one",
         "tracepoint:sched:sched_two",
         "tracepoint:sched_extra:sched_extra" },
       {},
       _,
       true);
}

TEST(ap_probe_expansion, tracepoint_wildcard_no_matches)
{
  test("tracepoint:type:typo_*,tracepoint:sched:sched_one {}",
       { "tracepoint:sched:sched_one" },
       {},
       _,
       true);
}

class ap_probe_expansion_btf : public test_btf {};

TEST(ap_probe_expansion_btf, fentry_wildcard)
{
  test("fentry:func_* {}",
       { "fentry:vmlinux:func_1",
         "fentry:vmlinux:func_2",
         "fentry:vmlinux:func_3",
         "fentry:vmlinux:func_anon_struct",
         "fentry:vmlinux:func_array_with_compound_data",
         "fentry:vmlinux:func_arrays" },
       {},
       _,
       true);
}

TEST(ap_probe_expansion_btf, fentry_wildcard_no_matches)
{
  test("fentry:foo*,fentry:vmlinux:func_1 {}",
       { "fentry:vmlinux:func_1" },
       {},
       _,
       true);
}

TEST(ap_probe_expansion_btf, fentry_module_wildcard)
{
  test("fentry:*:func_1 {}", { "fentry:vmlinux:func_1" }, {}, _, true);
}

TEST(ap_probe_expansion_btf, fentry_bpf_id_wildcard)
{
  test("fentry:bpf:123:func_* {}",
       { "fentry:bpf:123:func_1", "fentry:bpf:123:func_2" },
       {},
       _,
       true);
}

TEST(ap_probe_expansion_btf, rawtracepoint_wildcard)
{
  test("rawtracepoint:event* {}",
       { "rawtracepoint:module:event", "rawtracepoint:vmlinux:event_rt" },
       {},
       _,
       true);
}

TEST(ap_probe_expansion_btf, rawtracepoint_wildcard_no_matches)
{
  test("rawtracepoint:foo*,rawtracepoint:event_rt {}",
       { "rawtracepoint:vmlinux:event_rt" },
       {},
       _,
       true);
}

class ap_probe_expansion_lsm : public test_btf {};

TEST_F(ap_probe_expansion_lsm, wildcard)
{
  test("lsm:file_* {}",
       { "lsm:file_free_security", "lsm:file_open", "lsm:file_permission" },
       {},
       _,
       true);
}

TEST_F(ap_probe_expansion_lsm, wildcard_skips_non_hooks)
{
  test("lsm:* {}",
       { "lsm:file_free_security",
         "lsm:file_open",
         "lsm:file_permission",
         "lsm:inode_xattr_skipcap" },
       {},
       _,
       true);
}

TEST(ap_probe_expansion_btf, kprobe_session)
{
  test("kprobe:func_* {} kretprobe:func_* {}",
       { "kprobe:func_*" },
       { { "func_1",
           "func_2",
           "func_3",
           "func_anon_struct",
           "func_array_with_compound_data",
           "func_arrays" } },
       _,
       true);
}

TEST(ap_probe_expansion_btf, kprobe_session_duplicate_kprobe)
{
  auto funcs = std::set<std::string>{ "func_1",
                                      "func_2",
                                      "func_3",
                                      "func_anon_struct",
                                      "func_array_with_compound_data",
                                      "func_arrays" };
  test("kprobe:func_* {} kprobe:func_* {} kretprobe:func_* {}",
       { "kprobe:func_*", "kprobe:func_*" },
       { funcs, funcs },
       _,
       true);
}

TEST(ap_probe_expansion, cloned_body_diagnostic)
{
  auto mock_bpftrace = get_mock_bpftrace();
  BPFtrace &bpftrace = *mock_bpftrace;
  ast::ASTContext ast("stdin",
                      R"(kprobe:sys_read,kprobe:sys_write { "foo" + 3 })");

  ast::PassManager pm;
  pm.put(ast)
      .put(bpftrace)
      .put(get_mock_function_info())
      .add(CreateParsePass())
      .add(ast::CreateParseAttachpointsPass())
      .add(ast::CreateProbeAndApExpansionPass())
      .add(ast::CreateFoldLiteralsPass());
  auto result = pm.run();
  ASSERT_TRUE(result && ast.diagnostics().ok());
  ASSERT_EQ(ast.root->probes.size(), 2);

  std::stringstream out;
  ast.diagnostics().emit(out);
  EXPECT_EQ(out.str(),
            R"(stdin:1:36-45: WARNING: literal string will always be empty
kprobe:sys_read,kprobe:sys_write { "foo" + 3 }
                                   ~~~~~~~~~
stdin:1:34-47: WARNING: expanded from
kprobe:sys_read,kprobe:sys_write { "foo" + 3 }
                                 ~~~~~~~~~~~~~
)");
}

} // namespace bpftrace::test::ap_probe_expansion
