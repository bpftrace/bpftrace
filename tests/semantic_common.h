#pragma once

#include <string_view>

#include "ast/context.h"
#include "ast/pass_manager.h"
#include "ast/passes/ap_probe_expansion.h"
#include "ast/passes/args_resolver.h"
#include "ast/passes/attachpoint_passes.h"
#include "ast/passes/builtins.h"
#include "ast/passes/c_macro_expansion.h"
#include "ast/passes/clang_parser.h"
#include "ast/passes/control_flow_analyser.h"
#include "ast/passes/field_analyser.h"
#include "ast/passes/fold_literals.h"
#include "ast/passes/import_scripts.h"
#include "ast/passes/iter_desugar.h"
#include "ast/passes/loop_return.h"
#include "ast/passes/macro_expansion.h"
#include "ast/passes/map_sugar.h"
#include "ast/passes/named_param.h"
#include "ast/passes/resolve_imports.h"
#include "ast/passes/types/pre_type_check.h"
#include "ast/passes/types/type_resolver.h"
#include "ast/passes/types/type_system.h"
#include "bpftrace.h"
#include "mocks.h"
#include "parser.h"

namespace bpftrace::test {

inline std::string_view clean_prefix(std::string_view view)
{
  while (!view.empty() && view.front() == '\n') {
    view.remove_prefix(1);
  }
  return view;
}

inline Result<ast::PassContext> run_semantic_passes(ast::ASTContext &ast,
                                                    BPFtrace &bpftrace,
                                                    ast::TypeMetadata &types)
{
  return ast::PassManager()
      .put(ast)
      .put(bpftrace)
      .put(get_mock_function_info())
      .put(types)
      .add(CreateParsePass())
      .add(ast::CreateResolveRootImportsPass())
      .add(ast::CreateLoopReturnPass())
      .add(ast::CreateControlFlowPass())
      .add(ast::CreateImportInternalScriptsPass())
      .add(ast::CreateMacroExpansionPass())
      .add(ast::CreateParseAttachpointsPass())
      .add(ast::CreateProbeAndApExpansionPass())
      .add(ast::CreateArgsResolverPass())
      .add(ast::CreateFieldAnalyserPass())
      .add(ast::CreateClangParsePass())
      .add(ast::CreateFoldLiteralsPass())
      .add(ast::CreateBuiltinsPass())
      .add(ast::CreateCMacroExpansionPass())
      .add(ast::CreateIterDesugarPass())
      .add(ast::CreateMapSugarPass())
      .add(ast::CreateNamedParamsPass())
      .add(ast::CreatePreTypeCheckPass())
      .add(ast::CreateTypeResolverPass())
      .run();
}

} // namespace bpftrace::test
