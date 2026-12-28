#pragma once

#include "ast/ast.h"
#include "ast/pass_manager.h"

namespace bpftrace {
class BPFfeature;
} // namespace bpftrace

namespace bpftrace::ast {

// Re-visit the whole ast and re-fold
void fold(ASTContext &ast, BPFfeature &feature);

bool eval_bool(Expression expr);

// Fold all nodes.
Pass CreateFoldLiteralsPass();

} // namespace bpftrace::ast
