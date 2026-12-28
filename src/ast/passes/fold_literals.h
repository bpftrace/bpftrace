#pragma once

#include "ast/ast.h"
#include "ast/pass_manager.h"

namespace bpftrace {
class BPFfeature;
} // namespace bpftrace

namespace bpftrace::ast {

// Folds only a single expression.
//
// This may be used by subsequent passes when expressions are replaced by
// literals. Note however, that it is up to the pass to ensure that the full
// expression is recursively folded.
void fold(ASTContext &ast, Expression &expr);
// Re-visit the whole ast and re-fold
void fold(ASTContext &ast, BPFfeature &feature);

// Calls that are evaluated at compile time, e.g. `__builtin_is_literal`. These
// are resolved like `comptime` expressions.
bool is_comptime_call(const Call &call);

bool eval_bool(Expression expr);

// Fold all nodes.
Pass CreateFoldLiteralsPass();

} // namespace bpftrace::ast
