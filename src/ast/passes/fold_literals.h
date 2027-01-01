#pragma once

#include <optional>

#include "ast/ast.h"
#include "ast/pass_manager.h"

namespace bpftrace {
class BPFfeature;
} // namespace bpftrace

namespace bpftrace::ast {

// Re-visit the whole ast and re-fold
void fold(ASTContext &ast, BPFfeature &feature);

// Returns the truth value of a literal, or `std::nullopt` if the expression is
// not a literal or has no truth value, e.g. tuples and records.
std::optional<bool> eval_bool(Expression expr);

// Fold all nodes.
Pass CreateFoldLiteralsPass();

} // namespace bpftrace::ast
