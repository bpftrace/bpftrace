#pragma once

#include <optional>
#include <string_view>

#include "ast/ast.h"

namespace bpftrace {
class BPFfeature;
} // namespace bpftrace

namespace bpftrace::ast {

// Builtins that are evaluated at compile time once their argument is a
// literal, e.g. `__builtin_kfunc_exist("bpf_iter_task_vma_new")`.
bool is_comptime_builtin(std::string_view func);

// Calls to builtins that are evaluated at compile time and always fold to a
// literal, e.g. `__builtin_is_literal`, `sizeof` or any of the builtins above.
bool is_comptime_call(const Call &call);

// Returns nullopt if the call can't be evaluated (yet).
std::optional<Expression> eval_comptime_builtin(ASTContext &ast,
                                                const Call &call,
                                                BPFfeature &feature,
                                                const Probe *probe);

} // namespace bpftrace::ast
