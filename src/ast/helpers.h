#pragma once

#include <string>
#include <string_view>

namespace bpftrace {

bool is_unsafe_func(const std::string &func_name);
bool is_compile_time_func(const std::string &func_name);
// Builtin functions whose first argument is parsed as a type or an
// unevaluated expression (e.g. `sizeof(struct foo)`).
bool is_type_arg_func(std::string_view func_name);
// Builtin functions whose second argument is a field path (e.g.
// `offsetof(struct foo, a.b)`).
bool is_field_path_func(std::string_view func_name);
bool is_supported_lang(const std::string &lang);
bool is_type_name(std::string_view str);

} // namespace bpftrace
