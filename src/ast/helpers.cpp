#include <unordered_set>

#include "ast/helpers.h"
#include "log.h"
#include "types.h"

namespace bpftrace {

static std::unordered_set<std::string> UNSAFE_FUNCS = {
  "system",
  "crash_kexec",
  "bpf_send_signal_task",
  "bpf_send_signal",
  "bpf_send_signal_thread",
  "bpf_override_return",
  "bpf_probe_write_user",
};

static std::unordered_set<std::string> COMPILE_TIME_FUNCS = { "cgroupid",
                                                              "fail" };

static std::unordered_set<std::string_view> TYPE_ARG_FUNCS = { "has_field",
                                                               "offsetof",
                                                               "sizeof",
                                                               "typeinfo" };

static std::unordered_set<std::string_view> FIELD_PATH_FUNCS = { "has_field",
                                                                 "offsetof" };

static std::unordered_set<std::string> UPROBE_LANGS = { "cpp" };

bool is_unsafe_func(const std::string &func_name)
{
  return UNSAFE_FUNCS.contains(func_name);
}

bool is_compile_time_func(const std::string &func_name)
{
  return COMPILE_TIME_FUNCS.contains(func_name);
}

bool is_type_arg_func(std::string_view func_name)
{
  return TYPE_ARG_FUNCS.contains(func_name);
}

bool is_field_path_func(std::string_view func_name)
{
  return FIELD_PATH_FUNCS.contains(func_name);
}

bool is_supported_lang(const std::string &lang)
{
  return UPROBE_LANGS.contains(lang);
}

bool is_type_name(std::string_view str)
{
  return str.starts_with(STRUCT_PREFIX) || str.starts_with(UNION_PREFIX) ||
         str.starts_with(ENUM_PREFIX);
}

} // namespace bpftrace
