#include <bpf/bpf.h>
#include <optional>
#include <set>
#include <string>

#include "ast/ast.h"
#include "ast/async_event_types.h"
#include "ast/context.h"
#include "ast/helpers.h"
#include "ast/integer_types.h"
#include "ast/passes/collect_nodes.h"
#include "ast/passes/types/type_checker.h"
#include "ast/passes/types/type_map.h"
#include "ast/passes/types/type_system.h"
#include "bpftrace.h"
#include "btf/compat.h"
#include "config.h"
#include "log.h"
#include "types.h"
#include "util/bpf_funcs.h"
#include "util/strings.h"

namespace bpftrace::ast {

namespace {

struct arg_type_spec {
  Type type = Type::integer;
  bool literal = false;

  // This indicates that this is just a placeholder as we use the index in the
  // vector of arg_type_spec as the number argument to check.
  bool skip_check = false;
};

class TypeChecker : public Visitor<TypeChecker> {
public:
  explicit TypeChecker(ASTContext &ctx,
                       BPFtrace &bpftrace,
                       CDefinitions &c_definitions,
                       TypeMetadata &type_metadata,
                       const TypeMap &type_map)
      : ctx_(ctx),
        bpftrace_(bpftrace),
        c_definitions_(c_definitions),
        type_metadata_(type_metadata),
        type_map_(type_map)
  {
  }

  using Visitor<TypeChecker>::visit;
  void visit(Identifier &identifier);
  void visit(Call &call);
  void visit(Map &map);
  void visit(MapDeclStatement &decl);
  void visit(Variable &var);
  void visit(VariableAddr &var_addr);
  void visit(Binop &binop);
  void visit(While &while_block);
  void visit(For &f);
  void visit(Jump &jump);
  void visit(IfExpr &if_expr);
  void visit(FieldAccess &acc);
  void visit(ArrayAccess &arr);
  void visit(TupleAccess &acc);
  void visit(MapAccess &acc);
  void visit(Cast &cast);
  void visit(Tuple &tuple);
  void visit(Record &record);
  void visit(ExprStatement &expr);
  void visit(AssignVarStatement &assignment);
  void visit(VarDeclStatement &decl);
  void visit(Probe &probe);
  void visit(Program &program);

private:
  ASTContext &ctx_;
  BPFtrace &bpftrace_;
  const CDefinitions &c_definitions_;
  const TypeMetadata &type_metadata_;
  const TypeMap &type_map_;

  [[nodiscard]] bool check_arg(Call &call,
                               size_t index,
                               const arg_type_spec &spec);
  [[nodiscard]] bool check_call(Call &call);
  void check_external_call(Call &call);
  void check_kfunc(Call &call);
  void check_helper(Call &call);
  void check_kernel_symbol(const std::string &name, const Call &call);
  bool check_string_size(Node &node, const SizedType &ty);
  void check_lsm_return(Jump &jump, const Expression &ret);

  bool check_arg(Call &call,
                 Type type,
                 size_t index,
                 bool want_literal = false);

  bool in_loop()
  {
    return loop_depth_ > 0;
  };

  Probe *probe_ = nullptr;

  std::map<std::string, bpf_map_type> bpf_map_type_;

  uint32_t loop_depth_ = 0;

  // Track map declarations for "unused map" warnings
  std::map<std::string, MapDeclStatement *> map_decls_;
  std::set<std::string> used_maps_;
};

} // namespace

static const std::map<std::string, std::vector<arg_type_spec>>
    CALL_ARG_TYPE_SPEC = {
      { "buf",
        { arg_type_spec{ .skip_check = true },
          arg_type_spec{ .type = Type::integer } } },
      { "cat", { arg_type_spec{ .type = Type::string, .literal = true } } },
      { "cgroupid",
        { arg_type_spec{ .type = Type::string, .literal = true } } },
      { "cgroup_path",
        { arg_type_spec{ .type = Type::integer },
          arg_type_spec{ .type = Type::string } } },
      { "debugf", { arg_type_spec{ .type = Type::string, .literal = true } } },
      { "errorf", { arg_type_spec{ .type = Type::string, .literal = true } } },
      { "exit", { arg_type_spec{ .type = Type::integer } } },
      { "hist",
        { arg_type_spec{ .skip_check = true },
          arg_type_spec{ .skip_check = true },
          arg_type_spec{ .type = Type::integer },
          arg_type_spec{ .type = Type::integer, .literal = true } } },
      { "join",
        { arg_type_spec{ .skip_check = true },
          arg_type_spec{ .type = Type::string, .literal = true } } },
      { "kaddr", { arg_type_spec{ .type = Type::string, .literal = true } } },
      { "lhist",
        { arg_type_spec{ .skip_check = true },
          arg_type_spec{ .skip_check = true },
          arg_type_spec{ .type = Type::integer },
          arg_type_spec{ .type = Type::integer, .literal = true },
          arg_type_spec{ .type = Type::integer, .literal = true },
          arg_type_spec{ .type = Type::integer, .literal = true } } },
      { "tseries",
        { arg_type_spec{ .skip_check = true },
          arg_type_spec{ .skip_check = true },
          arg_type_spec{ .type = Type::integer },
          arg_type_spec{ .type = Type::integer, .literal = true },
          arg_type_spec{ .type = Type::integer, .literal = true },
          arg_type_spec{ .type = Type::string, .literal = true } } },
      { "nsecs", { arg_type_spec{ .type = Type::timestamp_mode } } },
      { "path",
        { arg_type_spec{ .skip_check = true },
          arg_type_spec{ .type = Type::integer, .literal = true } } },
      { "percpu_kaddr",
        { arg_type_spec{ .type = Type::string, .literal = true },
          arg_type_spec{ .type = Type::integer } } },
      { "print",
        { // This may be a pure map or not.
          arg_type_spec{ .skip_check = true },
          arg_type_spec{ .type = Type::integer, .literal = true },
          arg_type_spec{ .type = Type::integer, .literal = true } } },
      { "printf", { arg_type_spec{ .type = Type::string, .literal = true } } },
      { "reg", { arg_type_spec{ .type = Type::string, .literal = true } } },
      { "skboutput",
        { arg_type_spec{ .type = Type::string, .literal = true }, // pcap file
                                                                  // name
          arg_type_spec{ .type = Type::pointer },                 // *skb
          arg_type_spec{ .type = Type::integer },                 // cap length
                                                  // cap offset, default is 0
                                                  // some tracepoints like
                                                  // dev_queue_xmit will output
                                                  // ethernet header, set offset
                                                  // to 14 bytes can exclude
                                                  // this header
          arg_type_spec{ .type = Type::integer } } },
      { "str",
        { arg_type_spec{ .skip_check = true },
          arg_type_spec{ .type = Type::integer } } },
      { "strftime",
        { arg_type_spec{ .type = Type::string, .literal = true },
          arg_type_spec{ .type = Type::integer } } },
      { "strncmp",
        { arg_type_spec{ .type = Type::string },
          arg_type_spec{ .type = Type::string },
          arg_type_spec{ .type = Type::integer, .literal = true } } },
      { "system", { arg_type_spec{ .type = Type::string, .literal = true } } },
      { "time", { arg_type_spec{ .type = Type::string, .literal = true } } },
      { "__builtin_uaddr",
        { arg_type_spec{ .type = Type::string, .literal = true } } },
      { "unwatch", { arg_type_spec{ .type = Type::integer } } },
      { "warnf", { arg_type_spec{ .type = Type::string, .literal = true } } },
      { "fail", { arg_type_spec{ .type = Type::string, .literal = true } } },
    };
// clang-format on

// These are types which aren't valid for scratch variables
// e.g. this is not valid `let $x: sum_t;`
static bool IsValidVarDeclType(const SizedType &ty)
{
  switch (ty.GetTy()) {
    case Type::avg_t:
    case Type::count_t:
    case Type::hist_t:
    case Type::lhist_t:
    case Type::tseries_t:
    case Type::max_t:
    case Type::min_t:
    case Type::stats_t:
    case Type::sum_t:
    case Type::voidtype:
      return false;
    case Type::integer:
    case Type::kstack_t:
    case Type::ustack_t:
    case Type::timestamp:
    case Type::ksym_t:
    case Type::usym_t:
    case Type::inet:
    case Type::username_t:
    case Type::string:
    case Type::buffer:
    case Type::pointer:
    case Type::array:
    case Type::mac_address:
    case Type::c_type:
    case Type::tuple:
    case Type::record:
    case Type::cgroup_path_t:
    case Type::none:
    case Type::timestamp_mode:
    case Type::boolean:
      return true;
  }
  return false; // unreachable
}

void TypeChecker::visit(Identifier &identifier)
{
  // These are used in function arguments and don't have types
  if (identifier.ident == "curr_ns" || identifier.ident == "init" ||
      identifier.ident == "current_pid" || identifier.ident == "current_tid") {
    return;
  }
  if (type_map_.type(&identifier).IsNoneTy()) {
    identifier.addError() << "Unknown identifier: '" + identifier.ident + "'";
  }
}

void TypeChecker::visit(Call &call)
{
  for (auto &varg : call.vargs) {
    visit(varg);
  }

  if (call.ns == Call::Namespace::Default && is_type_arg_func(call.func)) {
    auto *type_arg = call.vargs.at(0).as<TypeArg>();
    if (type_arg && type_map_.type(type_arg->type_of).IsNoneTy()) {
      call.addError() << call.func << "() cannot be applied to none type";
    }
    return;
  }

  if (call.is_kfunc()) {
    check_kfunc(call);
    check_external_call(call);
    return;
  }
  if (call.is_helper()) {
    check_helper(call);
    check_external_call(call);
    return;
  }

  if (!check_call(call)) {
    return;
  }

  if (call.func == "str") {
    auto &arg = call.vargs.at(0);
    const auto &t = type_map_.type(arg);
    if (!t.IsStringTy() && !t.IsIntegerTy() && !t.IsPtrTy()) {
      call.addError()
          << call.func
          << "() expects a string, integer or a pointer type as first "
          << "argument (" << t << " provided)";
    }
  } else if (call.func == "buf") {
    const uint64_t max_strlen = bpftrace_.config_->max_strlen;
    if (max_strlen >
        std::numeric_limits<decltype(AsyncEvent::Buf::length)>::max()) {
      call.addError() << "BPFTRACE_MAX_STRLEN too large to use on buffer ("
                      << max_strlen << " > "
                      << std::numeric_limits<uint32_t>::max() << ")";
    }

    auto &arg = call.vargs.at(0);
    const auto &arg_type = type_map_.type(arg);
    if (!(arg_type.IsIntTy() || arg_type.IsStringTy() || arg_type.IsPtrTy() ||
          arg_type.IsArrayTy())) {
      call.addError()
          << call.func
          << "() expects an integer, string, or array argument but saw "
          << typestr(arg_type.GetTy());
    }

    if (call.vargs.size() == 1) {
      if (!arg_type.IsArrayTy()) {
        call.addError() << call.func
                        << "() expects a length argument for non-array type "
                        << typestr(arg_type.GetTy());
      }
    } else {
      if (auto *integer = call.vargs.at(1).as<NegativeInteger>()) {
        call.addError() << call.func << "cannot use negative length ("
                        << integer->value << ")";
      }
    }
  } else if (call.func == "ksym" || call.func == "usym") {
    // allow symbol lookups on casts (eg, function pointers)
    auto &arg = call.vargs.at(0);
    const auto &type = type_map_.type(arg);
    if (!type.IsIntegerTy() && !type.IsPtrTy()) {
      call.addError() << call.func
                      << "() expects an integer or pointer argument";
    }
  } else if (call.func == "ntop") {
    int index = 0;
    if (call.vargs.size() == 2) {
      check_arg(call, Type::integer, 0);
      index = 1;
    }

    auto &arg = call.vargs.at(index);
    const auto &arg_type = type_map_.type(arg);
    if (!arg_type.IsIntTy() && !arg_type.IsStringTy() && !arg_type.IsArrayTy())
      call.addError() << call.func
                      << "() expects an integer or array argument, got "
                      << arg_type.GetTy();

    // Kind of:
    //
    // struct {
    //   int af_type;
    //   union {
    //     char[4] inet4;
    //     char[16] inet6;
    //   }
    // }
    auto type = arg_type;

    if ((arg_type.IsArrayTy() || arg_type.IsStringTy()) &&
        type.GetSize() != 4 && type.GetSize() != 16)
      call.addError() << call.func
                      << "() argument must be 4 or 16 bytes in size";
  } else if (call.func == "join") {
    auto &arg = call.vargs.at(0);
    const auto &arg_type = type_map_.type(arg);
    if (!(arg_type.IsIntTy() || arg_type.IsPtrTy())) {
      call.addError() << "() only supports int or pointer arguments" << " ("
                      << arg_type.GetTy() << " provided)";
    }
  } else if (call.func == "kaddr") {
    check_kernel_symbol(call.vargs.at(0).as<String>()->value, call);
  } else if (call.func == "percpu_kaddr") {
    const auto &symbol = call.vargs.at(0).as<String>()->value;
    if (bpftrace_.btf_->get_var_type(symbol).IsNoneTy()) {
      call.addError() << "Could not resolve variable \"" << symbol
                      << "\" from BTF";
    }
  } else if (call.func == "printf" || call.func == "errorf" ||
             call.func == "warnf" || call.func == "system" ||
             call.func == "cat" || call.func == "debugf") {
    const auto &fmt = call.vargs.at(0).as<String>()->value;
    std::vector<SizedType> args;
    for (size_t i = 1; i < call.vargs.size(); i++) {
      args.push_back(type_map_.type(call.vargs[i]));
    }
    FormatString fs(fmt);
    auto ok = fs.check(args);
    if (!ok) {
      call.addError() << ok.takeError();
    }
    // The `debugf` call is a builtin, and is subject to more much rigorous
    // checks. We've already validate the basic counts, etc. but we need to
    // apply these additional constraints which includes a limited surface.
    if (call.func == "debugf") {
      for (size_t i = 0; i < args.size(); i++) {
        // bpf_trace_printk_format_types is a subset of printf_format_types
        // that contains valid types for bpf_trace_printk() see iovisor/bcc
        // BTypeVisitor::checkFormatSpecifiers.
        static const std::unordered_map<std::string, Type>
            bpf_trace_printk_format_types = { { "d", Type::integer },
                                              { "u", Type::integer },
                                              { "x", Type::integer },
                                              { "p", Type::integer },
                                              { "s", Type::string } };
        auto it = bpf_trace_printk_format_types.find(fs.specs[i].specifier);
        if (it == bpf_trace_printk_format_types.end()) {
          call.vargs.at(0).node().addError()
              << "Invalid format specifier for `debugf`: "
              << fs.specs[i].specifier;
          continue;
        }
        if (args[i].GetTy() != it->second) {
          call.vargs.at(i + 1).node().addError()
              << "Type does not match format specifier: "
              << fs.specs[i].specifier;
          continue;
        }
      }
    }
  }
  if (call.func == "print") {
    if (auto *map = call.vargs.at(0).as<Map>()) {
      // N.B. that print is parameteric in the type, so this is not checked
      // by `check_arg` as there is no spec for the first argument.
      if (in_loop()) {
        call.addWarning() << "Due to it's asynchronous nature using "
                             "'print()' in a loop can "
                             "lead to unexpected behavior. The map will "
                             "likely be updated "
                             "before the runtime can 'print' it.";
      }
      if (type_map_.map_value_type(map->ident).IsStatsTy() &&
          call.vargs.size() > 1) {
        call.addWarning()
            << "print()'s top and div arguments are ignored when used on "
               "stats() maps.";
      }
    }
    // Note that IsPrintableTy() is somewhat disingenuous here. Printing a
    // non-map value requires being able to serialize the entire value, so
    // map-backed types like count(), min(), max(), etc. cannot be printed
    // through the non-map printing mechanism.
    //
    // We rely on the fact that type checking enforces types like count(),
    // min(), max(), etc. to be assigned directly to a map.
    else {
      const auto &varg_type = type_map_.type(call.vargs.at(0));
      if (varg_type.IsMultiKeyMapTy()) {
        call.addError()
            << "Map type " << varg_type
            << " cannot print the value of individual keys. You must print "
               "the whole map.";
      } else if (varg_type.IsPrintableTy()) {
        if (call.vargs.size() != 1)
          call.addError() << "Non-map print() only takes 1 argument, "
                          << call.vargs.size() << " found";
      } else {
        call.addError() << varg_type << " type passed to " << call.func
                        << "() is not printable";
      }
    }
  } else if (call.func == "stack_len") {
    if (!type_map_.type(call.vargs.at(0)).IsStack()) {
      call.addError() << "len() expects a map or stack to be provided";
    }
  } else if (call.func == "strftime") {
    if (type_map_.type(&call).ts_mode == TimestampMode::monotonic) {
      call.addError() << "strftime() can not take a monotonic timestamp";
    }
    // Check if timestamp argument is a negative literal
    auto &timestamp_arg = call.vargs.at(1);
    if (timestamp_arg.is<NegativeInteger>()) {
      call.addError() << "strftime() does not accept negative timestamps";
    }
  } else if (call.func == "path") {
    if (!bpftrace_.feature_->has_d_path()) {
      call.addError()
          << "BPF_FUNC_d_path not available for your kernel version";
    }

    // Argument for path can be both record and pointer.
    // It's pointer when it's passed directly from the probe
    // argument, like: path(args.path))
    // It's record when it's referenced as object pointer
    // member, like: path(args.filp->f_path))
    auto &arg = call.vargs.at(0);
    const auto &arg_type = type_map_.type(arg);
    if (!arg_type.IsCTypeTy() && !arg_type.IsPtrTy()) {
      call.addError() << "path() only supports pointer or C type argument ("
                      << arg_type.GetTy() << " provided)";
    }
  } else if (call.func == "kptr" || call.func == "uptr") {
    // kptr should accept both integer or pointer. Consider case: kptr($1)
    auto &arg = call.vargs.at(0);
    const auto &arg_type = type_map_.type(arg);
    if (!arg_type.IsIntTy() && !arg_type.IsPtrTy()) {
      call.addError() << call.func << "() only supports "
                      << "integer or pointer arguments (" << arg_type.GetTy()
                      << " provided)";
      return;
    }
  } else if (call.func == "macaddr") {
    auto &arg = call.vargs.at(0);
    const auto &arg_type = type_map_.type(arg);
    if (!arg_type.IsIntTy() && !arg_type.IsArrayTy() &&
        !arg_type.IsByteArray() && !arg_type.IsPtrTy())
      call.addError() << call.func
                      << "() only supports array or pointer arguments" << " ("
                      << arg_type.GetTy() << " provided)";

    if (arg.is<String>())
      call.addError() << call.func
                      << "() does not support literal string arguments";

    // N.B. When converting from BTF, we can treat string types as 7 bytes in
    // order to signal to userspace that they are well-formed. However, we can
    // convert from anything as long as there are at least 6 bytes to read.
    if ((arg_type.IsArrayTy() || arg_type.IsByteArray()) &&
        arg_type.GetSize() < 6) {
      call.addError() << call.func
                      << "() argument must be at least 6 bytes in size";
    }
  } else if (call.func == "nsecs") {
    const auto &nsecs_type = type_map_.type(&call);
    if (nsecs_type.ts_mode == TimestampMode::tai &&
        !bpftrace_.feature_->has_helper_ktime_get_tai_ns()) {
      call.addError()
          << "Kernel does not support tai timestamp, please try sw_tai";
    }
    if (nsecs_type.ts_mode == TimestampMode::sw_tai &&
        !bpftrace_.delta_taitime_.has_value()) {
      call.addError() << "Failed to initialize sw_tai in "
                         "userspace. This is very unexpected.";
    }
  } else if (call.func == "exit") {
    // OK
  } else if (call.func == "fail") {
    bool fail_valid = true;
    std::vector<output::Primitive> args;
    for (size_t i = 0; i < call.vargs.size(); ++i) {
      if (!call.vargs[i].is_literal()) {
        fail_valid = false;
        call.addError() << "fail() arguments need to be literals";
      } else {
        if (i != 0) {
          if (auto *val = call.vargs[i].as<String>()) {
            args.emplace_back(val->value);
          } else if (auto *val = call.vargs[i].as<Integer>()) {
            args.emplace_back(val->value);
          } else if (auto *val = call.vargs[i].as<NegativeInteger>()) {
            args.emplace_back(val->value);
          } else if (auto *val = call.vargs[i].as<Boolean>()) {
            args.emplace_back(val->value);
          }
        } else {
          if (!call.vargs[0].is<String>()) {
            call.addError()
                << "first argument to fail() must be a string literal";
          }
        }
      }
    }

    if (fail_valid) {
      FormatString fs(call.vargs[0].as<String>()->value);
      call.addError() << fs.format(args);
    }
  } else {
    check_external_call(call);
  }
}

void TypeChecker::check_kfunc(Call &call)
{
  auto maybe_local = type_metadata_.global.lookup<btf::Function>(call.func);
  if (!maybe_local) {
    consumeError(maybe_local.takeError());
  } else if (maybe_local->linkage() == btf::Function::Linkage::Global) {
    call.addError() << "`kfunc::" << call.func << "` conflicts with function `"
                    << call.func << "` defined in an imported file";
    return;
  }

  if (call.func == "bpf_session_is_return") {
    // We don't currently pass the attach type when testing if a kprobe is
    // allowed, which is needed to test this kfunc. This kfunc is also only used
    // internally after we've verified it can be used.
    return;
  }

  for (AttachPoint *ap : probe_->attach_points) {
    bpf_prog_type prog_type = progtype(probetype(ap->provider));
    if (!bpftrace_.feature_->kfunc_allowed(call.func.c_str(), prog_type)) {
      auto &err = call.addError();
      err << "Kernel function `" << call.func << "` is not callable from a \""
          << ap->provider << "\" probe";
      err.addHint() << "It may not be a kfunc at all, or it may not be "
                       "registered for this program type.";
      return;
    }
  }
}

void TypeChecker::check_helper(Call &call)
{
  auto func_id = helper_id_from_name(call.func);
  if (!func_id) {
    return;
  }
  for (AttachPoint *ap : probe_->attach_points) {
    bpf_prog_type prog_type = progtype(probetype(ap->provider));
    // Helper availability for tracing and LSM programs depends on the attach
    // target, so leave these to the verifier.
    if (prog_type == BPF_PROG_TYPE_TRACING || prog_type == BPF_PROG_TYPE_LSM) {
      continue;
    }
    if (!bpftrace_.feature_->helper_allowed(*func_id, prog_type)) {
      auto &err = call.addError();
      err << "BPF helper `" << call.func << "` is not callable from a \""
          << ap->provider << "\" probe";
      err.addHint() << "It may not be supported by the running kernel, or it "
                       "may not be allowed for this program type.";
      return;
    }
  }
}

// Check if this corresponds to an external imported function. We convert the
// external type metadata into the internal `SizedType` representation and check
// that they are exactly equal.
void TypeChecker::check_external_call(Call &call)
{
  auto maybe_func = type_metadata_.for_call(call).lookup<btf::Function>(
      call.func);
  if (!maybe_func) {
    consumeError(std::move(maybe_func));
    if (type_map_.type(&call).IsNoneTy()) {
      LOG(BUG) << "Unknown builtin function " << call.func;
    }
    return;
  }

  const auto &func = *maybe_func;
  auto proto = func.type();
  if (!proto) {
    consumeError(std::move(proto));
    return;
  }

  // Convert all arguments.
  auto argument_types = proto->argument_types();
  if (!argument_types) {
    call.addError() << "Unable to read argument types: "
                    << argument_types.takeError();
    return;
  }
  // Check the argument count.
  if (argument_types->size() != call.vargs.size()) {
    call.addError() << "Function `" << call.func << "` requires "
                    << argument_types->size() << " arguments, got only "
                    << call.vargs.size();
    return;
  }
  std::vector<std::pair<std::string, SizedType>> args;
  for (size_t i = 0; i < argument_types->size(); i++) {
    const auto &[name, type] = argument_types->at(i);
    const auto &varg_type = type_map_.type(call.vargs[i]);
    auto compat_arg_type = getCompatType(type,
                                         bpftrace_.structs,
                                         type_metadata_.kernel_for_call(call));
    if (!compat_arg_type) {
      // If the required type is a **pointer**, and the provided type is
      // a **pointer**, then we let it slide. Just assume the user knows
      // what they are doing. The verifier will catch them out otherwise.
      if (type.is<btf::Pointer>() && varg_type.IsPtrTy()) {
        args.emplace_back(name, varg_type);
        continue;
      }
      call.addError() << "Unable to convert argument type, "
                      << "function requires '" << type << "', " << "found '"
                      << typestr(varg_type)
                      << "': " << compat_arg_type.takeError();
      continue;
    }
    args.emplace_back(name, std::move(*compat_arg_type));
  }
  if (args.size() != argument_types->size()) {
    return; // Already emitted errors.
  }
  // Check all the individual arguments.
  bool ok = true;
  for (size_t i = 0; i < args.size(); i++) {
    const auto &[name, type] = args[i];
    const auto &varg_type = type_map_.type(call.vargs[i]);

    if (type.IsPtrTy() && varg_type.IsPtrTy() &&
        (type.GetPointeeTy().IsVoidTy() ||
         varg_type.GetPointeeTy().IsVoidTy())) {
      continue;
    }

    if (type != varg_type) {
      if (!name.empty()) {
        call.vargs[i].node().addError()
            << "Expected " << typestr(type) << " for argument `" << name
            << "` got " << typestr(varg_type);
      } else {
        call.vargs[i].node().addError()
            << "Expected " << typestr(type) << " got " << typestr(varg_type);
      }
      ok = false;
    }
  }
  // Build our full proto as an error message.
  std::stringstream fullmsg;
  fullmsg << "Function `" << call.func << "` requires arguments (";
  bool first = true;
  for (const auto &[name, type] : args) {
    if (!first) {
      fullmsg << ", ";
    }
    fullmsg << typestr(type);
    first = false;
  }
  fullmsg << ")";
  if (!ok) {
    call.addError() << fullmsg.str();
    return;
  }
}

void TypeChecker::check_kernel_symbol(const std::string &name, const Call &call)
{
  auto sym = bpftrace_.resolve_kname(name);
  if (!sym || sym->address == 0) {
    auto &err = call.addError();
    err << "Failed to resolve kernel symbol: " << name;
    if (sym) {
      err.addHint() << name
                    << " is listed in /proc/kallsyms but its address reads "
                       "as zero, which usually means that kernel addresses "
                       "are hidden (kernel.kptr_restrict).";
    } else {
      err.addHint() << "Check /proc/kallsyms. A symbol which lives in a "
                       "kernel module can be qualified with the name of "
                       "that module, e.g. "
                       "kaddr(\"nf_conntrack:nf_conntrack_max\").";
    }
    return;
  }

  if (sym->kernel_modules.size() > 1) {
    auto &warn = call.addWarning();
    warn << "Kernel symbol " << name << " is defined in "
         << sym->kernel_modules.size() << " modules; using the one from "
         << sym->kernel_modules.front();
    warn.addHint() << "Qualify the name with a module to select another "
                      "one, e.g. kaddr(\""
                   << sym->kernel_modules.back() << ":" << name << "\").";
  }
}

void TypeChecker::visit(MapDeclStatement &decl)
{
  const auto bpf_type = get_bpf_map_type(decl.bpf_type);
  if (!bpf_type) {
    auto &err = decl.addError();
    err << "Invalid bpf map type: " << decl.bpf_type;
    auto &hint = err.addHint();
    add_bpf_map_types_hint(hint);
  } else {
    if (decl.no_prealloc && (*bpf_type == BPF_MAP_TYPE_LRU_HASH ||
                             *bpf_type == BPF_MAP_TYPE_LRU_PERCPU_HASH)) {
      decl.addError() << "no_prealloc is not supported for map type: "
                      << decl.bpf_type;
    }
    bpf_map_type_.insert({ decl.ident, *bpf_type });
  }

  map_decls_.insert({ decl.ident, &decl });
}

void TypeChecker::visit(Map &map)
{
  used_maps_.insert(map.ident);

  const auto &value_type = type_map_.map_value_type(map.ident);
  const auto &key_type = type_map_.map_key_type(map.ident);

  if (value_type.IsNoneTy() || key_type.IsNoneTy()) {
    map.addError() << "Undefined map: " + map.ident;
  }

  // Note that the naked `Map` node actually gets no type, the type
  // is applied to the node at the `MapAccess` level.
  auto found_kind = bpf_map_type_.find(map.ident);
  if (found_kind != bpf_map_type_.end()) {
    if (!bpf_map_types_compatible(value_type, found_kind->second)) {
      auto map_type = get_bpf_map_type(value_type);
      map.addError() << "Incompatible map types. Type from declaration: "
                     << get_bpf_map_type_str(found_kind->second)
                     << ". Type from value/key type: "
                     << get_bpf_map_type_str(map_type);
    }
  }
}

void TypeChecker::visit(Variable &var)
{
  if (type_map_.type(&var).IsNoneTy()) {
    var.addError() << "Could not resolve the type of this variable";
  }
}

void TypeChecker::visit(VariableAddr &var_addr)
{
  if (type_map_.type(&var_addr).IsNoneTy()) {
    var_addr.addError() << "No type available for variable "
                        << var_addr.var->ident;
  }
}

void TypeChecker::visit(ArrayAccess &arr)
{
  visit(arr.expr);
  visit(arr.indexpr);

  const SizedType &type = type_map_.type(arr.expr);

  if (type.IsPtrTy() && type.GetPointeeTy().GetSize() == 0) {
    arr.addError() << "The array index operator [] cannot be used "
                      "on a pointer to an unsized type (void *).";
  }

  if (auto *integer = arr.indexpr.as<Integer>()) {
    auto num = [&]() -> size_t {
      if (type.IsArrayTy()) {
        return type.GetNumElements();
      } else if (type.IsStringTy()) {
        return type.GetSize();
      } else {
        return 0;
      }
    }();
    if (num != 0 && static_cast<size_t>(integer->value) >= num) {
      arr.addError() << "the index " << integer->value
                     << " is out of bounds for array of size " << num;
    }
  } else {
    const auto &idx_type = type_map_.type(arr.indexpr);
    if (!idx_type.IsIntTy() ||
        (idx_type.IsSigned() && !idx_type.IsSignFlexible())) {
      arr.addError() << "The array index operator [] only "
                        "accepts non-negative integer indices. Got: "
                     << idx_type;
    }
  }
}

void TypeChecker::visit(TupleAccess &acc)
{
  visit(acc.expr);
  const SizedType &type = type_map_.type(acc.expr);

  if (!type.IsTupleTy()) {
    acc.addError() << "Can not access index '" << acc.index
                   << "' on expression of type '" << type << "'";
    return;
  }

  if (acc.index >= type.GetFields().size()) {
    acc.addError() << "Invalid tuple index: " << acc.index << ". Found "
                   << type.GetFields().size() << " elements in tuple.";
  }
}

void TypeChecker::visit(Binop &binop)
{
  visit(binop.left);
  visit(binop.right);

  const auto &lht = type_map_.type(binop.left);
  const auto &rht = type_map_.type(binop.right);
  bool is_int_binop = (lht.IsCastableMapTy() || lht.IsIntTy() ||
                       lht.IsBoolTy()) &&
                      (rht.IsCastableMapTy() || rht.IsIntTy() ||
                       rht.IsBoolTy());
  bool is_ptr_binop = lht.IsPtrTy() || rht.IsPtrTy();
  bool is_array_binop = lht.IsArrayTy() && rht.IsArrayTy();

  if (is_int_binop || is_ptr_binop) {
    // Already handled in a previous pass
  } else if (is_array_binop) {
    if (binop.op != Operator::EQ && binop.op != Operator::NE) {
      binop.addError() << "The " << opstr(binop)
                       << " operator cannot be used on arrays.";
    }

    if (lht.GetNumElements() != rht.GetNumElements()) {
      binop.addError()
          << "Only arrays of same size support comparison operators.";
    }

    if (!lht.GetElementTy().IsIntegerTy() || lht != rht) {
      binop.addError()
          << "Only arrays of same sized integer support comparison operators.";
    }
  } else if (!lht.IsCompatible(rht)) {
    auto &err = binop.addError();
    err << "Type mismatch for '" << opstr(binop) << "': comparing " << lht
        << " with " << rht;
    err.addContext(binop.left.loc()) << "left (" << lht << ")";
    err.addContext(binop.right.loc()) << "right (" << rht << ")";
  }
  // Also allow combination like reg("sp") + 8
  else if (binop.op != Operator::EQ && binop.op != Operator::NE) {
    binop.addError() << "The " << opstr(binop)
                     << " operator can not be used on expressions of types "
                     << lht << ", " << rht;
  }
}

void TypeChecker::visit(IfExpr &if_expr)
{
  visit(if_expr.cond);
  visit(if_expr.left);
  visit(if_expr.right);

  const Type &cond = type_map_.type(if_expr.cond).GetTy();

  if (cond != Type::integer && cond != Type::pointer && cond != Type::boolean) {
    if_expr.addError() << "Invalid condition: " << cond;
    return;
  }
}

void TypeChecker::visit(Jump &jump)
{
  if (jump.ident == JumpType::RETURN) {
    visit(jump.return_value);
    if (probe_) {
      if (jump.return_value.has_value()) {
        const auto &ty = type_map_.type(*jump.return_value);
        if (!ty.IsIntegerTy()) {
          jump.addError() << "Probe return values can only be integers. Found "
                          << ty;
        } else if (probe_->get_probetype() == ProbeType::lsm) {
          check_lsm_return(jump, *jump.return_value);
        }
      }
    }
  }
}

void TypeChecker::check_lsm_return(Jump &jump, const Expression &ret)
{
  constexpr int64_t max_errno = 4095;

  const Expression *value = &ret;
  while (auto *cast = value->as<Cast>()) {
    value = &cast->expr;
  }

  std::optional<int64_t> literal;
  if (auto *integer = value->as<Integer>()) {
    literal = static_cast<int64_t>(integer->value);
  } else if (auto *neg = value->as<NegativeInteger>()) {
    literal = neg->value;
  }

  const std::string &hook = probe_->attach_points.front()->func;
  switch (bpftrace_.btf_->get_lsm_hook_return(hook)) {
    case LsmHookReturn::none:
      jump.addError() << "lsm hook '" << hook
                      << "' returns void so it can't return a value";
      return;
    case LsmHookReturn::boolean:
      if (literal && *literal != 0 && *literal != 1) {
        jump.addError() << "lsm hook '" << hook << "' can only return 0 or 1";
        return;
      }
      break;
    case LsmHookReturn::errno_value:
      if (literal && (*literal > 0 || *literal < -max_errno)) {
        jump.addError() << "lsm hook '" << hook
                        << "' can only return 0 or a negative errno (min: -"
                        << max_errno << ")";
        return;
      }
      break;
  }

  if (literal && *literal == 0) {
    return;
  }

  if (bpftrace_.safe_mode_) {
    auto &err = jump.addError();
    err << "Returning a non-zero value from an lsm probe can change the "
           "outcome of the security check";
    err.addHint() << "To do this you need the --unsafe flag";
  }
}

void TypeChecker::visit(While &while_block)
{
  visit(while_block.cond);

  loop_depth_++;
  visit(while_block.block);
  loop_depth_--;
}

void TypeChecker::visit(For &f)
{
  if (f.iterable.is<Range>() && !bpftrace_.feature_->has_helper_loop()) {
    f.addError() << "Missing required kernel feature: loop";
  }

  visit(f.iterable);

  loop_depth_++;
  visit(f.block);
  loop_depth_--;

  // Currently, we do not pass BPF context to the callback so disable builtins
  // which require ctx access.
  CollectNodes<Builtin> builtins;
  builtins.visit(f.block);
  for (Builtin &builtin : builtins.nodes()) {
    if (type_map_.type(&builtin).IsCtxAccess()) {
      builtin.addError() << "'" << builtin.ident
                         << "' builtin is not allowed in a for-loop";
    }
  }
}

void TypeChecker::visit(FieldAccess &acc)
{
  visit(acc.expr);

  SizedType type = type_map_.type(acc.expr);
  while (type.IsPtrTy()) {
    type = type.GetPointeeTy();
  }

  if (type.IsStatsTy()) {
    if (acc.field != "count" && acc.field != "total" && acc.field != "avg") {
      acc.addError() << "Invalid stats_t field '" << acc.field
                     << "'. Valid fields are: count, total, avg.";
    }
    return;
  }

  if (!type.IsCTypeTy() && !type.IsTupleTy() && !type.IsRecordTy()) {
    return;
  }

  const auto &record = type.GetStruct();
  if (!record) {
    return;
  }

  if (!record->HasField(acc.field)) {
    return;
  }

  const auto &field = record->GetField(acc.field);

  if (record->is_tracepoint_args && field.offset < 8)
    acc.addError() << "BPF does not support accessing common tracepoint fields";
}

void TypeChecker::visit(MapAccess &acc)
{
  visit(acc.map);
  visit(acc.key);

  // Validate map key type
  const auto &key_type = type_map_.type(acc.key);
  if (key_type.IsPtrTy() && key_type.IsCtxAccess()) {
    // map functions only accepts a pointer to a element in the stack
    acc.key.node().addError() << "context cannot be part of a map key";
  }

  if (key_type.IsHistTy() || key_type.IsLhistTy() || key_type.IsStatsTy() ||
      key_type.IsTSeriesTy()) {
    acc.key.node().addError() << key_type << " cannot be part of a map key";
  }

  if (key_type.IsNoneTy() || key_type.IsVoidTy()) {
    acc.key.node().addError() << "Invalid map key type: " << key_type;
  }

  // For tuple keys, validate each element
  if (key_type.IsTupleTy()) {
    for (const auto &field : key_type.GetFields()) {
      if (field.type.IsPtrTy() && field.type.IsCtxAccess()) {
        acc.key.node().addError() << "context cannot be part of a map key";
      }
      if (field.type.IsHistTy() || field.type.IsLhistTy() ||
          field.type.IsStatsTy() || field.type.IsTSeriesTy()) {
        acc.key.node().addError()
            << field.type << " cannot be part of a map key";
      }
    }
  }
}

void TypeChecker::visit(Cast &cast)
{
  visit(cast.expr);
  visit(cast.typeof);

  const auto &ty = type_map_.type(&cast);
  if (ty.IsNoneTy()) {
    cast.addError() << "Incomplete cast, unknown type";
    return;
  }

  auto rhs = type_map_.type(cast.expr);

  if (rhs.IsCTypeTy()) {
    cast.addError() << "Cannot cast from C type \"" << rhs << "\"";
    return;
  } else if (rhs.IsNoneTy()) {
    cast.addError() << "Cannot cast from \"" << rhs << "\" type";
    return;
  }

  if (!check_string_size(cast, ty)) {
    return;
  }

  if (ty == rhs) {
    cast.addWarning() << "Unnecessary cast: expression is already of type "
                      << rhs;
    return;
  }

  auto logError = [&]() {
    cast.addError() << "Cannot cast from \"" << rhs << "\" to \"" << ty << "\"";
  };

  if (ty.IsStringTy() && rhs.IsStringTy()) {
    if (ty.GetSize() < rhs.GetSize()) {
      logError();
    }
    return;
  }

  if (ty.IsUsernameTy() && rhs.IsIntegerTy()) {
    return;
  }

  if (!ty.IsIntTy() && !ty.IsPtrTy() && !ty.IsBoolTy() &&
      (!ty.IsPtrTy() || ty.GetElementTy().IsIntTy() ||
       ty.GetElementTy().IsCTypeTy()) &&
      // we support casting integers to int arrays
      !(ty.IsArrayTy() && ty.GetElementTy().IsBoolTy()) &&
      !(ty.IsArrayTy() && ty.GetElementTy().IsIntTy())) {
    logError();
  }

  if (ty.IsArrayTy()) {
    if (ty.GetNumElements() == 0) {
      if (ty.GetElementTy().GetSize() == 0) {
        cast.addError() << "Could not determine size of the array";
      } else {
        if (rhs.GetSize() % ty.GetElementTy().GetSize() != 0) {
          cast.addError() << "Cannot determine array size: the element size is "
                             "incompatible with the cast integer size";
        }
      }
    }

    if (rhs.IsIntTy()) {
      if ((ty.GetElementTy().IsIntegerTy() || ty.GetElementTy().IsBoolTy())) {
        if ((ty.GetSize() <= 8) && (ty.GetSize() > rhs.GetSize())) {
          // ok
        } else if (ty.GetSize() != rhs.GetSize()) {
          logError();
        }
      }
    } else {
      if ((!rhs.IsBoolTy() && !rhs.IsStringTy()) ||
          ty.GetSize() != rhs.GetSize()) {
        logError();
      }
    }
  }

  if (ty.IsEnumTy()) {
    if (!c_definitions_.enum_defs.contains(ty.GetName())) {
      cast.addError() << "Unknown enum: " << ty.GetName();
    } else {
      if (auto *integer = cast.expr.as<Integer>()) {
        const auto &enums = c_definitions_.enum_defs.at(ty.GetName());
        if (!enums.contains(integer->value)) {
          cast.addError() << "Enum: " << ty.GetName()
                          << " doesn't contain a variant value of "
                          << integer->value;
        }
      }
    }
  }

  if (!rhs.IsPtrTy() && !rhs.IsCastableMapTy() && !rhs.IsIntTy()) {
    if (ty.IsBoolTy() && !rhs.IsStringTy()) {
      logError();
    }

    if (ty.IsIntTy() && !rhs.IsBoolTy() && !rhs.IsCtxAccess() &&
        !rhs.IsArrayTy()) {
      logError();
    }
  }

  if ((rhs.IsArrayTy() && (!ty.IsIntTy() || ty.GetSize() != rhs.GetSize()))) {
    logError();
  }
}

void TypeChecker::visit(Tuple &tuple)
{
  for (auto &elem : tuple.elems) {
    visit(elem);

    // If elem type is none that means that the tuple is not yet resolved.
    const auto &elem_type = type_map_.type(elem);
    if (elem_type.IsMultiKeyMapTy()) {
      elem.node().addError()
          << "Map type " << elem_type << " cannot exist inside a tuple.";
    }
  }
}

void TypeChecker::visit(Record &record)
{
  for (auto *named_arg : record.elems) {
    auto &elem = named_arg->expr;
    visit(elem);

    const auto &elem_type = type_map_.type(elem);
    if (elem_type.IsMultiKeyMapTy()) {
      elem.node().addError()
          << "Map type " << elem_type << " cannot exist inside a record.";
    }
  }
}

void TypeChecker::visit(ExprStatement &expr)
{
  visit(expr.expr);

  bool warn_discarded = true;
  if (auto *unop = expr.expr.as<Unop>()) {
    if (unop->op == Operator::PRE_INCREMENT ||
        unop->op == Operator::PRE_DECREMENT ||
        unop->op == Operator::POST_INCREMENT ||
        unop->op == Operator::POST_DECREMENT) {
      warn_discarded = false;
    }
  }

  const auto &expr_type = type_map_.type(expr.expr);
  if (expr_type.IsNoneTy() || expr_type.IsVoidTy()) {
    warn_discarded = false;
  }

  if (warn_discarded) {
    expr.addWarning() << "Return value discarded.";
  }
}

void TypeChecker::visit(AssignVarStatement &assignment)
{
  visit(assignment.expr);

  // Only visit the declaration if it is a `let` declaration,
  // otherwise skip as it is not a variable access.
  if (std::holds_alternative<VarDeclStatement *>(assignment.var_decl)) {
    visit(assignment.var_decl);
  }

  if (type_map_.type(assignment.var()).IsNoneTy()) {
    assignment.addError() << "Invalid expression for assignment";
  }
}

void TypeChecker::visit(VarDeclStatement &decl)
{
  visit(decl.typeof);

  if (decl.typeof) {
    const auto &ty = type_map_.type(decl.typeof);
    if (!ty.IsNoneTy()) {
      if (!IsValidVarDeclType(ty)) {
        decl.typeof->addError() << "Invalid variable declaration type: " << ty;
      } else {
        check_string_size(*decl.typeof, ty);
      }
    } else {
      // We couldn't resolve that specific type by now.
      decl.typeof->addError() << "Type cannot be resolved: still none";
    }
  }
}

void TypeChecker::visit(Probe &probe)
{
  probe_ = &probe;
  visit(probe.attach_points);
  visit(probe.block);
}

bool TypeChecker::check_string_size(Node &node, const SizedType &ty)
{
  const auto max_strlen = bpftrace_.config_->max_strlen;
  if (!ty.IsStringTy() || ty.GetSize() <= max_strlen) {
    return true;
  }
  auto &err = node.addError();
  err << "String type is too long (over " << max_strlen << " bytes): " << ty;
  err.addHint() << "Increase BPFTRACE_MAX_STRLEN.";
  return false;
}

void TypeChecker::visit(Program &program)
{
  Visitor<TypeChecker>::visit(program);

  for (const auto &[ident, decl] : map_decls_) {
    if (!used_maps_.contains(ident)) {
      decl->addWarning() << "Unused map: " << ident;
    }
  }
}

bool TypeChecker::check_arg(Call &call, size_t index, const arg_type_spec &spec)
{
  if (spec.skip_check) {
    return true;
  }
  return check_arg(call, spec.type, index, spec.literal);
}

bool TypeChecker::check_call(Call &call)
{
  auto spec = CALL_ARG_TYPE_SPEC.find(call.func);
  if (spec == CALL_ARG_TYPE_SPEC.end()) {
    return true;
  }

  auto ret = true;
  for (size_t i = 0; i < spec->second.size() && i < call.vargs.size(); ++i) {
    ret = check_arg(call, i, spec->second.at(i));
  }

  return ret;
}

// Checks an argument passed to a function is of the correct type.
//
// This function does not check that the function has the correct number of
// arguments. check_nargs() should be called first to validate this.
bool TypeChecker::check_arg(Call &call,
                            Type type,
                            size_t index,
                            bool want_literal)
{
  const auto &arg = call.vargs.at(index);
  const auto &arg_type = type_map_.type(arg);

  if (want_literal && (!arg.is_literal() || arg_type.GetTy() != type)) {
    call.addError() << call.func << "() expects a " << type << " literal ("
                    << arg_type.GetTy() << " provided)";
    if (type == Type::string) {
      // If the call requires a string literal and a positional parameter is
      // given, tell user to use str()
      auto *pos_param = arg.as<PositionalParameter>();
      if (pos_param)
        pos_param->addError() << "Use str($" << pos_param->n << ") to treat $"
                              << pos_param->n << " as a string";
    }
    return false;
  } else if (arg_type.GetTy() != type) {
    call.addError() << call.func << "() only supports " << type
                    << " arguments (" << arg_type.GetTy() << " provided)";
    return false;
  }
  return true;
}

void RunTypeChecker(ASTContext &ast,
                    BPFtrace &b,
                    CDefinitions &c_definitions,
                    TypeMetadata &types,
                    const TypeMap &type_map)
{
  TypeChecker checker(ast, b, c_definitions, types, type_map);
  checker.visit(ast.root);
}

} // namespace bpftrace::ast
