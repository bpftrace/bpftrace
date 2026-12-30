#include <unordered_map>

#include "ast/comptime_builtins.h"
#include "ast/helpers.h"
#include "ast/signal_bt.h"
#include "attached_probe.h"
#include "bpffeature.h"
#include "log.h"
#include "probe_types.h"

namespace bpftrace::ast {

namespace {

struct EvalContext {
  ASTContext &ast;
  const Call &call;
  const std::string &arg;
  BPFfeature &feature;
  const Probe &probe;
};

using Evaluator = std::optional<Expression> (*)(const EvalContext &ctx);

std::optional<Expression> signal_num(const EvalContext &ctx)
{
  auto num = signal_name_to_num(ctx.arg);
  if (num <= 0) {
    return std::nullopt;
  }
  return ctx.ast.make_node<Integer>(ctx.call.loc, num);
}

std::optional<Expression> kfunc_exist(const EvalContext &ctx)
{
  return ctx.ast.make_node<Boolean>(ctx.call.loc,
                                    ctx.feature.has_kfunc(ctx.arg));
}

std::optional<Expression> kfunc_allowed(const EvalContext &ctx)
{
  if (ctx.probe.attach_points.empty()) {
    return std::nullopt;
  }
  ProbeType type = probetype(ctx.probe.attach_points.front()->provider);
  return ctx.ast.make_node<Boolean>(
      ctx.call.loc, ctx.feature.kfunc_allowed(ctx.arg.c_str(), progtype(type)));
}

// All of these take a single string literal.
const std::unordered_map<std::string_view, Evaluator> COMPTIME_BUILTINS = {
  { "__builtin_kfunc_allowed", kfunc_allowed },
  { "__builtin_kfunc_exist", kfunc_exist },
  { "__builtin_signal_num", signal_num },
};

} // namespace

bool is_comptime_builtin(std::string_view func)
{
  return COMPTIME_BUILTINS.contains(func);
}

bool is_comptime_call(const Call &call)
{
  return call.ns == Call::Namespace::Default &&
         (call.func == "__builtin_is_literal" ||
          is_comptime_builtin(call.func) || is_type_arg_func(call.func));
}

std::optional<Expression> eval_comptime_builtin(ASTContext &ast,
                                                const Call &call,
                                                BPFfeature &feature,
                                                const Probe *probe)
{
  auto it = COMPTIME_BUILTINS.find(call.func);
  if (it == COMPTIME_BUILTINS.end() || call.vargs.size() != 1) {
    return std::nullopt;
  }
  const auto *arg = call.vargs.at(0).as<String>();
  if (!arg) {
    return std::nullopt;
  }
  if (!probe) {
    LOG(BUG) << call.func << " used outside of a probe";
  }
  return it->second(EvalContext{ .ast = ast,
                                 .call = call,
                                 .arg = arg->value,
                                 .feature = feature,
                                 .probe = *probe });
}

} // namespace bpftrace::ast
