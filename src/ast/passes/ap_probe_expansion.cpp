#include "ast/passes/ap_probe_expansion.h"

#include <algorithm>
#include <optional>

#include "ast/passes/attachpoint_passes.h"
#include "ast/visitor.h"
#include "bpftrace.h"
#include "btf/btf.h"
#include "probe_matcher.h"
#include "util/wildcard.h"

namespace bpftrace::ast {

class ExpansionAnalyser : public Visitor<ExpansionAnalyser> {
public:
  ExpansionAnalyser(BPFtrace &bpftrace) : bpftrace_(bpftrace)
  {
  }
  ExpansionResult analyse(Program &program);

  using Visitor<ExpansionAnalyser>::visit;
  void visit(Probe &probe);
  void visit(AttachPoint &ap);
  void visit(Builtin &builtin);

private:
  ExpansionResult result_;
  Probe *probe_ = nullptr;

  BPFtrace &bpftrace_;
};

ExpansionResult ExpansionAnalyser::analyse(Program &program)
{
  visit(program);
  return std::move(result_);
}

void ExpansionAnalyser::visit(Probe &probe)
{
  probe_ = &probe;

  visit(probe.attach_points);
  visit(probe.block);
}

void ExpansionAnalyser::visit(AttachPoint &ap)
{
  ExpansionType expansion = ExpansionType::NONE;

  switch (probetype(ap.provider)) {
    case ProbeType::kprobe:
    case ProbeType::kretprobe:
      // kprobe_multi does not support the "module:function" syntax so in case
      // a module is specified, always use full expansion
      if (util::has_wildcard(ap.target)) {
        expansion = ExpansionType::FULL;
      } else if (util::has_wildcard(ap.func)) {
        if (ap.target.empty() && bpftrace_.feature_->has_kprobe_multi())
          expansion = ExpansionType::MULTI;
        else
          expansion = ExpansionType::FULL;
      }
      break;

    case ProbeType::uprobe:
    case ProbeType::uretprobe:
      // As the C++ language supports function overload, a given function name
      // (without parameters) could have multiple matches even when no
      // wildcards are used.
      if (util::has_wildcard(ap.func) || util::has_wildcard(ap.target) ||
          ap.lang == "cpp") {
        if (bpftrace_.feature_->has_uprobe_multi())
          expansion = ExpansionType::MULTI;
        else
          expansion = ExpansionType::FULL;
      }
      break;

    case ProbeType::fentry:
    case ProbeType::fexit: {
      if (ap.target == "bpf") {
        if (!ap.bpf_prog_id || util::has_wildcard(ap.func)) {
          expansion = ExpansionType::FULL;
        }
        break;
      }
      [[fallthrough]];
    }
    case ProbeType::tracepoint:
    case ProbeType::rawtracepoint:
      if (util::has_wildcard(ap.target) || util::has_wildcard(ap.func))
        expansion = ExpansionType::FULL;
      break;

    case ProbeType::usdt:
      // Always fully expand USDT probes as they may access args
      if (util::has_wildcard(ap.target) || util::has_wildcard(ap.ns) ||
          ap.ns.empty() || util::has_wildcard(ap.func) ||
          bpftrace_.pid().has_value()) {
        expansion = ExpansionType::FULL;
      }
      break;

    case ProbeType::iter:
      if (util::has_wildcard(ap.func))
        expansion = ExpansionType::FULL;

    default:
      // No expansion support for the rest of the probe types.
      break;
  }

  if (expansion != ExpansionType::NONE)
    result_.set_expansion(ap, expansion);
}

void ExpansionAnalyser::visit(Builtin &builtin)
{
  if (!probe_)
    return;

  if (builtin.ident == "__builtin_probe") {
    for (auto *ap : probe_->attach_points)
      result_.set_expansion(*ap, ExpansionType::FULL);
  } else if (builtin.ident == "__builtin_probe_info") {
    for (auto *ap : probe_->attach_points) {
      auto expansion = result_.get_expansion(*ap);
      if (expansion == ExpansionType::NONE) {
        result_.set_expansion(*ap, ExpansionType::SINGLE);
      } else if (expansion == ExpansionType::MULTI) {
        result_.set_expansion(*ap, ExpansionType::FULL);
      }
    }
  }
}

class SessionExpander : public Visitor<SessionExpander> {
public:
  explicit SessionExpander(ASTContext &ast,
                           BPFtrace &bpftrace,
                           FunctionInfo &func_info,
                           ExpansionResult &expansion_result)
      : ast_(ast),
        bpftrace_(bpftrace),
        func_info_(func_info),
        expansion_result_(expansion_result)
  {
  }

  using Visitor<SessionExpander>::visit;
  void visit(Program &prog);
  void visit(Probe &probe);

  Probe expand(Probe &entry, Probe &exit);

private:
  bool is_session_attach_point(AttachPoint &ap);

  Probe *find_matching_retprobe(Probe &probe);

  std::optional<bool> session_is_return_has_arg();

  ASTContext &ast_;
  const BPFtrace &bpftrace_;
  FunctionInfo &func_info_;
  ExpansionResult &expansion_result_;
  ProbeList probes_to_erase_;
};

bool SessionExpander::is_session_attach_point(AttachPoint &ap)
{
  auto provider = probetype(ap.provider);
  if (provider != ProbeType::kprobe && provider != ProbeType::kretprobe)
    return false;

  auto expansion = expansion_result_.get_expansion(ap);
  if (expansion == ExpansionType::MULTI)
    return true;

  return expansion == ExpansionType::NONE &&
         bpftrace_.feature_->has_kprobe_multi() && ap.target.empty() &&
         ap.func_offset == 0 && ap.address == 0 && !util::has_wildcard(ap.func);
}

// bpf_session_is_return takes no arguments before Linux 7.0 and the probe
// context after.
std::optional<bool> SessionExpander::session_is_return_has_arg()
{
  auto kernel = func_info_.kernel_info().load_btf("vmlinux");
  if (!kernel) {
    consumeError(kernel.takeError());
    return std::nullopt;
  }
  auto func = kernel->lookup<btf::Function>("bpf_session_is_return");
  if (!func) {
    consumeError(func.takeError());
    return std::nullopt;
  }
  auto proto = func->type();
  if (!proto) {
    consumeError(proto.takeError());
    return std::nullopt;
  }
  auto args = proto->argument_types();
  if (!args) {
    consumeError(args.takeError());
    return std::nullopt;
  }
  return args->size() == 1;
}

Probe *SessionExpander::find_matching_retprobe(Probe &probe)
{
  ProbeList retprobes;
  AttachPoint *ap = probe.attach_points[0];
  // Search for a probe which:
  // - has a single kretprobe attach point
  // - attaches to the same target and function as probe
  // - is multi-expanded (session expansion uses the same attach mechanism)
  // - is not already scheduled for erasure
  // - is eligible for session expansion
  std::ranges::copy_if(
      ast_.root->probes, std::back_inserter(retprobes), [&](Probe *other) {
        return other->attach_points.size() == 1 &&
               probetype(other->attach_points[0]->provider) ==
                   ProbeType::kretprobe &&
               is_session_attach_point(*other->attach_points[0]) &&
               other->attach_points[0]->target == ap->target &&
               other->attach_points[0]->func == ap->func &&
               std::ranges::find(probes_to_erase_, other) ==
                   probes_to_erase_.end();
      });

  // If there's not exactly one match, we don't know how to do session expansion
  if (retprobes.size() != 1) {
    return nullptr;
  }
  return retprobes[0];
}

void SessionExpander::visit(Probe &probe)
{
  // If the probe has a single session-eligible kprobe attach point, check if
  // there's another probe with a single session-eligible kretprobe attach
  // point with the same target. If so, perform session expansion by merging
  // the two probes together.
  if (probe.attach_points.size() == 1 &&
      probetype(probe.attach_points[0]->provider) == ProbeType::kprobe &&
      is_session_attach_point(*probe.attach_points[0])) {
    Probe *retprobe = find_matching_retprobe(probe);
    if (!retprobe)
      return;

    if (!bpftrace_.feature_->has_kprobe_session())
      return;

    auto has_arg = session_is_return_has_arg();
    if (!has_arg)
      return;

    AttachPointList attach_points = probe.attach_points;

    ExpressionList call_args;
    if (*has_arg) {
      auto *ctx_builtin = ast_.make_node<Builtin>(probe.block->loc, "ctx");
      auto *void_type = ast_.make_node<ParsedType>(probe.block->loc,
                                                   ParsedType::Kind::Identifier,
                                                   "void");
      auto *void_ptr_type = ast_.make_node<ParsedType>(probe.block->loc,
                                                       void_type);
      auto *typeof_node = ast_.make_node<Typeof>(probe.block->loc,
                                                 void_ptr_type);
      call_args.emplace_back(
          ast_.make_node<Cast>(probe.block->loc, typeof_node, ctx_builtin));
    }

    auto *expr = ast_.make_node<IfExpr>(
        probe.block->loc,
        ast_.make_node<Call>(probe.block->loc,
                             "bpf_session_is_return",
                             std::move(call_args),
                             Call::Namespace::KFunc),
        retprobe->block,
        probe.block);
    auto *stmt = ast_.make_node<ExprStatement>(probe.block->loc, expr);

    probe.block = ast_.make_node<BlockExpr>(probe.block->loc,
                                            StatementList({ stmt }),
                                            ast_.make_node<None>(
                                                probe.block->loc));

    expansion_result_.set_expansion(*probe.attach_points[0],
                                    ExpansionType::SESSION);

    probes_to_erase_.push_back(retprobe);
  }
}

void SessionExpander::visit(Program &prog)
{
  Visitor<SessionExpander>::visit(prog);
  for (auto *retprobe : probes_to_erase_) {
    std::erase(prog.probes, retprobe);
  }
}

class ProbeAndApExpander : public Visitor<ProbeAndApExpander> {
public:
  ProbeAndApExpander(ASTContext &ast,
                     BPFtrace &bpftrace,
                     FunctionInfo &func_info,
                     ExpansionResult &result)
      : ast_(ast),
        bpftrace_(bpftrace),
        func_info_(func_info),
        result_(result),
        probe_matcher_(&bpftrace,
                       func_info.kernel_info(),
                       func_info.user_info())
  {
  }

  void expand();

  using Visitor<ProbeAndApExpander>::visit;
  void visit(Program &prog);
  void visit(AttachPointList &aps);

private:
  uint64_t probe_count_ = 0;

  ASTContext &ast_;
  BPFtrace &bpftrace_;
  FunctionInfo &func_info_;
  ExpansionResult &result_;
  ProbeMatcher probe_matcher_;
};

void ProbeAndApExpander::expand()
{
  visit(*ast_.root);
}

void ProbeAndApExpander::visit(Program &prog)
{
  // Expand attachpoints first.
  Visitor<ProbeAndApExpander>::visit(prog);

  // Expand probes.
  ProbeList new_probe_list;
  for (auto *probe : prog.probes) {
    if (probe->attach_points.size() < 2) {
      new_probe_list.emplace_back(probe);
    } else {
      for (auto *ap : probe->attach_points) {
        auto *new_probe = ast_.make_node<Probe>(
            probe->loc,
            AttachPointList{ ap },
            clone(ast_, probe->block->loc, probe->block));
        new_probe_list.emplace_back(new_probe);
      }
    }
  }

  prog.probes = std::move(new_probe_list);
}

void ProbeAndApExpander::visit(AttachPointList &aps)
{
  const auto max_bpf_progs = bpftrace_.config_->max_bpf_progs;

  AttachPointList new_aps;
  for (auto *ap : aps) {
    auto probe_type = probetype(ap->provider);
    auto expansion = result_.get_expansion(*ap);
    switch (expansion) {
      case ExpansionType::FULL: {
        auto matches = probe_matcher_.get_matches_for_ap(*ap);

        probe_count_ += matches.size();
        if (probe_count_ > max_bpf_progs) {
          auto &err = ap->addError();
          err << "Your program is trying to generate more than "
              << std::to_string(probe_count_)
              << " BPF programs, which exceeds the current limit of "
              << std::to_string(max_bpf_progs);
          err.addHint() << "You can increase the limit through the "
                           "BPFTRACE_MAX_BPF_PROGS "
                           "environment variable.";
          return;
        }

        for (const auto &match : matches) {
          new_aps.push_back(ap->create_expansion_copy(ast_, match));
        }
        break;
      }

      case ExpansionType::SESSION:
      case ExpansionType::MULTI: {
        auto matches = probe_matcher_.get_matches_for_ap(*ap);
        if (util::has_wildcard(ap->target)) {
          // If we have a wildcard in the target path, we need to generate one
          // attach point per expanded target
          assert(probe_type == ProbeType::uprobe ||
                 probe_type == ProbeType::uretprobe);

          std::unordered_map<std::string, AttachPoint *> new_aps_by_target;
          for (const auto &func : matches) {
            auto *match_ap = ap->create_expansion_copy(ast_, func);
            // Reset the original (possibly wildcarded) function name
            auto expanded_func = match_ap->func;
            match_ap->func = ap->func;

            auto new_ap = new_aps_by_target.emplace(match_ap->target, match_ap);
            result_.add_expanded_func(*new_ap.first->second,
                                      match_ap->target + ":" + expanded_func);
          }
          for (auto &[_, new_ap] : new_aps_by_target)
            new_aps.push_back(std::move(new_ap));
        } else if (!matches.empty()) {
          result_.set_expanded_funcs(*ap, std::move(matches));
          new_aps.push_back(ap);
        }
        break;
      }
      case ExpansionType::SINGLE:
      case ExpansionType::NONE: {
        auto pt = probetype(ap->provider);
        bool is_kprobe = pt == ProbeType::kprobe || pt == ProbeType::kretprobe;

        if (is_kprobe) {
          // Construct a string containing "module:function."
          // Also log a warning or throw an error if the module doesn't exist,
          // before attempting to attach.
          // Note that we do not pass vmlinux, if it is specified.
          const std::string &funcname = ap->func;
          const std::string &modname = ap->target;
          if ((!modname.empty()) && modname != "vmlinux") {
            if (!func_info_.kernel_info().is_module_loaded(modname)) {
              ap->addError() << "specified module " + modname + " in probe " +
                                    ap->provider + ":" + modname + ":" +
                                    funcname + " is not loaded.";
            }
          }

          if (ap->address != 0) {
            new_aps.push_back(ap); // skip pre-filtering if probing by address
            break;
          }
        }

        // We do this pre-filtering primarily for probes where we have to look
        // up `args` or `retval` in BTF (or Dwarf for uprobes/uretprobes) as we
        // fail hard if those `args` aren't available as we can't resolve the
        // type and continue with type resolution. In order not to fail hard and
        // respsect the missing_probes config we filter out early - notice
        // kprobes/kretprobes can bypass this by utilizing `--unsafe` for
        // situations when the user wants to ignore the
        // available_filter_functions file or it doesn't exist on the system
        auto matches = probe_matcher_.get_matches_for_ap(*ap);
        if (matches.empty() && (pt != ProbeType::watchpoint)) {
          if (is_kprobe && !bpftrace_.safe_mode_) {
            new_aps.push_back(ap);
            break;
          }

          const auto missing_probes = bpftrace_.config_->missing_probes;
          std::string msg = "No matches for " +
                            probetypeName(probetype(ap->provider)) + " " +
                            (ap->target.empty() ? "" : ap->target + ":") +
                            ap->func;
          if (missing_probes == ConfigMissingProbes::warn) {
            ap->addWarning() << msg << ". Skipping.";
          } else if (missing_probes == ConfigMissingProbes::error) {
            ap->addError() << msg << ".";
          }
        } else {
          new_aps.push_back(ap);
        }
        break;
      }
    }
  }

  aps = new_aps;
}

Pass CreateProbeAndApExpansionPass()
{
  auto fn = [](ASTContext &ast, BPFtrace &bpftrace, FunctionInfo &func_info) {
    ExpansionAnalyser analyser(bpftrace);
    auto result = analyser.analyse(*ast.root);

    SessionExpander session_expander(ast, bpftrace, func_info, result);
    session_expander.visit(*ast.root);

    ProbeAndApExpander expander(ast, bpftrace, func_info, result);
    expander.expand();

    return result;
  };

  return Pass::create("ProbeAndApExpansion", fn);
}

} // namespace bpftrace::ast
