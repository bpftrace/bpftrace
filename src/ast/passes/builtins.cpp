#include <bit>
#include <optional>

#include "arch/arch.h"
#include "ast/passes/builtins.h"
#include "ast/visitor.h"
#include "bpffeature.h"
#include "bpftrace.h"
#include "collect_nodes.h"
#include "util/paths.h"

namespace bpftrace::ast {

namespace {

class Builtins : public Visitor<Builtins, std::optional<Expression>> {
public:
  Builtins(ASTContext &ast, BPFtrace &bpftrace) : ast_(ast), bpftrace_(bpftrace)
  {
  }

  using Visitor<Builtins, std::optional<Expression>>::visit;

  std::optional<Expression> visit(Expression &expr)
  {
    auto replacement = Visitor<Builtins, std::optional<Expression>>::visit(
        expr.value);
    if (replacement) {
      expr.value = replacement->value;
    }
    return std::nullopt;
  }

  std::optional<Expression> visit(Builtin &builtin)
  {
    return fold_builtin(builtin.ident, builtin.loc);
  }

  std::optional<Expression> visit(Probe &probe)
  {
    auto *old = probe_;
    probe_ = &probe;
    auto result = Visitor<Builtins, std::optional<Expression>>::visit(probe);
    probe_ = old;
    return result;
  }

private:
  std::optional<Expression> fold_builtin(const std::string &ident,
                                         const Location &loc)
  {
    if (ident == "__builtin_config") {
      return expand_config(loc);
    }
    if (ident == "__builtin_arch") {
      std::stringstream ss;
      ss << bpftrace::arch::current();
      return ast_.make_node<String>(loc, ss.str());
    }
    if (ident == "__builtin_is_big_endian") {
      return ast_.make_node<Boolean>(loc,
                                     std::endian::native == std::endian::big);
    }
    if (ident == "__builtin_safe_mode") {
      return ast_.make_node<Boolean>(loc, bpftrace_.safe_mode_);
    }

    if (ident == "__builtin_probe") {
      return ast_.make_node<String>(
          loc,
          probe_->attach_points.empty()
              ? "none"
              : probe_->attach_points.front()->name());
    }
    if (ident == "__builtin_probe_info") {
      if (!probe_ || probe_->attach_points.empty()) {
        return make_record(ast_,
                           loc,
                           { { "type", ast_.make_node<String>(loc, "none") } });
      }
      return expand_probe_info(*probe_->attach_points.front(), loc);
    }
    if (ident == "__builtin_probetype") {
      return ast_.make_node<String>(
          loc,
          probe_->attach_points.empty()
              ? "none"
              : probetypeName(
                    probetype(probe_->attach_points.front()->provider)));
    }
    if (ident == "__builtin_elf_is_exe") {
      return ast_.make_node<Boolean>(
          loc, util::is_exe(probe_->attach_points.front()->target));
    }
    if (ident == "__builtin_elf_ino") {
      return ast_.make_node<Integer>(
          loc, util::file_ino(probe_->attach_points.front()->target));
    }

    return std::nullopt;
  }

  Expression expand_probe_info(const AttachPoint &ap, const Location &loc)
  {
    std::vector<std::pair<std::string, Expression>> fields;
    auto add_str = [&](const char *key, const std::string &value) {
      fields.emplace_back(key, ast_.make_node<String>(loc, value));
    };
    auto add_int = [&](const char *key, uint64_t value) {
      fields.emplace_back(key, ast_.make_node<Integer>(loc, value));
    };

    add_str("type", ap.provider);
    switch (probetype(ap.provider)) {
      case ProbeType::tracepoint:
        add_str("category", ap.target);
        add_str("event", ap.func);
        break;
      case ProbeType::rawtracepoint:
        add_str("module", ap.target);
        add_str("event", ap.func);
        break;
      case ProbeType::kprobe:
      case ProbeType::kretprobe:
        add_str("module", ap.target);
        add_str("function", ap.func);
        add_int("offset", ap.func_offset);
        add_int("address", ap.address);
        break;
      case ProbeType::fentry:
      case ProbeType::fexit:
        add_str("module", ap.target);
        add_str("function", ap.func);
        if (ap.target == "bpf") {
          add_int("program_id", ap.bpf_prog_id);
        }
        break;
      case ProbeType::uprobe:
      case ProbeType::uretprobe:
        add_str("binary", ap.target);
        add_str("function", ap.func);
        add_str("language", ap.lang);
        add_int("offset", ap.func.empty() ? ap.address : ap.func_offset);
        break;
      case ProbeType::usdt:
        add_str("binary", ap.target);
        add_str("namespace", ap.ns);
        add_str("name", ap.func);
        break;
      case ProbeType::software:
      case ProbeType::hardware:
        add_str("event", ap.target);
        add_int("count", ap.freq);
        break;
      case ProbeType::profile:
      case ProbeType::interval:
        add_str("unit", ap.target);
        add_int("count", ap.freq);
        break;
      case ProbeType::watchpoint:
        add_int("address", ap.address);
        add_int("length", ap.len);
        add_str("mode", ap.mode);
        break;
      case ProbeType::iter:
        add_str("name", ap.func);
        add_str("pin", ap.pin);
        break;
      case ProbeType::test:
      case ProbeType::benchmark:
        add_str("name", ap.target);
        break;
      case ProbeType::special:
        if (ap.provider == "self") {
          add_str("signal", ap.func);
        }
        break;
      case ProbeType::invalid:
        break;
    }
    if (!ap.source_file.empty()) {
      add_str("file", ap.source_file);
      add_int("line", ap.line_num);
      add_int("column", ap.col_num);
    }
    return make_record(ast_, loc, std::move(fields));
  }

  std::optional<Expression> expand_config(const Location &loc)
  {
    std::vector<std::pair<std::string, Expression>> args;
    auto &cfg = bpftrace_.config_;

    auto add_bool = [&](const char *key, bool val) {
      args.emplace_back(key, ast_.make_node<Boolean>(loc, val));
    };
    auto add_int = [&](const char *key, uint64_t val) {
      args.emplace_back(key, ast_.make_node<Integer>(loc, val));
    };
    auto add_str = [&](const char *key, const std::string &val) {
      args.emplace_back(key, ast_.make_node<String>(loc, val));
    };

    add_bool("cpp_demangle", cfg->cpp_demangle);
    add_bool("lazy_symbolication", cfg->lazy_symbolication);
    add_bool("print_maps_on_exit", cfg->print_maps_on_exit);
    add_bool("use_blazesym", cfg->use_blazesym);
    add_bool("show_debug_info", cfg->show_debug_info);
    add_bool("show_modules", cfg->show_modules);

    add_int("log_size", cfg->log_size);
    add_int("max_bpf_progs", cfg->max_bpf_progs);
    add_int("max_cat_bytes", cfg->max_cat_bytes);
    add_int("max_map_keys", cfg->max_map_keys);
    add_int("max_probes", cfg->max_probes);
    add_int("max_strlen", cfg->max_strlen);
    add_int("on_stack_limit", cfg->on_stack_limit);
    add_int("perf_rb_pages", cfg->perf_rb_pages);

    add_str("str_trunc_trailer", cfg->str_trunc_trailer);

    auto unstable_str = [](ConfigUnstable u) {
      switch (u) {
        case ConfigUnstable::enable:
          return "enable";
        case ConfigUnstable::warn:
          return "warn";
        case ConfigUnstable::error:
          return "error";
      }
      return "error";
    };

    add_str("unstable_import_statement",
            unstable_str(cfg->unstable_import_statement));
    add_str("unstable_tseries", unstable_str(cfg->unstable_tseries));
    add_str("unstable_typeinfo", unstable_str(cfg->unstable_typeinfo));
    add_str("unstable_dw_ustack", unstable_str(cfg->unstable_dw_ustack));

    std::string missing_str;
    switch (cfg->missing_probes) {
      case ConfigMissingProbes::ignore:
        missing_str = "ignore";
        break;
      case ConfigMissingProbes::warn:
        missing_str = "warn";
        break;
      case ConfigMissingProbes::error:
        missing_str = "error";
        break;
    }

    add_str("missing_probes", missing_str);
    add_str("stack_mode", STACK_MODE_NAME_MAP.at(cfg->stack_mode));
    add_str("license", bpftrace::Config::get_license_str(cfg->license));
    return make_record(ast_, loc, std::move(args));
  }

  ASTContext &ast_;
  BPFtrace &bpftrace_;
  Probe *probe_ = nullptr;
};

} // namespace

Pass CreateBuiltinsPass()
{
  auto fn = [&](ASTContext &ast, BPFtrace &bpftrace) {
    Builtins builtins(ast, bpftrace);
    builtins.visit(ast.root);
  };

  return Pass::create("Builtins", fn);
};

Pass CreatePreExpansionBuiltinsPass()
{
  auto fn = [](ASTContext &ast, BPFtrace &) {
    for (auto *probe : ast.root->probes) {
      CollectNodes<Builtin> collector;
      collector.visit(*probe);
      for (const Builtin &builtin : collector.nodes()) {
        for (auto *ap : probe->attach_points) {
          ProbeType type = probetype(ap->provider);
          if (builtin.ident == "__builtin_retval") {
            if (type != ProbeType::kretprobe && type != ProbeType::uretprobe &&
                type != ProbeType::fentry && type != ProbeType::fexit) {
              builtin.addError()
                  << "The retval builtin can only be used with 'kretprobe' "
                     "and 'uretprobe' and 'fentry' probes"
                  << (type == ProbeType::tracepoint
                          ? " (try to use args.ret instead)"
                          : "");
            }
          } else if (builtin.is_argx()) {
            if (type != ProbeType::kprobe && type != ProbeType::uprobe &&
                type != ProbeType::usdt && type != ProbeType::rawtracepoint) {
              builtin.addError() << "The " << builtin.ident
                                 << " builtin can only be used with "
                                    "'kprobes', 'uprobes' and 'usdt' probes";
            }
          }
        }
      }
    }
  };

  return Pass::create("BuiltinProbeCheck", fn);
}

} // namespace bpftrace::ast
