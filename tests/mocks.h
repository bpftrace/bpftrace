#pragma once

#include "ast/passes/attachpoint_passes.h"
#include "attached_probe.h"
#include "bpffeature.h"
#include "bpfmap.h"
#include "bpftrace.h"
#include "probe_matcher.h"
#include "util/proc.h"
#include "symbols/kernel.h"
#include "util/result.h"
#include "util/strings.h"
#include "symbols/user.h"
#include "gmock/gmock-function-mocker.h"

namespace bpftrace::test {

class MockKernelInfo : public symbols::KernelInfoBase<MockKernelInfo> {
public:
  symbols::ModuleSet get_modules(const std::optional<std::string> &mod_name = std::nullopt) const override;
  symbols::ModulesFuncsMap get_traceable_funcs(const std::optional<std::string> &mod_name = std::nullopt) const override;
  symbols::ModulesFuncsMap get_raw_tracepoints(const std::optional<std::string> &mod_name = std::nullopt) const override;
  symbols::ModulesFuncsMap get_tracepoints(const std::optional<std::string> &category_name = std::nullopt) const override;
  Result<btf::Types> load_btf(const std::string &mod_name) const override;
  std::vector<std::pair<__u32, std::string>> get_bpf_progs() const override;
};

class MockUserInfo : public symbols::UserInfo {
public:
 Result<symbols::BinaryFuncMap> func_symbols_for_pid(int pid) const override;
 Result<symbols::FunctionSet> func_symbols_for_path(
    const std::string &path) const override;
  Result<symbols::BinaryUSDTMap> usdt_probes_for_pid(int pid) const override;
  Result<symbols::BinaryUSDTMap> usdt_probes_for_all_pids() const override;
  Result<symbols::USDTSet> usdt_probes_for_path(
      const std::string &path) const override;
};

class MockBpfMap : public BpfMap {
public:
  MockBpfMap(bpf_map_type type = BPF_MAP_TYPE_HASH,
             std::string name = "mock_map",
             uint32_t key_size = sizeof(uint64_t),
             uint32_t value_size = sizeof(uint64_t),
             uint32_t max_entries = 10)
      : BpfMap(type, name, key_size, value_size, max_entries)
  {
  }
  MOCK_CONST_METHOD1(collect_elements, Result<MapElements>(int nvalues));
  MOCK_CONST_METHOD2(collect_histogram_data,
                     Result<HistogramMap>(const MapInfo &map_info,
                                          int nvalues));
  MOCK_CONST_METHOD2(collect_tseries_data,
                     Result<TSeriesMap>(const MapInfo &map_info, int nvalues));
};

class MockBPFtrace : public BPFtrace {
public:
  MOCK_METHOD2(
      attach_probe,
      Result<std::unique_ptr<AttachedProbe>>(::bpftrace::Probe &probe,
                                             const BpfBytecode &bytecode));

  MOCK_METHOD1(resume_tracee, int(pid_t tracee_pid));
  std::vector<::bpftrace::Probe> get_probes()
  {
    return resources.probes;
  }
  std::vector<::bpftrace::Probe> get_begin_probes()
  {
    return resources.begin_probes;
  }
  std::vector<::bpftrace::Probe> get_end_probes()
  {
    return resources.end_probes;
  }
  std::vector<::bpftrace::Probe> get_test_probes()
  {
    return resources.test_probes;
  }
  std::vector<::bpftrace::Probe> get_benchmark_probes()
  {
    return resources.benchmark_probes;
  }

  std::optional<KernelSymbol> resolve_kname(
      const std::string &name) const override
  {
    if (name == "nosuchsym") {
      return std::nullopt;
    }
    if (name == "zeroaddrsym") {
      return KernelSymbol{ .address = 0, .kernel_modules = { "vmlinux" } };
    }
    if (name == "ambiguoussym") {
      return KernelSymbol{ .address = 12345,
                           .kernel_modules = { "vmlinux", "nfsd" } };
    }
    return KernelSymbol{ .address = 12345, .kernel_modules = { "vmlinux" } };
  }

  Result<Symbol> resolve_uname(const std::string &name,
                               const std::string &path) const override
  {
    (void)path;
    Symbol sym = {};
    sym.name = name;
    if (name == "cpp_mangled(int)") {
      return make_error<util::SymbolError>("Could not resolve symbol: " + path +
                                           ":" + name);
    } else if (name[0] >= 'A' && name[0] <= 'z') {
      sym.v_addr = 12345;
      sym.size = 4;
    } else {
      auto fields = util::split_string(name, '_');
      sym.v_addr = std::stoull(fields.at(0));
      sym.size = std::stoull(fields.at(1));
    }
    return sym;
  }

  Result<uint64_t> get_buffer_pages(
      bool __attribute__((unused)) /*per_cpu*/) const override
  {
    return 64;
  }

  const std::optional<struct stat> &get_pidns_self_stat() const override
  {
    static const std::optional<struct stat> init_pid_namespace = []() {
      struct stat s {};
      s.st_ino = 0xeffffffc; // PROC_PID_INIT_INO
      return std::optional{ s };
    }();
    static const std::optional<struct stat> child_pid_namespace = []() {
      struct stat s {};
      s.st_ino = 0xf0000011; // Arbitrary user namespace
      return std::optional{ s };
    }();

    if (mock_in_init_pid_ns)
      return init_pid_namespace;
    return child_pid_namespace;
  }

  bool mock_in_init_pid_ns = true;
};

std::unique_ptr<MockBPFtrace> get_mock_bpftrace();
std::unique_ptr<MockBPFtrace> get_strict_mock_bpftrace();

// Helpers to get FunctionInfo for tests.
//
// Returns a reference to a static instance that can be used with PassManager.
ast::FunctionInfo& get_mock_function_info();

// Returns a FunctionInfo with mock kernel info but real user function info.
// This is useful for tests that need to read actual binaries (e.g., DWARF tests).
std::unique_ptr<ast::FunctionInfo> get_real_user_info();

// Helper to create a real BPFtrace for tests.
//
// In general, this should be avoided and instead more precise mocks or
// individual state objects used instead. As we remove functionality from the
// mega-BPFtrace object, this should be deleted in its entirely. At a minimum,
// tests should be able to use `MockBPFtrace` instead of the actual structure.
[[deprecated("will be removed in the future")]]
std::unique_ptr<BPFtrace> create_bpftrace();

static auto bpf_nofeature = BPFnofeature();
static auto btf_obj = BTF(nullptr);

class MockBPFfeature : public BPFfeature {
public:
  MockBPFfeature(bool has_features = true)
      : BPFfeature(bpf_nofeature, btf_obj), has_features_(has_features)
  {
    has_d_path_ = std::make_optional<bool>(has_features);
    has_kprobe_multi_ = std::make_optional<bool>(has_features);
    has_kprobe_session_ = std::make_optional<bool>(has_features);
    has_uprobe_multi_ = std::make_optional<bool>(has_features);
    has_bpf_lsm_ = std::make_optional<bool>(has_features);
    has_ktime_get_tai_ns_ = std::make_optional<bool>(has_features);
    has_get_func_ip_ = std::make_optional<bool>(has_features);
    has_loop_ = std::make_optional<bool>(has_features);
  };

  bool has_kfunc(std::string kfunc) override
  {
    return has_features_ && BPFfeature::has_kfunc(std::move(kfunc));
  }

  bool helper_allowed([[maybe_unused]] bpf_func_id func_id,
                      [[maybe_unused]] bpf_prog_type prog_type) override
  {
    return true;
  }

private:
  bool has_features_;
};

class MockChildProc : public util::ChildProc {
public:
  MockChildProc([[maybe_unused]] std::string cmd) : pid_(1337) {};
  ~MockChildProc() override = default;

  Result<> terminate([[maybe_unused]] bool force = false) override
  {
    return OK();
  };
  bool is_alive() override
  {
    return true;
  };
  pid_t pid() override
  {
    return pid_;
  }
  Result<int> pidfd() override
  {
    return make_error<SystemError>("MockChildProc does not support pidfd");
  }
  Result<> resume() override
  {
    return OK();
  };
  Result<> run([[maybe_unused]] bool pause = false) override
  {
    return OK();
  };
  Result<bool> wait([[maybe_unused]] std::optional<int> timeout_ms = std::nullopt) override
  {
    return false;
  }

private:
  pid_t pid_ = 0;
};

class MockProcMon : public util::Proc {
public:
  MockProcMon(pid_t pid) : pid_(pid) {}
  ~MockProcMon() override = default;

  bool is_alive() override
  {
    return pid_ > 0;
  }
  pid_t pid() override
  {
    return pid_;
  }
  Result<int> pidfd() override
  {
    return make_error<SystemError>("MockProcMon does not support pidfd");
  }

private:
  pid_t pid_ = 0;
};

} // namespace bpftrace::test
