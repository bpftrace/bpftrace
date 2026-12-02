#pragma once

#include <string>

#include "bpftrace.h"
#include "required_resources.h"

namespace bpftrace::aot {

static constexpr std::string_view AOT_SHIM_NAME = "bpftrace-aotrt";

int generate(const RequiredResources &resources,
             const ast::CDefinitions &c_definitions,
             const std::string &out,
             void *elf,
             size_t elf_size);

int load(BPFtrace &bpftrace,
         ast::CDefinitions &c_definitions,
         const std::string &in);

} // namespace bpftrace::aot
