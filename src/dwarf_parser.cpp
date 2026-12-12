#include "dwarf_parser.h"

namespace bpftrace {

char DwarfParseError::ID;

void DwarfParseError::log(llvm::raw_ostream &OS) const
{
  OS << "DWARF error: " << msg_;
}

} // namespace bpftrace

#ifdef HAVE_LIBDW

#include "bpftrace.h"
#include "log.h"
#include "util/paths.h"

#include <dwarf.h>
#include <elfutils/libdw.h>
#include <elfutils/libdwelf.h>

#include <elf.h>

#include <cstring>
#include <fstream>

#include "llvm/ADT/StringExtras.h"

#include <algorithm>
#include <map>
#include <set>
#include <tuple>

namespace bpftrace {

static int kernel_module_section_address(Dwfl_Module *mod,
                                         void **userdata,
                                         const char *modname,
                                         Dwarf_Addr base,
                                         const char *secname,
                                         Elf32_Word shndx,
                                         const GElf_Shdr *shdr,
                                         Dwarf_Addr *addr);

Dwarf::Dwarf(BPFtrace *bpftrace,
             std::string file_path,
             std::string debuginfo_path,
             bool is_kernel)
    : bpftrace_(bpftrace),
      file_path_(std::move(file_path)),
      debuginfo_path_(std::move(debuginfo_path)),
      is_kernel_(is_kernel)
{
  debuginfo_path_cstr_ = debuginfo_path_.c_str();
  if (is_kernel_) {
    callbacks.find_elf = dwfl_linux_kernel_find_elf;
    callbacks.find_debuginfo = dwfl_standard_find_debuginfo;
    // Wrapper callback preventing libdw from mistakenly failing due to a
    // missing __versions section in /sys/module/<name>/sections at runtime.
    callbacks.section_address = kernel_module_section_address;
  } else {
    callbacks.find_debuginfo = dwfl_standard_find_debuginfo;
    callbacks.section_address = dwfl_offline_section_address;
  }
  callbacks.debuginfo_path = const_cast<char **>(&debuginfo_path_cstr_);
  dwfl = dwfl_begin(&callbacks);
}

static bool debug_alt_link_missing(::Dwarf *dwarf)
{
  const char *alt_name = nullptr;
  const void *build_id = nullptr;
  return dwelf_dwarf_gnu_debugaltlink(dwarf, &alt_name, &build_id) > 0 &&
         dwarf_getalt(dwarf) == nullptr;
}

std::unique_ptr<Dwarf> Dwarf::GetFromBinary(BPFtrace *bpftrace,
                                            const std::string &file_path,
                                            const std::string &debuginfo_path)
{
  std::unique_ptr<Dwarf> dwarf(
      new Dwarf(bpftrace, file_path, debuginfo_path, false));
  if (!dwarf->dwfl ||
      !dwfl_report_offline(
          dwarf->dwfl, file_path.c_str(), file_path.c_str(), -1) ||
      dwfl_report_end(dwarf->dwfl, nullptr, nullptr) != 0) {
    return nullptr;
  }

  Dwarf_Addr bias;
  Dwarf_Die *cudie = dwfl_nextcu(dwarf->dwfl, nullptr, &bias);
  if (cudie == nullptr)
    return nullptr;

  // If the compilation units reference a separate partial type unit via
  // debugaltlink, perform an early check to ensure that the corresponding
  // shared file exists. This prevents unexpected nullptrs caused by missing
  // data from crashing the runtime.
  Dwfl_Module *mod = dwfl_cumodule(cudie);
  ::Dwarf *dw = dwfl_module_getdwarf(mod, &bias);
  if (dw && debug_alt_link_missing(dw)) {
    return nullptr;
  }

  return dwarf;
}

static int kernel_module_section_address(Dwfl_Module *mod,
                                         void **userdata,
                                         const char *modname,
                                         Dwarf_Addr base,
                                         const char *secname,
                                         Elf32_Word shndx,
                                         const GElf_Shdr *shdr,
                                         Dwarf_Addr *addr)
{
  const std::string_view section(secname);

  // Older libdwfl versions fail for module sections intentionally absent from
  // /sys/module/<name>/sections. See elfutils Bugzilla 34030, fixed upstream:
  // https://sourceware.org/bugzilla/show_bug.cgi?id=34030
  // A zero-sized section has no runtime contents or address to resolve.
  if ((shdr != nullptr && shdr->sh_size == 0) ||
      section.starts_with("__version") || section == ".data..percpu") {
    *addr = static_cast<Dwarf_Addr>(-1L);
    return DWARF_CB_OK;
  }

  return dwfl_linux_kernel_module_section_address(
      mod, userdata, modname, base, secname, shndx, shdr, addr);
}

std::optional<std::string> parse_build_id_notes(std::istream &notes)
{
  const std::string data((std::istreambuf_iterator<char>(notes)),
                         std::istreambuf_iterator<char>());
  // ELF notes: (name_size, desc_size, type) header, then 4-byte aligned
  // name and descriptor payloads.
  size_t off = 0;
  while (off + 12 <= data.size()) {
    uint32_t name_size = 0, desc_size = 0, type = 0;
    std::memcpy(&name_size, data.data() + off, 4);
    std::memcpy(&desc_size, data.data() + off + 4, 4);
    std::memcpy(&type, data.data() + off + 8, 4);
    off += 12;

    const size_t name_off = off;
    off += (size_t{ name_size } + 3) & ~size_t{ 3 };
    const size_t desc_off = off;
    off += (size_t{ desc_size } + 3) & ~size_t{ 3 };
    if (off > data.size()) {
      break;
    }

    if (type == NT_GNU_BUILD_ID && name_size >= 4 &&
        std::memcmp(data.data() + name_off, "GNU\0", 4) == 0 && desc_size > 0) {
      return llvm::toHex(llvm::ArrayRef<uint8_t>(
                             reinterpret_cast<const uint8_t *>(data.data()) +
                                 desc_off,
                             desc_size),
                         true);
    }
  }
  return std::nullopt;
}

static std::optional<std::string> running_kernel_build_id()
{
  std::ifstream notes("/sys/kernel/notes", std::ios::binary);
  if (!notes) {
    return std::nullopt;
  }
  return parse_build_id_notes(notes);
}

static int find_kernel_module_cb(Dwfl_Module *mod,
                                 void **userdata __attribute__((unused)),
                                 const char *name,
                                 Dwarf_Addr base __attribute__((unused)),
                                 void *arg)
{
  if (name && std::strcmp(name, "kernel") == 0) {
    *static_cast<Dwfl_Module **>(arg) = mod;
    return DWARF_CB_ABORT;
  }
  return DWARF_CB_OK;
}

static Dwfl_Module *find_kernel_module(Dwfl *dwfl)
{
  Dwfl_Module *kernel = nullptr;
  dwfl_getmodules(dwfl, find_kernel_module_cb, &kernel, 0);
  return kernel;
}

// libdwfl locates the kernel image itself; the debuginfo search path only
// affects separate debug files. A stale /usr/lib/debug image therefore wins
// over an explicitly requested one, and source lines then resolve to addresses
// that belong to a different build.
static bool kernel_image_is_running_kernel(Dwfl_Module *mod)
{
  auto running = running_kernel_build_id();
  if (!running) {
    return true;
  }

  Dwarf_Addr bias = 0;
  if (!mod || !dwfl_module_getelf(mod, &bias)) {
    return true;
  }

  const unsigned char *bits = nullptr;
  GElf_Addr vaddr = 0;
  const int len = dwfl_module_build_id(mod, &bits, &vaddr);
  if (len <= 0 || !bits) {
    return true;
  }

  const std::string image = llvm::toHex(
      llvm::ArrayRef<uint8_t>(bits, static_cast<size_t>(len)), true);
  if (image == *running) {
    return true;
  }

  const char *path = nullptr;
  dwfl_module_info(
      mod, nullptr, nullptr, nullptr, nullptr, nullptr, &path, nullptr);
  LOG(WARNING) << "Kernel image " << (path ? path : "<unknown>")
               << " is not the running kernel: image build ID " << image
               << ", running kernel " << *running
               << ". Use a vmlinux matching the running kernel or remove the "
                  "stale image from the debuginfo search path.";
  return false;
}

std::unique_ptr<Dwarf> Dwarf::GetFromKernel(BPFtrace *bpftrace,
                                            const std::string &debuginfo_path)
{
  std::unique_ptr<Dwarf> dwarf(new Dwarf(bpftrace, "", debuginfo_path, true));
  if (!dwarf->dwfl || dwfl_linux_kernel_report_kernel(dwarf->dwfl) != 0 ||
      dwfl_linux_kernel_report_modules(dwarf->dwfl) != 0 ||
      dwfl_report_end(dwarf->dwfl, nullptr, nullptr) != 0) {
    return nullptr;
  }

  Dwfl_Module *kernel_module = find_kernel_module(dwarf->dwfl);
  if (kernel_module && !kernel_image_is_running_kernel(kernel_module)) {
    return nullptr;
  }

  Dwarf_Addr bias;
  if (dwfl_nextcu(dwarf->dwfl, nullptr, &bias) == nullptr)
    return nullptr;

  return dwarf;
}

Dwarf::~Dwarf()
{
  if (dwfl)
    dwfl_end(dwfl);
}

bool Dwarf::next_cu_info(CuInfo *cu_info) const
{
  cu_info->cudie = dwfl_nextcu(dwfl, cu_info->cudie, &cu_info->mod_bias);
  if (cu_info->cudie == nullptr)
    return false;

  cu_info->split_cudie = std::nullopt;

  // Try to find split debug info for skeleton CU's .
  uint8_t unit_type = 0;
  Dwarf_Die subdie = {};
  if (dwarf_cu_info(cu_info->cudie->cu,
                    nullptr,
                    &unit_type,
                    nullptr,
                    &subdie,
                    nullptr,
                    nullptr,
                    nullptr) == 0 &&
      unit_type == DW_UT_skeleton) {
    // libdw sets subdie to zero, if split CU is not found.
    const Dwarf_Die zero = {};
    if (std::memcmp(&subdie, &zero, sizeof(Dwarf_Die)) != 0) {
      cu_info->split_cudie = subdie;
    } else {
      const char *dwo_name = nullptr;
      Dwarf_Attribute attr;
      if (dwarf_attr(cu_info->cudie, DW_AT_dwo_name, &attr) ||
          dwarf_attr(cu_info->cudie, DW_AT_GNU_dwo_name, &attr)) {
        dwo_name = dwarf_formstring(&attr);
      }
      const std::string binary =
          std::filesystem::path(file_path_).stem().string();
      // Fall back to binary.dwo, if the attribute is missing
      const std::string dwo =
          dwo_name ? std::filesystem::path(dwo_name).filename().string()
                   : binary + ".dwo";
      // Emit a warning instead of an error, since skeleton CU's do contain
      // minimal debug info (e.g. lines, address ranges).
      LOG(WARNING) << "Unable to find split debug file '" << dwo << "' or '"
                   << binary << ".dwp' for '" << file_path_
                   << "', debugging information may be incomplete!";
    }
  }

  return true;
}

static std::string get_die_name(Dwarf_Die *die)
{
  // If the DWARF section containing the DIE name string is malformed or
  // missing, dwarf_diename() will return nullptr, so we wrap it to prevent
  // undefined behaviour.
  const char *name = dwarf_diename(die);
  return name ?: "";
}

static bool die_name_matches(Dwarf_Die *die, const std::string &name)
{
  if (dwarf_hasattr_integrate(die, DW_AT_name) && get_die_name(die) == name) {
    return true;
  }

  Dwarf_Attribute attr;
  if (!dwarf_attr_integrate(die, DW_AT_linkage_name, &attr)) {
    return false;
  }

  const char *linkage_name = dwarf_formstring(&attr);
  return linkage_name && name == linkage_name;
}

static std::string cu_kernel_module_name(Dwarf_Die *cudie);

struct FunctionMatches {
  std::string name;
  std::optional<Dwarf_Die> die;
  std::set<std::string> files;
  bool require_code_range = false;
  bool collect_files = false;
};

static int collect_function_matches_cb(Dwarf_Die *func_die, void *arg)
{
  auto *matches = static_cast<struct FunctionMatches *>(arg);
  if (!die_name_matches(func_die, matches->name) ||
      (matches->require_code_range &&
       !dwarf_hasattr_integrate(func_die, DW_AT_low_pc) &&
       !dwarf_hasattr_integrate(func_die, DW_AT_ranges))) {
    return DWARF_CB_OK;
  }

  if (!matches->die) {
    matches->die = *func_die;
  }

  if (!matches->collect_files) {
    return DWARF_CB_ABORT;
  }

  if (const char *decl_file = dwarf_decl_file(func_die)) {
    matches->files.emplace(decl_file);
  }
  return matches->files.size() > 1 ? DWARF_CB_ABORT : DWARF_CB_OK;
}

std::optional<Dwarf_Die> Dwarf::get_func_die(
    const std::string &function,
    const std::string &kernel_module) const
{
  auto matched = find_function_die(function, kernel_module, false, false);
  if (!matched) {
    return std::nullopt;
  }
  return matched->die;
}

std::optional<Dwarf::FunctionDie> Dwarf::find_function_die(
    const std::string &function,
    const std::string &kernel_module,
    bool require_code_range,
    bool collect_files) const
{
  FunctionMatches matches = { .name = function,
                              .die = std::nullopt,
                              .files = {},
                              .require_code_range = require_code_range,
                              .collect_files = collect_files };
  CuInfo cu_info = {};
  CuInfo matched_cu = {};
  bool matched = false;
  while (next_cu_info(&cu_info)) {
    if (!kernel_module.empty() &&
        cu_kernel_module_name(cu_info.cu_die()) != kernel_module) {
      continue;
    }

    dwarf_getfuncs(cu_info.cu_die(), collect_function_matches_cb, &matches, 0);
    if (!matched && matches.die) {
      matched_cu = cu_info;
      matched = true;
    }
    if (matched && (!collect_files || matches.files.size() > 1)) {
      break;
    }
  }

  if (!matches.die) {
    return std::nullopt;
  }
  return FunctionDie{ .die = *matches.die,
                      .cu_info = matched_cu,
                      .files = std::move(matches.files) };
}

static Dwarf_Die type_of(Dwarf_Die &die)
{
  Dwarf_Attribute attr;
  Dwarf_Die type_die;
  dwarf_formref_die(dwarf_attr_integrate(&die, DW_AT_type, &attr), &type_die);
  return type_die;
}

std::vector<Dwarf_Die> Dwarf::function_param_dies(
    const std::string &function) const
{
  auto func_die = get_func_die(function);
  if (!func_die)
    return {};

  return get_all_children_with_tag(&func_die.value(), DW_TAG_formal_parameter);
}

std::string Dwarf::get_type_name(Dwarf_Die &type_die) const
{
  auto tag = dwarf_tag(&type_die);
  switch (tag) {
    case DW_TAG_base_type:
    case DW_TAG_typedef:
      return get_die_name(&type_die);
    case DW_TAG_pointer_type: {
      if (dwarf_hasattr(&type_die, DW_AT_type)) {
        Dwarf_Die inner_type = type_of(type_die);
        return get_type_name(inner_type) + "*";
      }
      return "void*";
    }
    case DW_TAG_structure_type:
    case DW_TAG_union_type:
    case DW_TAG_enumeration_type: {
      std::string prefix;
      if (tag == DW_TAG_structure_type)
        prefix = STRUCT_PREFIX;
      else if (tag == DW_TAG_union_type)
        prefix = UNION_PREFIX;
      else
        prefix = ENUM_PREFIX;

      if (dwarf_hasattr(&type_die, DW_AT_name))
        return prefix + get_die_name(&type_die);
      else
        return prefix + "<anonymous>";
    }
    case DW_TAG_const_type: {
      Dwarf_Die inner_type = type_of(type_die);
      if (dwarf_tag(&inner_type) == DW_TAG_pointer_type)
        return get_type_name(inner_type) + " const";
      else
        return "const " + get_type_name(inner_type);
    }
    default:
      return "<unknown type>";
  }
}

Dwarf_Word Dwarf::get_type_encoding(Dwarf_Die &type_die) const
{
  Dwarf_Attribute encoding_attr;
  Dwarf_Word encoding;
  dwarf_formudata(
      dwarf_attr_integrate(&type_die, DW_AT_encoding, &encoding_attr),
      &encoding);
  return encoding;
}

SizedType Dwarf::get_stype(Dwarf_Die &type_die, bool resolve_structs) const
{
  Dwarf_Die type;
  dwarf_peel_type(&type_die, &type);

  auto tag = dwarf_tag(&type);
  auto bit_size = dwarf_hasattr(&type, DW_AT_bit_size)
                      ? dwarf_bitsize(&type)
                      : dwarf_bytesize(&type) * 8;
  switch (tag) {
    case DW_TAG_base_type: {
      Dwarf_Word encoding = get_type_encoding(type);
      switch (encoding) {
        case DW_ATE_boolean:
        case DW_ATE_unsigned:
        case DW_ATE_unsigned_char:
          return CreateUInt(bit_size);
        case DW_ATE_signed:
        case DW_ATE_signed_char:
          return CreateInt(bit_size);
        default:
          return CreateNone();
      }
    }
    case DW_TAG_enumeration_type:
      return CreateUInt(bit_size);
    case DW_TAG_pointer_type: {
      if (dwarf_hasattr(&type, DW_AT_type)) {
        Dwarf_Die inner_type = type_of(type);
        return CreatePointer(get_stype(inner_type, false));
      }
      // void *
      return CreatePointer(CreateNone());
    }
    case DW_TAG_structure_type:
    case DW_TAG_union_type: {
      std::string name = get_die_name(&type_die);
      name = std::string(tag == DW_TAG_structure_type ? STRUCT_PREFIX
                                                      : UNION_PREFIX) +
             name;
      auto result = CreateCStruct(
          name, bpftrace_->structs.LookupOrAdd(name, bit_size / 8));
      if (resolve_structs)
        resolve_fields(result);
      return result;
    }
    case DW_TAG_array_type: {
      Dwarf_Die inner_type_die = type_of(type_die);
      Dwarf_Word inner_enc = get_type_encoding(inner_type_die);
      SizedType inner_type = get_stype(inner_type_die);
      SizedType result;
      for (auto &d :
           get_all_children_with_tag(&type_die, DW_TAG_subrange_type)) {
        ssize_t size = get_array_size(d);
        if (dwarf_tag(&inner_type_die) == DW_TAG_base_type &&
            (inner_enc == DW_ATE_signed_char ||
             inner_enc == DW_ATE_unsigned_char)) {
          // See src/btf.cpp for why this is converted to a string
          result = CreateString(size);
        } else {
          result = CreateArray(size, inner_type);
        }
        inner_type = result;
      }
      return result;
    }
    default:
      return CreateNone();
  }
}

SizedType Dwarf::get_stype(const std::string &type_name) const
{
  std::string name = type_name;
  if (name.starts_with(STRUCT_PREFIX))
    name = name.substr(STRUCT_PREFIX.length());

  auto type_die = find_type(name);
  if (!type_die)
    return CreateNone();

  return get_stype(type_die.value());
}

std::optional<Bitfield> Dwarf::resolve_bitfield(Dwarf_Die &field_die) const
{
  ssize_t bitfield_width = get_bitfield_size(field_die);
  if (bitfield_width == 0)
    return std::nullopt;

  ssize_t bit_offset = get_field_bit_offset(field_die);
  if (dwarf_hasattr(&field_die, DW_AT_data_bit_offset)) {
    // DWARF >= 4
    // DW_AT_data_bit_offset is the offset in bits from the beginning of the
    // containing entity to the beginning of field. In this case, the byte
    // offset of the field is determined by (bit_offset / 8) so the bit offset
    // within the byte is given by (bit_offset % 8).
    return Bitfield(bit_offset % 8, bitfield_width);
  } else {
    // DWARF < 4 (some implementations of DWARF 4 use this, too)
    // Bit offset is given by DW_AT_bit_offset which is the offset in bits of
    // the high order bit of the container type to the high order bit of the
    // storage unit actually containing the bitfield. This representation was
    // designed for big-endian systems, so we must use the same approach to
    // determine the actual bit offset:
    // (size of the container field - DW_AT_bit_offset - bitfield size)
    auto field_size = dwarf_bytesize(&field_die) * 8;
    return Bitfield(field_size - bit_offset - bitfield_width, bitfield_width);
  }
}

void Dwarf::resolve_fields(const SizedType &type) const
{
  if (!type.IsCTypeTy())
    return;

  auto str = bpftrace_->structs.Lookup(type.GetName()).lock();
  if (str->HasFields())
    return;

  auto type_die = find_type(std::string(type.GetBaseName()));
  if (!type_die)
    return;

  resolve_fields(*type_die, *str, 0);
}

void Dwarf::resolve_fields(Dwarf_Die &type_die,
                           Struct &str,
                           ssize_t start_offset) const
{
  for (auto &field_die : get_all_children_with_tag(&type_die, DW_TAG_member)) {
    Dwarf_Die field_type = type_of(field_die);
    auto name = get_die_name(&field_die);
    auto offset = start_offset + get_field_byte_offset(field_die);

    Dwarf_Die underlying;
    if (name.empty() && dwarf_peel_type(&field_type, &underlying) == 0) {
      auto tag = dwarf_tag(&underlying);
      if (tag == DW_TAG_structure_type || tag == DW_TAG_union_type) {
        resolve_fields(underlying, str, offset);
        continue;
      }
    }

    str.AddField(
        name, get_stype(field_type), offset, resolve_bitfield(field_die));
  }
}

std::vector<std::string> Dwarf::get_function_params(
    const std::string &function) const
{
  std::vector<std::string> result;
  for (auto &param_die : function_param_dies(function)) {
    Dwarf_Die type_die = type_of(param_die);
    const std::string type_name = get_type_name(type_die);
    if (dwarf_hasattr_integrate(&param_die, DW_AT_name))
      result.push_back(type_name + " " + get_die_name(&param_die));
    else
      result.push_back(type_name);
  }
  return result;
}

std::shared_ptr<Struct> Dwarf::resolve_args(const std::string &function)
{
  auto result = std::make_shared<Struct>(0, false);
  int i = 0;
  for (auto &param_die : function_param_dies(function)) {
    Dwarf_Die type_die = type_of(param_die);
    SizedType arg_type = get_stype(type_die);
    arg_type.is_funcarg = true;
    arg_type.funcarg_idx = i++;
    const std::string name = dwarf_hasattr_integrate(&param_die, DW_AT_name)
                                 ? get_die_name(&param_die)
                                 : "";
    result->AddField(name, arg_type, result->size);
    result->size += arg_type.GetSize();
  }
  return result;
}

std::optional<Dwarf_Die> Dwarf::find_type(const std::string &name) const
{
  CuInfo cu_info = {};
  while (next_cu_info(&cu_info)) {
    if (auto type_die = get_child_with_tagname(cu_info.cu_die(),
                                               DW_TAG_structure_type,
                                               name))
      return type_die;
  }
  return std::nullopt;
}

std::optional<Dwarf_Die> Dwarf::get_child_with_tagname(Dwarf_Die *die,
                                                       int tag,
                                                       const std::string &name)
{
  Dwarf_Die child_die;
  Dwarf_Die *child_iter = &child_die;
  if (dwarf_child(die, &child_die) != 0)
    return std::nullopt;

  do {
    if (dwarf_tag(&child_die) == tag && dwarf_hasattr(&child_die, DW_AT_name) &&
        get_die_name(&child_die) == name)
      return child_die;
  } while (dwarf_siblingof(child_iter, &child_die) == 0);

  return std::nullopt;
}

std::vector<Dwarf_Die> Dwarf::get_all_children_with_tag(Dwarf_Die *die, int tag)
{
  Dwarf_Die child_die;
  Dwarf_Die *child_iter = &child_die;
  if (dwarf_child(die, &child_die) != 0)
    return {};

  std::vector<Dwarf_Die> children;
  do {
    if (dwarf_tag(&child_die) == tag)
      children.push_back(child_die);
  } while (dwarf_siblingof(child_iter, &child_die) == 0);

  return children;
}

ssize_t Dwarf::get_array_size(Dwarf_Die &subrange_die)
{
  Dwarf_Attribute size_attr;
  Dwarf_Word size;
  if (dwarf_hasattr(&subrange_die, DW_AT_upper_bound)) {
    dwarf_formudata(
        dwarf_attr_integrate(&subrange_die, DW_AT_upper_bound, &size_attr),
        &size);
    return static_cast<ssize_t>(size) + 1;
  }
  if (dwarf_hasattr(&subrange_die, DW_AT_count)) {
    dwarf_formudata(
        dwarf_attr_integrate(&subrange_die, DW_AT_count, &size_attr), &size);
    return static_cast<ssize_t>(size);
  }
  return 0;
}

ssize_t Dwarf::get_field_byte_offset(Dwarf_Die &field_die)
{
  if (dwarf_hasattr(&field_die, DW_AT_data_member_location)) {
    Dwarf_Attribute attr;
    Dwarf_Word value;
    if (dwarf_formudata(
            dwarf_attr_integrate(&field_die, DW_AT_data_member_location, &attr),
            &value) >= 0)
      return static_cast<ssize_t>(value);
  }
  return get_field_bit_offset(field_die) / 8;
}

ssize_t Dwarf::get_field_bit_offset(Dwarf_Die &field_die)
{
  Dwarf_Attribute attr;
  Dwarf_Word value;
  if (dwarf_hasattr(&field_die, DW_AT_data_bit_offset)) { // DWARF >= 4
    if (dwarf_formudata(
            dwarf_attr_integrate(&field_die, DW_AT_data_bit_offset, &attr),
            &value) >= 0)
      return static_cast<ssize_t>(value);
  }
  if (dwarf_hasattr(&field_die, DW_AT_bit_offset)) { // DWARF < 4
    if (dwarf_formudata(
            dwarf_attr_integrate(&field_die, DW_AT_bit_offset, &attr),
            &value) >= 0)
      return static_cast<ssize_t>(value);
  }

  return 0;
}

ssize_t Dwarf::get_bitfield_size(Dwarf_Die &field_die)
{
  Dwarf_Attribute attr;
  Dwarf_Word value;
  if (dwarf_hasattr(&field_die, DW_AT_bit_size)) {
    if (dwarf_formudata(dwarf_attr_integrate(&field_die, DW_AT_bit_size, &attr),
                        &value) >= 0)
      return static_cast<ssize_t>(value);
  }
  return 0;
}

static std::filesystem::path get_cu_comp_dir(Dwarf_Die *cudie)
{
  Dwarf_Attribute attr;
  if (!dwarf_attr(cudie, DW_AT_comp_dir, &attr))
    return {};

  const char *dir = dwarf_formstring(&attr);
  return dir ? std::filesystem::path(dir) : std::filesystem::path();
}

std::vector<std::filesystem::path> Dwarf::get_cu_src_paths(Dwarf_Die *cudie)
{
  std::vector<std::filesystem::path> result;
  Dwarf_Files *files;
  size_t nfiles;
  if (dwarf_getsrcfiles(cudie, &files, &nfiles) == 0 && nfiles > 0) {
    for (size_t i = 0; i < nfiles; i++) {
      // The returned source file path may either be absolute or relative.
      // According to the DWARF standard, source file paths should be locatable
      // by combining DW_AT_comp_dir with the CU's file name. However,
      // DW_AT_comp_dir may be missing or empty, therefore callers should not
      // assume the path is always absolute.
      // https://wiki.dwarfstd.org/Best_Practices.md
      const char *src = dwarf_filesrc(files, i, nullptr, nullptr);
      if (src) {
        result.emplace_back(src);
      }
    }
  }

  return result;
}

static std::string cu_kernel_module_name(Dwarf_Die *cudie)
{
  Dwfl_Module *mod = dwfl_cumodule(cudie);
  if (!mod)
    return "";

  const char *name = dwfl_module_info(
      mod, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr, nullptr);
  if (!name)
    return "";

  if (std::strcmp(name, "kernel") == 0)
    return "vmlinux";

  return name;
}

Result<Dwarf::CuInfo> Dwarf::get_cu_by_src(
    const std::string &source_file,
    const std::string &kernel_module) const
{
  std::optional<CuInfo> own;
  std::optional<CuInfo> listed;
  std::optional<std::filesystem::path> first_source_path;
  Dwfl_Module *first_module = nullptr;
  std::string first_module_name;

  std::filesystem::path normalized_source =
      std::filesystem::path(source_file).lexically_normal();

  CuInfo cu_info = {};
  while (next_cu_info(&cu_info)) {
    if (!kernel_module.empty() &&
        cu_kernel_module_name(cu_info.cudie) != kernel_module) {
      continue;
    }

    std::filesystem::path comp_dir = get_cu_comp_dir(cu_info.cu_die());
    std::filesystem::path cu_name = comp_dir /
                                    std::filesystem::path(
                                        get_die_name(cu_info.cu_die()));
    bool is_own = util::path_ends_with(cu_name.lexically_normal(),
                                       normalized_source);
    auto src_paths = get_cu_src_paths(cu_info.cu_die());

    for (auto &src_path : src_paths) {
      auto normalized_src_path = (comp_dir / src_path).lexically_normal();
      if (util::path_ends_with(normalized_src_path, normalized_source)) {
        auto &candidate = is_own ? own : listed;
        auto *current_module = is_kernel_ ? dwfl_cumodule(cu_info.cudie)
                                          : nullptr;
        auto current_module_name = is_kernel_
                                       ? cu_kernel_module_name(cu_info.cudie)
                                       : "";
        if (!first_source_path) {
          first_source_path = normalized_src_path;
          first_module = current_module;
          first_module_name = current_module_name;
        } else if (normalized_src_path != *first_source_path ||
                   (is_kernel_ && kernel_module.empty() &&
                    (current_module != first_module ||
                     current_module_name != first_module_name))) {
          std::string msg;
          if (is_kernel_) {
            std::string first_match = (first_module_name.empty()
                                           ? ""
                                           : first_module_name + ":") +
                                      first_source_path->string();
            std::string current_match = (current_module_name.empty()
                                             ? ""
                                             : current_module_name + ":") +
                                        normalized_src_path.string();
            msg = "Ambiguous source path, matches multiple files or modules: " +
                  first_match + ", " + current_match;
          } else {
            msg = "Ambiguous source path, matches multiple files: " +
                  first_source_path->string() + ", " +
                  normalized_src_path.string();
          }
          if (is_kernel_ && kernel_module.empty())
            msg += ". Specify the owning module: kprobe:MODULE@FILE:LINE";
          return make_error<DwarfParseError>(msg);
        }
        if (!candidate) {
          candidate = cu_info;
          candidate->source_path = src_path;
        }
      }
    }
  }

  auto &matched = own ? own : listed;

  if (!matched) {
    if (!kernel_module.empty())
      return make_error<DwarfParseError>("Module " + kernel_module +
                                         " does not contain " + source_file);
    return make_error<DwarfParseError>("No compilation unit matches " +
                                       source_file);
  }

  return std::move(*matched);
}

using PcRange = std::pair<Dwarf_Addr, Dwarf_Addr>;

static bool in_ranges(const std::vector<PcRange> &ranges, Dwarf_Addr address)
{
  return std::ranges::any_of(ranges, [address](const auto &range) {
    return address >= range.first && address < range.second;
  });
}

// One line-table row; LineAddresses groups the rows by source file and line.
struct LineAddress {
  Dwarf_Addr address;
  int column;
  bool statement;
};

using LineAddresses =
    std::map<std::string, std::map<int, std::vector<LineAddress>>>;

static LineAddresses collect_line_addresses(
    Dwarf_Lines *lines,
    size_t num_lines,
    const std::filesystem::path &target_file)
{
  LineAddresses addresses;
  for (size_t i = 0; i < num_lines; i++) {
    Dwarf_Line *line = dwarf_onesrcline(lines, i);
    if (!line) {
      continue;
    }

    int lineno, linecol;
    if (dwarf_lineno(line, &lineno) != 0 || lineno <= 0 ||
        dwarf_linecol(line, &linecol) != 0) {
      continue;
    }

    const char *linesrc = dwarf_linesrc(line, nullptr, nullptr);
    if (!linesrc || !util::path_ends_with(linesrc, target_file)) {
      continue;
    }

    bool end_sequence = false;
    if (dwarf_lineendsequence(line, &end_sequence) != 0 || end_sequence) {
      continue;
    }

    Dwarf_Addr addr;
    if (dwarf_lineaddr(line, &addr) != 0) {
      continue;
    }

    bool is_statement = false;
    dwarf_linebeginstatement(line, &is_statement);
    addresses[linesrc][lineno].push_back(LineAddress{
        .address = addr, .column = linecol, .statement = is_statement });
  }
  return addresses;
}

static Result<LineAddresses> get_line_addresses(
    Dwarf_Die *cu_die,
    const std::filesystem::path &target_file)
{
  Dwarf_Lines *lines = nullptr;
  size_t num_lines = 0;
  if (dwarf_getsrclines(cu_die, &lines, &num_lines) != 0) {
    return make_error<DwarfParseError>(
        "Failed to get compilation unit source lines");
  }
  return collect_line_addresses(lines, num_lines, target_file);
}

static Result<Dwarf_Addr> find_line_address(const LineAddresses &addresses,
                                            const std::string &source_file,
                                            size_t line_num,
                                            size_t col_num)
{
  for (const auto &entry : addresses) {
    auto found = entry.second.find(static_cast<int>(line_num));
    if (found == entry.second.end()) {
      continue;
    }

    std::optional<Dwarf_Addr> other_addr;
    for (const auto &line : found->second) {
      if (col_num > 0 && line.column != static_cast<int>(col_num)) {
        continue;
      }
      if (line.statement) {
        return line.address;
      }
      if (!other_addr) {
        other_addr = line.address;
      }
    }
    if (other_addr) {
      return *other_addr;
    }
  }

  return make_error<DwarfParseError>(
      "Unable to map '" + source_file + ":" + std::to_string(line_num) +
      (col_num > 0 ? ":" + std::to_string(col_num) : "") + "' to address");
}

static std::optional<Dwarf_Addr> canonical_line_address(
    const std::vector<LineAddress> &addresses)
{
  std::optional<Dwarf_Addr> other_addr;
  for (const auto &line : addresses) {
    if (line.statement) {
      return line.address;
    }
    if (!other_addr) {
      other_addr = line.address;
    }
  }
  return other_addr;
}

static std::vector<DwarfFunctionLine> list_lines_in_ranges(
    const LineAddresses &addresses,
    const std::vector<PcRange> &ranges,
    const std::vector<PcRange> &inline_ranges,
    size_t first_line)
{
  std::vector<DwarfFunctionLine> result;
  for (const auto &[source, lines] : addresses) {
    for (const auto &[line_num, line_addresses] : lines) {
      if (static_cast<size_t>(line_num) < first_line) {
        continue;
      }
      auto canonical = canonical_line_address(line_addresses);
      if (!canonical || !in_ranges(ranges, *canonical) ||
          in_ranges(inline_ranges, *canonical)) {
        continue;
      }
      result.push_back(DwarfFunctionLine{
          .source_file = source,
          .line = static_cast<size_t>(line_num),
      });
    }
  }
  return result;
}

Result<Dwarf_Addr> Dwarf::line_to_addr_in_cu(
    CuInfo &cu,
    const std::filesystem::path &source_path,
    const std::string &source_file,
    size_t line_num,
    size_t col_num) const
{
  auto addresses = get_line_addresses(cu.cu_die(), source_path);
  if (!addresses) {
    return addresses.takeError();
  }
  return find_line_address(*addresses, source_file, line_num, col_num);
}

Result<Dwarf::SourceLocation> Dwarf::line_to_addr(
    const std::string &source_file,
    size_t line_num,
    size_t col_num,
    const std::string &kernel_module) const
{
  auto found = get_cu_by_src(source_file, kernel_module);
  if (!found) {
    return found.takeError();
  }
  CuInfo cu = std::move(*found);

  if (!cu.source_path) {
    return make_error<DwarfParseError>(
        "Failed to get compilation unit source path");
  }

  auto addr = line_to_addr_in_cu(
      cu, *cu.source_path, source_file, line_num, col_num);
  if (!addr) {
    return addr.takeError();
  }

  // Add KASLR offset if in kernel mode
  Dwfl_Module *mod = dwfl_cumodule(cu.cudie);
  const char *func = mod ? dwfl_module_addrname(mod, *addr + cu.mod_bias)
                         : nullptr;

  return SourceLocation{
    .address = is_kernel_ ? *addr + cu.mod_bias : *addr,
    .kernel_module = is_kernel_ ? cu_kernel_module_name(cu.cudie) : "",
    .function = func ? func : "",
  };
}

static std::vector<PcRange> get_pc_ranges(Dwarf_Die *die)
{
  std::vector<PcRange> ranges;
  ptrdiff_t offset = 0;
  Dwarf_Addr base = 0;
  Dwarf_Addr start = 0;
  Dwarf_Addr end = 0;
  while ((offset = dwarf_ranges(die, offset, &base, &start, &end)) > 0) {
    if (start < end) {
      ranges.emplace_back(start, end);
    }
  }

  if (ranges.empty()) {
    Dwarf_Addr low = 0;
    Dwarf_Addr high = 0;
    if (dwarf_lowpc(die, &low) == 0 && dwarf_highpc(die, &high) == 0 &&
        low < high) {
      ranges.emplace_back(low, high);
    }
  }

  std::ranges::sort(ranges);
  ranges.erase(std::ranges::unique(ranges).begin(), ranges.end());
  return ranges;
}

static void collect_inline_ranges(Dwarf_Die *die, std::vector<PcRange> &ranges)
{
  Dwarf_Die child;
  if (dwarf_child(die, &child) != 0) {
    return;
  }

  while (true) {
    const int tag = dwarf_tag(&child);
    if (tag == DW_TAG_inlined_subroutine) {
      const auto child_ranges = get_pc_ranges(&child);
      ranges.insert(ranges.end(), child_ranges.begin(), child_ranges.end());
    }
    if (tag == DW_TAG_subprogram || tag == DW_TAG_inlined_subroutine ||
        tag == DW_TAG_lexical_block) {
      collect_inline_ranges(&child, ranges);
    }

    Dwarf_Die sibling;
    if (dwarf_siblingof(&child, &sibling) != 0) {
      break;
    }
    child = sibling;
  }
}

static std::vector<PcRange> get_inline_ranges(Dwarf_Die *die)
{
  std::vector<PcRange> ranges;
  collect_inline_ranges(die, ranges);
  return ranges;
}

Result<std::vector<DwarfFunctionLine>> Dwarf::list_function_lines(
    const std::string &function,
    const std::string &kernel_module) const
{
  /*
   * 1. Find all concrete function DIEs with this name and remember the CU of
   *    the first match. Reject the name if it has multiple declaration files.
   * 2. Read the first match's code ranges from DW_AT_ranges, or from
   *    DW_AT_low_pc/DW_AT_high_pc when it has no range list.
   * 3. Read that CU's line table once. Group rows by source file and line,
   *    discard end-sequence rows, and keep only the declaration file.
   * 4. Select the first statement address for each line, falling back to the
   *    first non-statement address, and retain it only when the line is at or
   *    past the function's declaration line, the address is in a function
   *    range, and the address is outside every inlined subroutine. Return the
   *    remaining file/line pairs.
   */
  auto matched = find_function_die(function, kernel_module, true, true);

  if (!matched) {
    return make_error<DwarfParseError>("Function '" + function +
                                       "' not found in DWARF");
  }

  if (matched->files.size() > 1) {
    return make_error<DwarfParseError>("Multiple functions named '" + function +
                                       "' found in DWARF");
  }

  if (matched->files.empty() || matched->files.begin()->empty()) {
    return make_error<DwarfParseError>("Failed to get source file for '" +
                                       function + "'");
  }

  const std::filesystem::path target_file(*matched->files.begin());
  auto ranges = get_pc_ranges(&matched->die);

  if (ranges.empty()) {
    return make_error<DwarfParseError>("No PC ranges found for '" + function +
                                       "'");
  }

  auto addresses = get_line_addresses(matched->cu_info.cu_die(), target_file);
  if (!addresses) {
    return addresses.takeError();
  }

  int decl_line;
  if (dwarf_decl_line(&matched->die, &decl_line) != 0) {
    decl_line = 0;
  }

  return list_lines_in_ranges(
      *addresses, ranges, get_inline_ranges(&matched->die), decl_line);
}

} // namespace bpftrace

#endif // HAVE_LIBDW
