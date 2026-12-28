add_library(ast_defs STATIC
  ast.cpp
  context.cpp
  helpers.cpp
  integer_types.cpp
  location.cpp
)
target_link_libraries(ast_defs util)

add_library(ast STATIC
  async_event_types.cpp
  codegen_helper.cpp
  comptime_builtins.cpp
  diagnostic.cpp
  dibuilderbpf.cpp
  irbuilderbpf.cpp
  pass_manager.cpp
  signal.cpp

  passes/ap_probe_expansion.cpp
  passes/attachpoint_passes.cpp
  passes/builtins.cpp
  passes/c_macro_expansion.cpp
  passes/types/pre_type_check.cpp
  passes/clang_parser.cpp
  passes/clang_build.cpp
  passes/named_param.cpp
  passes/types/ast_transformer.cpp
  passes/types/cast_creator.cpp
  passes/types/parsed_type_bridge.cpp
  passes/config_analyser.cpp
  passes/control_flow_analyser.cpp
  passes/deprecated.cpp
  passes/field_analyser.cpp
  passes/fold_literals.cpp
  passes/import_scripts.cpp
  passes/iter_desugar.cpp
  passes/link.cpp
  passes/loop_return.cpp
  passes/map_sugar.cpp
  passes/macro_expansion.cpp
  passes/pid_filter_pass.cpp
  passes/portability_analyser.cpp
  passes/printer.cpp
  passes/args_resolver.cpp
  passes/probe_prune.cpp
  passes/resource_analyser.cpp
  passes/types/type_checker.cpp
  passes/types/type_resolver.cpp
  passes/codegen_llvm.cpp
  passes/resolve_imports.cpp
  passes/recursion_check.cpp
  passes/test_return.cpp
  passes/tracepoint_format_parser.cpp
  passes/types/type_system.cpp
  passes/unstable_feature.cpp
  passes/usdt_arguments.cpp
)

target_compile_definitions(ast PRIVATE ${BPFTRACE_FLAGS})
target_link_libraries(ast PRIVATE debugfs tracefs util stdlib ${LIBBPF_LIBRARIES})
target_link_libraries(ast PUBLIC ast_defs arch compiler_core btf)

if (NOT SYSTEM_INCLUDE_PATHS EQUAL "auto")
  MESSAGE(STATUS "Using SYSTEM_INCLUDE_PATHS=${SYSTEM_INCLUDE_PATHS}")
endif()
target_compile_definitions(ast PUBLIC SYSTEM_INCLUDE_PATHS="${SYSTEM_INCLUDE_PATHS}")

if(STATIC_LINKING)
  include(Util)

  set(llvm_lib_names
      bpfcodegen
      coverage
      frontenddriver
      frontendhlsl
      frontendopenmp
      ipo
      irreader
      lto
      mcjit
      option
      orcjit
      ${LLVM_TARGETS_TO_BUILD})

  llvm_map_components_to_libnames(llvm_libs ${llvm_lib_names})

  # It's extremely unclear why the clang static libraries export link
  # dependencies on the llvm and clang shared libraries. Regardless, we need
  # this hack to remove them.
  unlink_transitive_dependency("${CLANG_EXPORTED_TARGETS}" "LLVM")
  unlink_transitive_dependency("${CLANG_EXPORTED_TARGETS}" "$<LINK_ONLY:clang-cpp>")

  target_link_libraries(ast PUBLIC libclang_static clangDriver clangFrontend clangCodeGen)
  target_link_libraries(ast PUBLIC ${llvm_libs})
else()
  if (TARGET LLVM)
    # llvm_config macro comes from the LLVM toolchain and will auto-resolve component
    # names to library names. USE_SHARED option will tell llvm_config macro to prefer
    # shared library / DLL on the system over the static libraries
    llvm_config(ast USE_SHARED bpfcodegen ipo irreader mcjit orcjit)
  else()
    # some build environment(e.g facebookexperimental/ExtendedAndroidTools) doesn't
    # have libLLVM.so, drop `USE_SHARED` to avoid forcing link to `-lLLVM`.
    llvm_config(ast bpfcodegen ipo irreader mcjit orcjit)
  endif()

  target_link_libraries(ast PUBLIC libclang clang-cpp)
endif()
