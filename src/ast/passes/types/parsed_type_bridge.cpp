#include "ast/passes/types/parsed_type_bridge.h"

#include <cassert>

#include "ast/ast.h"
#include "ast/async_event_types.h"

namespace bpftrace {

SizedType parsed_type_to_sized_type(const ast::ParsedType &type, StackMode mode)
{
  switch (type.kind) {
    case ast::ParsedType::Kind::Identifier:
      if (auto bt = ident_to_builtin_type(type.name)) {
        if (bt->IsStack()) {
          const bool kernel = bt->stack_type.kernel;
          const auto stack_mode = kernel && mode == StackMode::build_id
                                      ? StackMode::raw
                                      : mode;
          return CreateStack(kernel, StackType{ .mode = stack_mode });
        }
        return *bt;
      }
      return CreateCStruct(type.name);
    case ast::ParsedType::Kind::Struct:
    case ast::ParsedType::Kind::Union:
      return CreateCStruct(type.type_name());
    case ast::ParsedType::Kind::Enum:
      return CreateEnum(64, type.name);
    case ast::ParsedType::Kind::Pointer:
      assert(type.inner);
      return CreatePointer(parsed_type_to_sized_type(*type.inner, mode));
    case ast::ParsedType::Kind::Array:
      assert(type.inner);
      return normalize_array_to_sized_type(
          CreateArray(type.array_size,
                      parsed_type_to_sized_type(*type.inner, mode)));
  }

  return CreateNone();
}

ast::ParsedType *sized_type_to_parsed_type(ast::ASTContext &ctx,
                                           const ast::Location &loc,
                                           const SizedType &type)
{
  if (type.IsPtrTy()) {
    auto *pointee = sized_type_to_parsed_type(ctx, loc, type.GetPointeeTy());
    return ctx.make_node<ast::ParsedType>(loc, pointee);
  }

  if (type.IsArrayTy()) {
    auto *element = sized_type_to_parsed_type(ctx, loc, type.GetElementTy());
    return ctx.make_node<ast::ParsedType>(loc, type.GetNumElements(), element);
  }

  if (type.IsStringTy() || type.IsBufferTy() || type.IsInetTy()) {
    auto *base = ctx.make_node<ast::ParsedType>(
        loc, ast::ParsedType::Kind::Identifier, typestr(type.GetTy()));
    auto size = type.GetSize();
    if (type.IsBufferTy()) {
      size -= sizeof(AsyncEvent::Buf);
    }
    if (size == 0) {
      return base;
    }
    return ctx.make_node<ast::ParsedType>(loc, size, base);
  }

  if (type.IsEnumTy()) {
    return ctx.make_node<ast::ParsedType>(loc,
                                          ast::ParsedType::Kind::Enum,
                                          type.GetName());
  }

  if (type.IsCUnionTy()) {
    return ctx.make_node<ast::ParsedType>(loc,
                                          ast::ParsedType::Kind::Union,
                                          std::string(type.GetBaseName()));
  }
  if (type.IsCStructTy()) {
    return ctx.make_node<ast::ParsedType>(loc,
                                          ast::ParsedType::Kind::Struct,
                                          std::string(type.GetBaseName()));
  }
  if (type.IsCTypedefTy() || (type.IsRecordTy() && !type.GetName().empty())) {
    return ctx.make_node<ast::ParsedType>(loc,
                                          ast::ParsedType::Kind::Identifier,
                                          type.GetName());
  }

  return ctx.make_node<ast::ParsedType>(loc,
                                        ast::ParsedType::Kind::Identifier,
                                        typestr(type));
}

} // namespace bpftrace
