#include "ast/location.h"
#include "ast/ast.h"
#include "ast/context.h"
#include "gtest/gtest.h"

namespace bpftrace::test::location {

static std::string test = R"(
i:s:1 {
  print(1, 2);
  print(1, 2, 3, 4);
}
)";

TEST(Location, single_line)
{
  ast::ASTContext ast("testfile", test);

  // Replicate a specific parser error.
  ast::SourceLocation loc(ast.source());
  loc.begin = { .line = 3, .column = 9 };
  loc.end = { .line = 3, .column = 13 };
  auto &call = *ast.make_node<ast::Call>(loc, "foo", ast::ExpressionList({}));
  auto &err = call.addError();

  EXPECT_EQ(err.loc()->source_location(), "testfile:3:9-13");
  EXPECT_EQ(loc.source_text(), "1, 2");
  EXPECT_EQ(err.loc()->source_context(),
            std::vector<std::string>({
                "  print(1, 2);",
                "        ~~~~",
            }));
}

TEST(Location, multi_line)
{
  ast::ASTContext ast("testfile", test);

  // Replicate a specific parser error, that spans multiple lines.
  ast::SourceLocation loc(ast.source());
  loc.begin = { .line = 3, .column = 3 };
  loc.end = { .line = 4, .column = 19 };
  auto &call = *ast.make_node<ast::Call>(loc, "foo", ast::ExpressionList({}));
  auto &err = call.addError();

  EXPECT_EQ(err.loc()->source_location(), "testfile:3-4");
  EXPECT_EQ(loc.source_text(), "print(1, 2);\n  print(1, 2, 3, 4");
  EXPECT_EQ(err.loc()->source_context(),
            std::vector<std::string>({
                "  print(1, 2);",
                "  print(1, 2, 3, 4);",
            }));
}

// https://github.com/bpftrace/bpftrace/issues/5073
TEST(Location, multi_line_trailing_newline)
{
  std::string src = "i:s:1 {\n  print(1);\n}\n";
  ast::ASTContext ast("testfile", src);

  // Simulate a location spanning the entire program, including the line
  // the END token would be on (line 4, but only 3 visible lines + 1 empty).
  ast::SourceLocation loc(ast.source());
  loc.begin = { .line = 1, .column = 1 };
  loc.end = { .line = 4, .column = 1 };
  auto &call = *ast.make_node<ast::Call>(loc, "foo", ast::ExpressionList({}));
  auto &warn = call.addWarning();

  EXPECT_EQ(warn.loc()->source_location(), "testfile:1-4");
  EXPECT_EQ(loc.source_text(), src);
  EXPECT_EQ(warn.loc()->source_context(),
            std::vector<std::string>({
                "i:s:1 {",
                "  print(1);",
                "}",
                "",
            }));
}

TEST(Location, source_text_without_source)
{
  EXPECT_EQ(ast::SourceLocation().source_text(), "");
}

TEST(Location, source_text_empty_source)
{
  ast::ASTContext ast("testfile", "");
  EXPECT_EQ(ast::SourceLocation(ast.source()).source_text(), "");
}

TEST(Location, source_text_multiple_lines)
{
  ast::ASTContext ast("testfile", "one\ntwo\nthree\nfour");
  ast::SourceLocation loc(ast.source());
  loc.begin = { .line = 1, .column = 2 };
  loc.end = { .line = 4, .column = 3 };
  EXPECT_EQ(loc.source_text(), "ne\ntwo\nthree\nfo");
}

} // namespace bpftrace::test::location
