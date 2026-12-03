#include "ast/diagnostic.h"
#include "log.h"
#include "gtest/gtest.h"

namespace bpftrace::test::diagnostic {

TEST(Diagnostics, WarningSilencing)
{
  ast::Diagnostics diags;
  auto &warn = diags.addWarning(ast::Location());
  warn << "This is a warning";
  warn.addHint() << "This is a hint";

  // When warnings are enabled
  {
    std::stringstream out;
    diags.emit(out);
    EXPECT_TRUE(out.str().find("WARNING: This is a warning") !=
                std::string::npos);
    EXPECT_TRUE(out.str().find("HINT: This is a hint") != std::string::npos);
  }

  // When warnings are disabled
  {
    DISABLE_LOG(WARNING);
    std::stringstream out;
    diags.emit(out);
    EXPECT_TRUE(out.str().find("WARNING: This is a warning") ==
                std::string::npos);
    EXPECT_TRUE(out.str().find("HINT: This is a hint") == std::string::npos);
    ENABLE_LOG(WARNING);
  }
}

TEST(Diagnostics, ErrorNotSilenced)
{
  ast::Diagnostics diags;
  auto &err = diags.addError(ast::Location());
  err << "This is an error";
  err.addHint() << "This is an error hint";

  // When warnings are disabled, errors and their hints should still be shown
  {
    DISABLE_LOG(WARNING);
    std::stringstream out;
    diags.emit(out);
    EXPECT_TRUE(out.str().find("ERROR: This is an error") != std::string::npos);
    EXPECT_TRUE(out.str().find("HINT: This is an error hint") !=
                std::string::npos);
    ENABLE_LOG(WARNING);
  }
}

TEST(Diagnostics, IdenticalEmittedOnce)
{
  ast::SourceLocation first_loc;
  first_loc.begin = { .line = 1, .column = 1 };
  first_loc.end = { .line = 1, .column = 4 };
  ast::SourceLocation second_loc;
  second_loc.begin = { .line = 2, .column = 1 };
  second_loc.end = { .line = 2, .column = 4 };
  auto first = std::make_shared<ast::LocationChain>(first_loc);
  auto second = std::make_shared<ast::LocationChain>(second_loc);
  auto first_from_second = second + first;

  ast::Diagnostics diags;
  auto add = [&diags](ast::Diagnostics::Severity severity,
                      const ast::Location &loc,
                      const std::string &msg,
                      const std::string &hint) {
    auto &diag = diags.add(severity, loc);
    diag << msg;
    if (!hint.empty()) {
      diag.addHint() << hint;
    }
  };
  using Severity = ast::Diagnostics::Severity;
  add(Severity::Warning, first, "same", "hint");
  add(Severity::Warning, first, "same", "hint");
  add(Severity::Warning, first, "same", "other hint");
  add(Severity::Warning, first, "other", "");
  add(Severity::Warning, second, "same", "hint");
  add(Severity::Warning, first_from_second, "same", "hint");
  add(Severity::Warning, first_from_second, "same", "hint");
  add(Severity::Warning, first, "same", "hint");
  add(Severity::Error, first, "same", "hint");
  add(Severity::Error, first, "same", "hint");

  std::stringstream out;
  diags.emit(out);
  EXPECT_EQ(out.str(), R"(1:1-4: ERROR: same
HINT: hint
1:1-4: WARNING: same
HINT: hint
1:1-4: WARNING: same
HINT: other hint
1:1-4: WARNING: other
2:1-4: WARNING: same
HINT: hint
1:1-4: WARNING: same
HINT: hint
2:1-4: WARNING: expanded from
)");
}

} // namespace bpftrace::test::diagnostic
