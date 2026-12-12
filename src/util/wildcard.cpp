#include <algorithm>
#include <cstring>
#include <ranges>
#include <vector>

#include "util/strings.h"
#include "util/wildcard.h"

namespace bpftrace::util {

bool has_wildcard(const std::string &str)
{
  return str.find("*") != std::string::npos ||
         (str.find("[") != std::string::npos &&
          str.find("]") != std::string::npos);
}

// Splits input string by '*' delimiter and return the individual parts.
// Sets start_wildcard and end_wildcard if input starts or ends with '*'.
std::vector<std::string> get_wildcard_tokens(const std::string &input,
                                             bool &start_wildcard,
                                             bool &end_wildcard)
{
  start_wildcard = input.starts_with('*');
  end_wildcard = input.ends_with('*');

  std::vector<std::string> tokens = split_string(input, '*');
  auto it = std::ranges::remove(tokens, "");
  tokens.erase(it.begin(), it.end());
  return tokens;
}

bool wildcard_match(std::string_view str,
                    const std::vector<std::string> &tokens,
                    bool start_wildcard,
                    bool end_wildcard)
{
  size_t i = 0;
  if (!start_wildcard && !tokens.empty()) {
    if (!str.starts_with(tokens.front())) {
      return false;
    }
    str.remove_prefix(tokens.front().size());
    ++i;
  }

  for (; i < tokens.size(); ++i) {
    const auto &token = tokens[i];
    if (i + 1 == tokens.size() && !end_wildcard) {
      return str.ends_with(token);
    }

    auto pos = str.find(token);
    if (pos == std::string_view::npos) {
      return false;
    }
    str.remove_prefix(pos + token.size());
  }
  return end_wildcard || str.empty();
}

} // namespace bpftrace::util
