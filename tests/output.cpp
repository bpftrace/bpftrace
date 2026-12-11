#include <sstream>

#include "bpfmap.h"
#include "mocks.h"
#include "output/json.h"
#include "output/text.h"
#include "types_format.h"
#include "gtest/gtest.h"

namespace bpftrace::test::output {

static ast::CDefinitions no_c_defs; // Used for format below.

TEST(JsonOutput, string_escapes)
{
  std::stringstream out;
  ::bpftrace::output::JsonOutput output(out);
  output.cat("café 東京 😀\x01\x1f\xff\xc3(");
  output.attached_probes(26);
  EXPECT_EQ(R"({"type": "cat", "data": "café 東京 😀\u0001\u001f\ufffd\ufffd("}
{"type": "attached_probes", "count": 26, "data": {"probes": 26}}
)",
            out.str());
}

TEST(JsonOutput, record_map_key_with_string_array)
{
  using ::bpftrace::output::Primitive;
  using ::bpftrace::output::Value;
  Primitive::Array names{ { std::string("a b"), std::string("(c)") } };
  Primitive::Record key{ { { "names", names }, { "count", uint64_t{ 2 } } } };
  Value::OrderedMap map;
  map.values.emplace_back(key, uint64_t{ 1 });

  std::ostringstream out;
  ::bpftrace::output::JsonOutput output(out);
  output.map("@m", map);
  EXPECT_EQ(
      R"({"type": "map", "data": {"@m": {"{.names=[a b,(c)],.count=2}": 1}}}
)",
      out.str());
}

TEST(TextOutput, lhist_no_suffix)
{
  std::stringstream out;
  ::bpftrace::output::TextOutput output(out, out);

  auto bpftrace = get_mock_bpftrace();
  bpftrace->resources.maps_info["@mymap"] = MapInfo{
    .key_type = CreateInt64(),
    .value_type = SizedType{ Type::lhist_t, 8 },
    .detail = LinearHistogramArgs{ .min = 610000,
                                   .max = 670000,
                                   .step = 10000 },
    .id = {},
    .is_scalar = true,
  };
  HistogramMap values_by_key = {
    { OpaqueValue::from<uint64_t>(0), { 0, 1, 1, 1, 1, 1, 1, 0 } },
  };
  auto mock_map = std::make_unique<MockBpfMap>(BPF_MAP_TYPE_HASH, "@mymap");
  EXPECT_CALL(*mock_map, collect_histogram_data(testing::_, testing::_))
      .WillOnce(testing::Return(
          testing::ByMove(Result<HistogramMap>(values_by_key))));

  auto hist = format(*bpftrace, no_c_defs, *mock_map);
  ASSERT_TRUE(bool(hist));
  output.map(mock_map->name(), *hist);

  // The buckets for this test case have been specifically chosen: 640000 can
  // also be written as 625K, while the other bucket boundaries can not be
  // expressed with a suffix. We should only use the suffix representation for a
  // bucket if all buckets can be expressed with one.
  EXPECT_EQ(R"(@mymap:
[610000, 620000)       1 |@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@|
[620000, 630000)       1 |@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@|
[630000, 640000)       1 |@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@|
[640000, 650000)       1 |@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@|
[650000, 660000)       1 |@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@|
[660000, 670000)       1 |@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@|

)",
            out.str());
}

TEST(TextOutput, lhist_suffix)
{
  std::stringstream out;
  ::bpftrace::output::TextOutput output(out, out);

  auto bpftrace = get_mock_bpftrace();
  bpftrace->resources.maps_info["@mymap"] = MapInfo{
    .key_type = CreateInt64(),
    .value_type = SizedType{ Type::lhist_t, 8 },
    .detail = LinearHistogramArgs{ .min = 0, .max = 5 * 1024, .step = 1024 },
    .id = {},
    .is_scalar = true,
  };
  const HistogramMap values_by_key = {
    { OpaqueValue::from<uint64_t>(0), { 0, 1, 1, 1, 1, 1, 0 } },
  };
  auto mock_map = std::make_unique<MockBpfMap>(BPF_MAP_TYPE_HASH, "@mymap");
  EXPECT_CALL(*mock_map, collect_histogram_data(testing::_, testing::_))
      .WillOnce(testing::Return(testing::ByMove(HistogramMap(values_by_key))));

  auto hist = format(*bpftrace, no_c_defs, *mock_map);
  ASSERT_TRUE(bool(hist));
  output.map(mock_map->name(), *hist);

  EXPECT_EQ(R"(@mymap:
[0, 1K)                1 |@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@|
[1K, 2K)               1 |@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@|
[2K, 3K)               1 |@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@|
[3K, 4K)               1 |@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@|
[4K, 5K)               1 |@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@|

)",
            out.str());
}

TEST(TextOutput, lhist_overflow_only)
{
  std::stringstream out;
  ::bpftrace::output::TextOutput output(out, out);

  auto bpftrace = get_mock_bpftrace();
  bpftrace->resources.maps_info["@mymap"] = MapInfo{
    .key_type = CreateInt64(),
    .value_type = SizedType{ Type::lhist_t, 8 },
    .detail = LinearHistogramArgs{ .min = 0, .max = 100, .step = 10 },
    .id = {},
    .is_scalar = true,
  };

  // histogram with only overflow bucket has value
  const HistogramMap values_by_key = {
    { OpaqueValue::from<uint64_t>(0), { 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1 } },
  };

  auto mock_map = std::make_unique<MockBpfMap>(BPF_MAP_TYPE_HASH, "@mymap");
  EXPECT_CALL(*mock_map, collect_histogram_data(testing::_, testing::_))
      .WillOnce(testing::Return(testing::ByMove(HistogramMap(values_by_key))));

  auto hist = format(*bpftrace, no_c_defs, *mock_map);
  ASSERT_TRUE(bool(hist));
  output.map(mock_map->name(), *hist);

  EXPECT_EQ(R"(@mymap:
[100, ...)             1 |@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@|

)",
            out.str());
}

TEST(TextOutput, lhist_underflow_only)
{
  std::stringstream out;
  ::bpftrace::output::TextOutput output(out, out);

  auto bpftrace = get_mock_bpftrace();
  bpftrace->resources.maps_info["@mymap"] = MapInfo{
    .key_type = CreateInt64(),
    .value_type = SizedType{ Type::lhist_t, 8 },
    .detail = LinearHistogramArgs{ .min = 10, .max = 110, .step = 10 },
    .id = {},
    .is_scalar = true,
  };

  // histogram with only underflow bucket has value
  const HistogramMap values_by_key = {
    { OpaqueValue::from<uint64_t>(0), { 1, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0 } },
  };

  auto mock_map = std::make_unique<MockBpfMap>(BPF_MAP_TYPE_HASH, "@mymap");
  EXPECT_CALL(*mock_map, collect_histogram_data(testing::_, testing::_))
      .WillOnce(testing::Return(testing::ByMove(HistogramMap(values_by_key))));

  auto hist = format(*bpftrace, no_c_defs, *mock_map);
  ASSERT_TRUE(bool(hist));
  output.map(mock_map->name(), *hist);

  EXPECT_EQ(R"(@mymap:
(..., 10)              1 |@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@@|

)",
            out.str());
}

TEST(TextOutput, hist_div_zeroes_every_bucket)
{
  std::stringstream out;
  ::bpftrace::output::TextOutput output(out, out);

  auto bpftrace = get_mock_bpftrace();
  bpftrace->resources.maps_info["@mymap"] = MapInfo{
    .key_type = CreateInt64(),
    .value_type = SizedType{ Type::hist_t, 8 },
    .detail = HistogramArgs{ .bits = 0 },
    .id = {},
    .is_scalar = true,
  };

  // The raw buckets are non-empty, but every one of them is smaller than the
  // divisor below and therefore scales down to zero.
  const HistogramMap values_by_key = {
    { OpaqueValue::from<uint64_t>(0), { 0, 1, 2, 3 } },
  };

  auto mock_map = std::make_unique<MockBpfMap>(BPF_MAP_TYPE_HASH, "@mymap");
  EXPECT_CALL(*mock_map, collect_histogram_data(testing::_, testing::_))
      .WillOnce(testing::Return(testing::ByMove(HistogramMap(values_by_key))));

  auto hist = format(*bpftrace, no_c_defs, *mock_map, 0, 10);
  ASSERT_TRUE(bool(hist));
  output.map(mock_map->name(), *hist);

  EXPECT_EQ(R"(@mymap:
[0]                    0 |                                                    |
[1]                    0 |                                                    |
[2, 4)                 0 |                                                    |

)",
            out.str());
}

} // namespace bpftrace::test::output
