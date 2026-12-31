require "./spec_helper"

describe CVSS::VectorString do
  it "preserves multibyte spans and additional colons when splitting" do
    CVSS::VectorString.split_metrics("α:β/AB:x:y").should eq([{"α", "β"}, {"AB", "x:y"}])
    expect_raises(CVSS::ParseError, "malformed metric segment 'ABC'") { CVSS::VectorString.split_metrics("ABC/I:H") }
    expect_raises(CVSS::ParseError, "empty metric segment") { CVSS::VectorString.split_metrics("I:H/") }
    expect_raises(CVSS::ParseError, /too many/) { CVSS::VectorString.split_metrics("I:H/", max_metrics: 1) }
  end
end
