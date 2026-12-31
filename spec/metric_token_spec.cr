require "./spec_helper"

describe CVSS::VectorString do
  it "preserves token spelling, extra colons and multibyte segments" do
    pairs = CVSS::VectorString.split_metrics("A:Z/Z:A/a:z/AV:ND/키:값/0:1/ZZ:a:b")
    pairs.should eq([{"A", "Z"}, {"Z", "A"}, {"a", "z"}, {"AV", "ND"}, {"키", "값"}, {"0", "1"}, {"ZZ", "a:b"}])
    CVSS::VectorString.split_metrics(Array.new(30, "X:N").join('/')).size.should eq(30)
  end
end
