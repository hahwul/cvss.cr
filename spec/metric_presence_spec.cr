require "./spec_helper"

describe "Metric presence checks" do
  it "reports a duplicate optional metric before interpreting its second value" do
    [
      {"CVSS:1.0/AV:R/AC:L/Au:NR/C:C/I:C/A:C/B:N", "TD", "H"},
      {"CVSS:2.0/AV:N/AC:L/Au:N/C:P/I:P/A:P", "AR", "L"},
      {"CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", "MA", "N"},
      {"CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H", "MA", "N"},
    ].each do |base, key, value|
      expect_raises(CVSS::ParseError, "duplicate metric '#{key}'") do
        CVSS.parse("#{base}/#{key}:#{value}/#{key}:BAD")
      end
    end
  end

  it "distinguishes unknown metrics from omitted ones" do
    expect_raises(CVSS::ParseError, "unknown CVSS v3 metric 'XX'") { CVSS.parse("CVSS:3.1/AV:N/XX:L") }
    CVSS.parse?("CVSS:3.1/AV:N/PR:L").should be_nil
  end
end
