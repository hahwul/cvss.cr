require "../src/cvss"
require "digest/crc32"

# Measure the operation only. Keep the result live and verify it outside the loop.
private def measure(&)
  # A fixed amount of work lets external tools compare CPU time and peak RSS.
  if ARGV.includes?("--fixed")
    before = GC.stats.total_bytes
    start = Time.instant
    value = yield
    99.times { value = yield }
    elapsed = (Time.instant - start).total_nanoseconds
    allocated = GC.stats.total_bytes - before
    return {Digest::CRC32.checksum(value.to_s), elapsed / 100, allocated / 100}
  end

  value = yield
  count = 1
  loop do
    start = Time.instant
    count.times { value = yield }
    break if Time.instant - start >= 1.millisecond || count >= 65536
    count *= 2
  end

  times = [] of Float64
  allocations = [] of Float64
  5.times do
    before = GC.stats.total_bytes
    start = Time.instant
    count.times { value = yield }
    times << (Time.instant - start).total_nanoseconds / count
    allocations << (GC.stats.total_bytes - before) / count
  end
  {Digest::CRC32.checksum(value.to_s), times.sort![2], allocations.sort![2]}
end

private def run_case(op, fixture, size)
  if op.in?({"segments", "last-code", "versions", "lookup", "rebuild"})
    return run_batch_case(op, fixture, size)
  end

  if op.in?({"accept", "level", "access", "complexity", "canonical"})
    return run_extended_case(op, fixture, size)
  end

  vector = case fixture
           when "v1"  then "CVSS:1.0/AV:R/AC:L/Au:NR/C:C/I:C/A:C/B:N"
           when "v2"  then "CVSS:2.0/AV:N/AC:L/Au:N/C:P/I:P/A:P"
           when "v30" then "CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
           when "v31" then "CVSS:3.1/AV:L/AC:H/PR:H/UI:R/S:C/C:L/I:L/A:H/E:P/RL:O"
           when "v4"  then "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N"
           else            raise "Unknown version"
           end
  inputs = Array.new(size) { |i| i.even? ? vector : vector.sub("AC:L", "AC:H").sub("AV:L", "AV:N") }
  bodies = inputs.map { |s| s.partition('/')[2] }
  case op
  when "metrics"   then measure { bodies.sum { |s| CVSS::VectorString.split_metrics(s).size } }
  when "parse"     then measure { inputs.map { |s| CVSS.parse(s).version } }
  when "score"     then measure { inputs.map { |s| CVSS.parse(s).base_score } }
  when "hash"      then measure { inputs.map { |s| CVSS.parse(s).to_h } }
  when "roundtrip" then measure { inputs.map { |s| CVSS.parse(s).to_s } }
  else                  raise "Unknown operation"
  end
end

private def run_extended_case(op, fixture, size)
  source = case fixture
           when "legacy"   then "CVSS:1.0/AV:R/AC:L/Au:NR/C:C/I:C/A:C/B:N"
           when "second"   then "CVSS:2.0/AV:N/AC:L/Au:N/C:P/I:P/A:P"
           when "third"    then "CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
           when "revised"  then "CVSS:3.1/AV:L/AC:H/PR:H/UI:R/S:C/C:L/I:L/A:H/E:P/RL:O"
           when "optional" then "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H/E:P/RL:O/RC:C/CR:H/IR:L/AR:M/MAV:L/MAC:H/MPR:L/MUI:R/MS:C/MC:H/MI:L/MA:H"
           else                 raise "Unknown vector"
           end
  inputs = Array.new(size) { |i| i.even? ? source : source.sub("AC:L", "AC:H").sub("I:P", "I:C") }
  case op
  when "accept"     then measure { inputs.count { |input| CVSS.parse?(input) } }
  when "level"      then measure { inputs.map { |input| CVSS.parse(input).severity } }
  when "access"     then measure { inputs.map { |input| CVSS.parse(input).metric_code?("AV") } }
  when "complexity" then measure { inputs.map { |input| CVSS.parse(input).metric_value("AC") } }
  when "canonical"  then measure { inputs.map { |input| CVSS.parse(input).to_s == input } }
  else                   raise "Unknown task"
  end
end

private def run_batch_case(op, fixture, size)
  vector = case fixture
           when "base-2"   then "CVSS:2.0/AV:N/AC:L/Au:N/C:P/I:P/A:P"
           when "base-3"   then "CVSS:3.0/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
           when "temporal" then "CVSS:3.1/AV:L/AC:H/PR:H/UI:R/S:C/C:L/I:L/A:H/E:P/RL:O/RC:C"
           when "modified" then "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H/E:P/RL:O/RC:C/CR:H/IR:L/AR:M/MAV:L/MAC:H/MPR:L/MUI:R/MS:C/MC:H/MI:L/MA:H"
           when "base-4"   then "CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N"
           else                 raise "Unknown input"
           end
  inputs = Array.new(size) { |i| i.even? ? vector : vector.sub("AC:L", "AC:H").sub("AV:L", "AV:N") }
  bodies = inputs.map { |s| s.partition('/')[2] }
  case op
  when "segments"  then measure { bodies.map { |s| CVSS::VectorString.split_metrics(s) } }
  when "last-code" then measure { bodies.map { |s| CVSS::VectorString.split_metrics(s).last } }
  when "versions"  then measure { inputs.map { |s| CVSS.parse(s).version } }
  when "lookup"    then measure { inputs.map { |s| CVSS.parse(s).metric_code?("AC") } }
  when "rebuild"   then measure { inputs.map { |s| CVSS.parse(s).to_s } }
  else                  raise "Unknown operation"
  end
end

# Read a subset or the entire case file on standard input.
STDIN.each_line do |line|
  next if line.empty? || line.starts_with?('#')
  fields = line.split('\t')
  crc, elapsed, allocated = run_case(fields[0], fields[1], fields[2].to_i)
  if expected = fields[3]?
    raise "Result changed for #{line} (got #{crc})" unless expected.to_u32 == crc
  end
  puts "#{fields[0]}\t#{fields[1]}\t#{fields[2]}\t#{crc}\t#{elapsed.round(2)}\t#{allocated.round(2)}"
  STDOUT.flush
end
