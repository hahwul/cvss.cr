module CVSS
  # Largest magnitude whose five-decimal integer snap still fits in an
  # `Int64` (`Int64::MAX` is ~9.2233e18, so the snap tops out just above
  # 9.2233e13); rounded down for headroom.
  ROUND1_SNAP_LIMIT = 9.0e13

  # At this magnitude the Float64 spacing is at least 0.25. Rounding by
  # less than 0.1 leaves the same representable value.
  FLOAT64_TENTHS_LIMIT = 2.0 ** 50

  # Round `x` to one decimal place. Ties break *upwards*, i.e. toward
  # positive infinity rather than away from zero — `round1(0.15)` is `0.2`
  # and `round1(-0.15)` is `-0.1`. CVSS scores are non-negative, so only the
  # positive half is ever exercised. Used by the v2 score formulas
  # (`round_to_1_decimal` in the CVSS v2 guide) and by the JSON serialiser
  # for the v3 exploitability/impact sub-scores. Centralised here so the
  # score module and the JSON serialiser cannot drift apart.
  #
  # Accept the float immediately below each midpoint as a tie to absorb
  # arithmetic noise such as `3.0 * 0.95` landing one float below 2.85.
  def self.round1(x : Float64) : Float64
    return x if !x.finite? || x.abs >= FLOAT64_TENTHS_LIMIT

    # Scale only the fractional part of large values to retain its precision.
    offset = x.abs >= ROUND1_SNAP_LIMIT ? x.trunc : 0.0
    value = x - offset
    lower = (value * 10.0).floor
    midpoint = (lower + 0.5) / 10.0
    lower += 1.0 if value >= midpoint.prev_float
    offset + lower / 10.0
  end

  # Common interface for every CVSS vector implementation.
  #
  # Each version (V2, V3, V4) implements its own subclass of this abstract
  # base. The shared API lets callers treat any parsed vector uniformly:
  #
  # ```
  # vec = CVSS.parse(input)
  # vec.base_score # => Float64
  # vec.severity   # => CVSS::Severity
  # vec.version    # => "3.1"
  # vec.to_s       # => canonical vector string
  # ```
  #
  # Vectors are `Comparable` by `base_score` — sort/compare across versions
  # by severity:
  #
  # ```
  # vulns = inputs.map { |s| CVSS.parse(s) }
  # vulns.sort.last # most severe
  # vulns.min       # least severe
  # ```
  #
  # Equality is *structural* and class-aware: two vectors are `==` only when
  # they are the same concrete class with identical metric values. A v3 and
  # v4 vector that happen to share a `base_score` are not `==`.
  abstract class Vector
    include Comparable(Vector)

    abstract def version : String
    abstract def base_score : Float64
    abstract def severity : Severity
    abstract def to_s(io : IO) : Nil

    # Every metric key this version defines, in the order the FIRST
    # calculator emits them. Drives both `to_h` and `to_s`.
    #
    # Protected on purpose: each subclass returns its `METRIC_ORDER`
    # constant itself, not a copy, and every metric this class emits is
    # routed through it — handing that array out publicly would let a
    # caller mutate it and corrupt every vector of that version in the
    # process. Read the constant directly if you need the list.
    protected abstract def metric_order : Array(String)

    # The short-code stored for `name`, or `nil` when `name` is an optional
    # metric this vector does not carry. Raises `CVSS::Error` for a key the
    # version does not define.
    #
    # This is the single source of truth for a vector's metric values:
    # `metric_value`, `to_h` and `to_s` are all derived from it, so the three
    # cannot drift apart.
    #
    # ```
    # vec = CVSS.parse("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H")
    # vec.metric_code?("AV") # => "N"
    # vec.metric_code?("E")  # => nil
    # ```
    abstract def metric_code?(name : String) : String?

    # The code an unset optional metric reports from `metric_value` —
    # `"X"` from CVSS v3.0 onward, `"ND"` in the v1.0 / v2.0 notation.
    protected abstract def not_defined_code : String

    # Returns the short-code stored for a metric. Optional metrics that have
    # not been set report this version's "not defined" code rather than
    # `nil`; use `metric_code?` to tell the two apart. Raises `CVSS::Error`
    # if `name` is not a metric key this version defines.
    #
    # ```
    # vec = CVSS.parse("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H")
    # vec.metric_value("AV") # => "N"
    # vec.metric_value("E")  # => "X"
    # ```
    def metric_value(name : String) : String
      metric_code?(name) || not_defined_code
    end

    # Returns a `Hash(String, String)` of metric short-codes, in canonical
    # order. Optional metrics are only included when set.
    #
    # ```
    # CVSS.parse("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H/E:F").to_h
    # # => {"AV" => "N", ..., "A" => "H", "E" => "F"}
    # ```
    def to_h : Hash(String, String)
      metric_order.each_with_object({} of String => String) do |key, hash|
        if code = metric_code?(key)
          hash[key] = code
        end
      end
    end

    # Writes every set metric as `/KEY:CODE`, in canonical order.
    #
    # `separator_before_first` says whether the first metric needs its own
    # leading `/`: true once a `CVSS:x.y` prefix has been written (v3.x,
    # v4.0), false for the bare v1.0 / v2.0 notation where the first metric
    # opens the string.
    protected def write_metrics(io : IO, separator_before_first : Bool) : Nil
      need_separator = separator_before_first
      metric_order.each do |key|
        code = metric_code?(key)
        next if code.nil?
        io << '/' if need_separator
        need_separator = true
        io << key << ':' << code
      end
    end

    # Order vectors by their base score. Subclasses do not need to override.
    # Returns nil only if a score is NaN, which never happens for valid
    # CVSS inputs — included for `Float64#<=>` compatibility.
    def <=>(other : Vector) : Int32?
      base_score <=> other.base_score
    end

    # Default cross-class equality: vectors of different concrete classes are
    # never `==`. Same-class subclasses override with field-level equality.
    # This also overrides the `==` that `Comparable` would otherwise derive
    # from `<=>` (we don't want score-equal vectors to compare equal).
    def ==(other : Vector) : Bool
      false
    end

    def to_s : String
      String.build { |io| to_s(io) }
    end

    def inspect(io : IO) : Nil
      io << "#<" << self.class.name << " "
      to_s(io)
      io << " base=" << base_score
      io << ">"
    end
  end

  # Shape-level handling of a raw vector string, shared by every version's
  # parser: unwrapping NVD's parentheses (`strip_parens`), and splitting the
  # remaining body into an ordered array of `{key, value}` tuples while
  # validating its shape (`split_metrics`). Neither knows what any metric
  # means — that is each version's job.
  module VectorString
    extend self

    # The `CVSS:x.y/` prefix that opens every vector string from CVSS v3.0
    # onward, and that some tools also put in front of v1.0 / v2.0 vectors.
    #
    # Matched case-insensitively. The specs spell the prefix `CVSS:`, but
    # lower- and mixed-case spellings turn up in real feeds and in
    # hand-written data. The prefix is a fixed literal, not a metric value,
    # so accepting any spelling of it introduces no ambiguity — metric keys
    # and values stay case-sensitive, as the specs require.
    # Unicode case folding would also match the long s (U+017F).
    PREFIX_RE = /\A[Cc][Vv][Ss][Ss]:([0-9]+\.[0-9]+)\//

    # The input every parser works on: `input` with surrounding whitespace
    # removed. Raises `ParseError` when it is not valid UTF-8 — a vector
    # read from a file or a feed can carry stray bytes, and Crystal's
    # regex engine raises a bare `ArgumentError` on them, which would
    # escape `parse?` and `from_json?`.
    def prepare(input : String) : String
      raise ParseError.new("vector string is not valid UTF-8") unless input.valid_encoding?
      input.strip
    end

    # The CVSS version declared by a `CVSS:x.y/` prefix, or nil when the
    # string carries none.
    def prefix_version(body : String) : String?
      # Recognize standard prefixes without allocating a MatchData. Keep the
      # general matcher for mixed case and unsupported version diagnostics.
      return "3.1" if body.starts_with?("CVSS:3.1/")
      return "4.0" if body.starts_with?("CVSS:4.0/")
      return "3.0" if body.starts_with?("CVSS:3.0/")
      return "2.0" if body.starts_with?("CVSS:2.0/")
      return "1.0" if body.starts_with?("CVSS:1.0/")
      PREFIX_RE.match(body).try(&.[1])
    end

    # Removes a `CVSS:x.y/` prefix declaring one of `expected`.
    #
    # A string with no prefix at all is returned unchanged — v1.0 and v2.0
    # are normally written without one — while a prefix naming a different
    # version is an error, so that `V2::Vector.parse` on a v3 string says so
    # rather than reporting `CVSS` as an unknown metric key.
    def strip_prefix(body : String, expected : Enumerable(String)) : String
      md = PREFIX_RE.match(body)
      return body if md.nil?

      version = md[1]
      unless expected.includes?(version)
        wanted = expected.map { |v| "CVSS:#{v}" }.join(" or ")
        raise ParseError.new("expected #{wanted} prefix, got CVSS:#{version}")
      end
      body[md[0].size..]
    end

    def split_metrics(body : String, *, max_metrics : Int32? = nil) : Array({String, String})
      raise ParseError.new("empty vector body") if body.empty?

      # Separators are ASCII. Slice keys and values directly from the input
      # so valid metrics never need a temporary segment string.
      # Valid segments need at least three bytes plus a separator. Bound
      # the initial capacity even if a malformed input is very large.
      capacity = Math.min(24, body.bytesize // 4 + 1)
      pairs = Array({String, String}).new(capacity)
      start = 0
      loop do
        if max_metrics && pairs.size >= max_metrics
          raise ParseError.new("too many metric segments (maximum #{max_metrics})")
        end
        stop = body.byte_index('/', start) || body.bytesize
        raise ParseError.new("empty metric segment") if stop == start
        # A malformed segment must not scan the rest of the vector for ':'.
        bytes = body.to_slice[start, stop - start]
        separator = bytes.index(':'.ord.to_u8)
        unless separator && 0 < separator && separator < bytes.size - 1
          segment = body.byte_slice(start, stop - start)
          raise ParseError.new("malformed metric segment '#{segment}'")
        end
        key = metric_token(body, start, separator)
        value = metric_token(body, start + separator + 1, bytes.size - separator - 1)
        pairs << {key, value}
        break if stop == body.bytesize
        start = stop + 1
      end
      pairs
    end

    # Most metric values and several keys are single ASCII letters.
    # Reuse only this fixed alphabet, never retain arbitrary input.
    private LETTERS = ('A'..'Z').map(&.to_s)

    private def metric_token(body : String, start : Int32, length : Int32) : String
      if length == 1
        byte = body.byte_at(start)
        return LETTERS[byte - 'A'.ord] if 'A'.ord <= byte <= 'Z'.ord
      end
      body.byte_slice(start, length)
    end

    # Removes the parentheses that wrap NVD's vector notation — mandatory
    # for CVSS v1.0, and how NVD's v2.0 calculator still renders a v2
    # vector (`.../v2-calculator?vector=(AV:N/AC:L/…)`). Both halves must
    # be present: a lone "(" or ")" is malformed, not tolerable.
    #
    # The error names no CVSS version deliberately. A vector truncated
    # mid-string has lost whatever marker `Parser` dispatches on — for v1
    # that marker is `B`, which lives at the tail — so whichever parser
    # ends up here is only guessing at the version, while "the parentheses
    # do not match" is true of the input either way.
    def strip_parens(body : String) : String
      return body unless body.starts_with?('(') || body.ends_with?(')')
      unless body.starts_with?('(') && body.ends_with?(')')
        raise ParseError.new("unbalanced parentheses in vector string")
      end
      body[1...-1]
    end
  end
end
