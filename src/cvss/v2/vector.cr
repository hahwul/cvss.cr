require "./score"

module CVSS::V2
  # CVSS v2.0 vector. Format has no `CVSS:x.y/` prefix:
  #   "AV:N/AC:L/Au:N/C:P/I:P/A:P"
  class Vector < CVSS::Vector
    # Canonical metric ordering used by `to_s`. v2.0 has no `CVSS:x.y/`
    # prefix, so the first emitted metric appears with no leading separator.
    METRIC_ORDER = %w[
      AV AC Au C I A
      E RL RC
      CDP TD CR IR AR
    ]

    # All metric identifiers fit in one word. Reuse the mapping for
    # duplicate detection and for reporting missing base metrics.
    private METRIC_BITS = METRIC_ORDER.each_with_index.to_h { |key, i| {key, 1_u32 << i} }

    # The six required base metrics — `parse` fails if any is missing.
    BASE_REQUIRED = %w[AV AC Au C I A]

    getter av : AccessVector
    getter ac : AccessComplexity
    getter au : Authentication
    getter c : Impact
    getter i : Impact
    getter a : Impact

    getter e : Exploitability?
    getter rl : RemediationLevel?
    getter rc : ReportConfidence?

    getter cdp : CollateralDamagePotential?
    getter td : TargetDistribution?
    getter cr : SecurityRequirement?
    getter ir : SecurityRequirement?
    getter ar : SecurityRequirement?

    def version : String
      "2.0"
    end

    def initialize(
      @av : AccessVector,
      @ac : AccessComplexity,
      @au : Authentication,
      @c : Impact,
      @i : Impact,
      @a : Impact,
      @e : Exploitability? = nil,
      @rl : RemediationLevel? = nil,
      @rc : ReportConfidence? = nil,
      @cdp : CollateralDamagePotential? = nil,
      @td : TargetDistribution? = nil,
      @cr : SecurityRequirement? = nil,
      @ir : SecurityRequirement? = nil,
      @ar : SecurityRequirement? = nil,
    )
    end

    # Non-raising parse — returns nil if the input is malformed.
    def self.parse?(input : String) : Vector?
      parse(input)
    rescue CVSS::Error
      nil
    end

    def self.parse(input : String) : Vector
      raw = VectorString.prepare(input)
      raise ParseError.new("empty CVSS v2 vector") if raw.empty?

      # Tolerate an explicit "CVSS:2.0/" prefix even though it isn't part
      # of the v2 spec — some tools emit it for symmetry with v3+.
      body = VectorString.strip_prefix(raw, {"2.0"})

      # The v2 guide writes vectors bare, but NVD's v2 calculator renders
      # them parenthesised (`?vector=(AV:N/AC:L/Au:N/C:P/I:P/A:P)`) and
      # that form is widespread in v2-era data, so accept it too.
      body = VectorString.strip_parens(body)

      pairs = VectorString.split_metrics(body, max_metrics: METRIC_ORDER.size)
      seen = 0_u32

      av : AccessVector? = nil
      ac : AccessComplexity? = nil
      au : Authentication? = nil
      c : Impact? = nil
      i : Impact? = nil
      a : Impact? = nil

      e : Exploitability? = nil
      rl : RemediationLevel? = nil
      rc : ReportConfidence? = nil

      cdp : CollateralDamagePotential? = nil
      td : TargetDistribution? = nil
      cr : SecurityRequirement? = nil
      ir : SecurityRequirement? = nil
      ar : SecurityRequirement? = nil

      pairs.each do |key, value|
        if bit = METRIC_BITS[key]?
          raise ParseError.new("duplicate metric '#{key}'") unless (seen & bit).zero?
          seen |= bit
        end

        case key
        when "AV"  then av = AccessVector.parse(value)
        when "AC"  then ac = AccessComplexity.parse(value)
        when "Au"  then au = Authentication.parse(value)
        when "C"   then c = Impact.parse(value)
        when "I"   then i = Impact.parse(value)
        when "A"   then a = Impact.parse(value)
        when "E"   then e = Exploitability.parse(value)
        when "RL"  then rl = RemediationLevel.parse(value)
        when "RC"  then rc = ReportConfidence.parse(value)
        when "CDP" then cdp = CollateralDamagePotential.parse(value)
        when "TD"  then td = TargetDistribution.parse(value)
        when "CR"  then cr = SecurityRequirement.parse(value)
        when "IR"  then ir = SecurityRequirement.parse(value)
        when "AR"  then ar = SecurityRequirement.parse(value)
        else            raise ParseError.new("unknown CVSS v2 metric '#{key}'")
        end
      end

      unless av && ac && au && c && i && a
        missing = BASE_REQUIRED.select { |k| (seen & METRIC_BITS[k]).zero? }
        raise ParseError.new("missing required base metric(s): #{missing.join(", ")}")
      end

      new(
        av: av, ac: ac, au: au,
        c: c, i: i, a: a,
        e: e, rl: rl, rc: rc,
        cdp: cdp, td: td, cr: cr, ir: ir, ar: ar,
      )
    end

    def base_score : Float64
      Score.base_score(self)
    end

    def temporal_score : Float64
      Score.temporal_score(self)
    end

    def environmental_score : Float64
      Score.environmental_score(self)
    end

    def severity : Severity
      severity_for(base_score)
    end

    protected def severity_for(score : Float64) : Severity
      Severity.from_v2_score(score)
    end

    def temporal_severity : Severity
      Severity.from_v2_score(temporal_score)
    end

    def environmental_severity : Severity
      Severity.from_v2_score(environmental_score)
    end

    def_equals_and_hash @av, @ac, @au, @c, @i, @a,
      @e, @rl, @rc, @cdp, @td, @cr, @ir, @ar

    protected def metric_order : Array(String)
      METRIC_ORDER
    end

    protected def not_defined_code : String
      "ND"
    end

    def metric_code?(name : String) : String?
      case name
      when "AV"  then @av.code
      when "AC"  then @ac.code
      when "Au"  then @au.code
      when "C"   then @c.code
      when "I"   then @i.code
      when "A"   then @a.code
      when "E"   then @e.try(&.code)
      when "RL"  then @rl.try(&.code)
      when "RC"  then @rc.try(&.code)
      when "CDP" then @cdp.try(&.code)
      when "TD"  then @td.try(&.code)
      when "CR"  then @cr.try(&.code)
      when "IR"  then @ir.try(&.code)
      when "AR"  then @ar.try(&.code)
      else            raise CVSS::Error.new("unknown CVSS v2 metric '#{name}'")
      end
    end

    # Classification helpers

    def network? : Bool
      @av.network?
    end

    def adjacent_network? : Bool
      @av.adjacent_network?
    end

    def local? : Bool
      @av.local?
    end

    def requires_authentication? : Bool
      !@au.none?
    end

    def impacts_confidentiality? : Bool
      !@c.none?
    end

    def impacts_integrity? : Bool
      !@i.none?
    end

    def impacts_availability? : Bool
      !@a.none?
    end

    # Emits the bare v2.0 notation, e.g. `AV:N/AC:L/Au:N/C:P/I:P/A:P` —
    # no `CVSS:2.0/` prefix and no parentheses, both of which `parse`
    # nonetheless accepts on input.
    def to_s(io : IO) : Nil
      write_metrics(io, separator_before_first: false)
    end
  end
end
