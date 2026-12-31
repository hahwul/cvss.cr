require "./score"

module CVSS::V3
  # CVSS v3.x vector. Handles both v3.0 and v3.1 — they share metric
  # definitions and only differ in the RoundUp algorithm and the modified
  # impact formula.
  #
  # ```
  # vec = CVSS::V3::Vector.parse("CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H")
  # vec.base_score # => 9.8
  # vec.severity   # => CVSS::Severity::Critical
  # ```
  class Vector < CVSS::Vector
    SUPPORTED_VERSIONS = {"3.0", "3.1"}

    # Canonical metric ordering used by `to_s`. Matches the FIRST calculator.
    METRIC_ORDER = %w[
      AV AC PR UI S C I A
      E RL RC
      CR IR AR MAV MAC MPR MUI MS MC MI MA
    ]

    # All metric identifiers fit in one word. Reuse the mapping for
    # duplicate detection and for reporting missing base metrics.
    private METRIC_BITS = METRIC_ORDER.each_with_index.to_h { |key, i| {key, 1_u32 << i} }

    # The eight required base metrics. A `parse` failure if any is missing.
    BASE_REQUIRED = %w[AV AC PR UI S C I A]

    getter version : String

    getter av : AttackVector
    getter ac : AttackComplexity
    getter pr : PrivilegesRequired
    getter ui : UserInteraction
    getter s : Scope
    getter c : Impact
    getter i : Impact
    getter a : Impact

    getter e : ExploitCodeMaturity?
    getter rl : RemediationLevel?
    getter rc : ReportConfidence?

    getter cr : SecurityRequirement?
    getter ir : SecurityRequirement?
    getter ar : SecurityRequirement?
    getter mav : ModifiedAttackVector?
    getter mac : ModifiedAttackComplexity?
    getter mpr : ModifiedPrivilegesRequired?
    getter mui : ModifiedUserInteraction?
    getter ms : ModifiedScope?
    getter mc : ModifiedImpact?
    getter mi : ModifiedImpact?
    getter ma : ModifiedImpact?

    def initialize(
      @av : AttackVector,
      @ac : AttackComplexity,
      @pr : PrivilegesRequired,
      @ui : UserInteraction,
      @s : Scope,
      @c : Impact,
      @i : Impact,
      @a : Impact,
      @version : String = "3.1",
      @e : ExploitCodeMaturity? = nil,
      @rl : RemediationLevel? = nil,
      @rc : ReportConfidence? = nil,
      @cr : SecurityRequirement? = nil,
      @ir : SecurityRequirement? = nil,
      @ar : SecurityRequirement? = nil,
      @mav : ModifiedAttackVector? = nil,
      @mac : ModifiedAttackComplexity? = nil,
      @mpr : ModifiedPrivilegesRequired? = nil,
      @mui : ModifiedUserInteraction? = nil,
      @ms : ModifiedScope? = nil,
      @mc : ModifiedImpact? = nil,
      @mi : ModifiedImpact? = nil,
      @ma : ModifiedImpact? = nil,
    )
      unless SUPPORTED_VERSIONS.includes?(@version)
        raise CVSS::Error.new("unsupported v3 version: #{@version}")
      end
    end

    # Non-raising parse — returns nil if the input is malformed.
    def self.parse?(input : String) : Vector?
      parse(input)
    rescue CVSS::Error
      nil
    end

    def self.parse(input : String) : Vector
      raw = VectorString.prepare(input)
      # The prefix literal is matched case-insensitively (see
      # `VectorString::PREFIX_RE`); the version and metrics are not.
      unless raw.byte_slice(0, 5).downcase(:ascii) == "cvss:"
        raise ParseError.new("CVSS v3 vector must start with 'CVSS:'")
      end

      head, _, body = raw[5..].partition('/')
      unless SUPPORTED_VERSIONS.includes?(head)
        raise ParseError.new("expected CVSS:3.0 or CVSS:3.1 prefix, got CVSS:#{head}")
      end
      raise ParseError.new("missing metrics after prefix") if body.empty?

      pairs = VectorString.split_metrics(body, max_metrics: METRIC_ORDER.size)
      seen = 0_u32

      av : AttackVector? = nil
      ac : AttackComplexity? = nil
      pr : PrivilegesRequired? = nil
      ui : UserInteraction? = nil
      s : Scope? = nil
      c : Impact? = nil
      i : Impact? = nil
      a : Impact? = nil

      e : ExploitCodeMaturity? = nil
      rl : RemediationLevel? = nil
      rc : ReportConfidence? = nil

      cr : SecurityRequirement? = nil
      ir : SecurityRequirement? = nil
      ar : SecurityRequirement? = nil
      mav : ModifiedAttackVector? = nil
      mac : ModifiedAttackComplexity? = nil
      mpr : ModifiedPrivilegesRequired? = nil
      mui : ModifiedUserInteraction? = nil
      ms : ModifiedScope? = nil
      mc : ModifiedImpact? = nil
      mi : ModifiedImpact? = nil
      ma : ModifiedImpact? = nil

      pairs.each do |key, value|
        if bit = METRIC_BITS[key]?
          raise ParseError.new("duplicate metric '#{key}'") unless (seen & bit).zero?
          seen |= bit
        end

        case key
        when "AV"  then av = AttackVector.parse(value)
        when "AC"  then ac = AttackComplexity.parse(value)
        when "PR"  then pr = PrivilegesRequired.parse(value)
        when "UI"  then ui = UserInteraction.parse(value)
        when "S"   then s = Scope.parse(value)
        when "C"   then c = Impact.parse(value)
        when "I"   then i = Impact.parse(value)
        when "A"   then a = Impact.parse(value)
        when "E"   then e = ExploitCodeMaturity.parse(value)
        when "RL"  then rl = RemediationLevel.parse(value)
        when "RC"  then rc = ReportConfidence.parse(value)
        when "CR"  then cr = SecurityRequirement.parse(value)
        when "IR"  then ir = SecurityRequirement.parse(value)
        when "AR"  then ar = SecurityRequirement.parse(value)
        when "MAV" then mav = ModifiedAttackVector.parse(value)
        when "MAC" then mac = ModifiedAttackComplexity.parse(value)
        when "MPR" then mpr = ModifiedPrivilegesRequired.parse(value)
        when "MUI" then mui = ModifiedUserInteraction.parse(value)
        when "MS"  then ms = ModifiedScope.parse(value)
        when "MC"  then mc = ModifiedImpact.parse(value)
        when "MI"  then mi = ModifiedImpact.parse(value)
        when "MA"  then ma = ModifiedImpact.parse(value)
        else            raise ParseError.new("unknown CVSS v3 metric '#{key}'")
        end
      end

      unless av && ac && pr && ui && s && c && i && a
        missing = BASE_REQUIRED.select { |k| (seen & METRIC_BITS[k]).zero? }
        raise ParseError.new("missing required base metric(s): #{missing.join(", ")}")
      end

      new(
        av: av, ac: ac, pr: pr, ui: ui,
        s: s, c: c, i: i, a: a,
        version: head,
        e: e, rl: rl, rc: rc,
        cr: cr, ir: ir, ar: ar,
        mav: mav, mac: mac, mpr: mpr, mui: mui, ms: ms,
        mc: mc, mi: mi, ma: ma,
      )
    end

    def_equals_and_hash @version,
      @av, @ac, @pr, @ui, @s, @c, @i, @a,
      @e, @rl, @rc,
      @cr, @ir, @ar, @mav, @mac, @mpr, @mui, @ms, @mc, @mi, @ma

    protected def metric_order : Array(String)
      METRIC_ORDER
    end

    protected def not_defined_code : String
      "X"
    end

    def metric_code?(name : String) : String?
      case name
      when "AV"  then @av.code
      when "AC"  then @ac.code
      when "PR"  then @pr.code
      when "UI"  then @ui.code
      when "S"   then @s.code
      when "C"   then @c.code
      when "I"   then @i.code
      when "A"   then @a.code
      when "E"   then @e.try(&.code)
      when "RL"  then @rl.try(&.code)
      when "RC"  then @rc.try(&.code)
      when "CR"  then @cr.try(&.code)
      when "IR"  then @ir.try(&.code)
      when "AR"  then @ar.try(&.code)
      when "MAV" then @mav.try(&.code)
      when "MAC" then @mac.try(&.code)
      when "MPR" then @mpr.try(&.code)
      when "MUI" then @mui.try(&.code)
      when "MS"  then @ms.try(&.code)
      when "MC"  then @mc.try(&.code)
      when "MI"  then @mi.try(&.code)
      when "MA"  then @ma.try(&.code)
      else            raise CVSS::Error.new("unknown CVSS v3 metric '#{name}'")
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

    def physical? : Bool
      @av.physical?
    end

    def requires_privileges? : Bool
      !@pr.none?
    end

    def requires_user_interaction? : Bool
      @ui.required?
    end

    def scope_changed? : Bool
      @s.changed?
    end

    def scope_unchanged? : Bool
      @s.unchanged?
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

    # Public API

    def base_score : Float64
      Score.base_score(self)
    end

    def temporal_score : Float64
      Score.temporal_score(self)
    end

    def environmental_score : Float64
      Score.environmental_score(self)
    end

    # Sub-scores (debugging / tooling helpers)

    # Impact Sub-Score (ISS) before scope-aware scaling — see CVSS v3.1 §7.1.
    def iss : Float64
      Score.iss(self)
    end

    # Impact subscore (after Scope-aware scaling), floored at 0.0.
    #
    # The Scope-Changed branch of the formula dips just below zero when
    # nothing is impacted — `S:C/C:N/I:N/A:N` gives -0.21808 — a case
    # `base_score` already collapses to 0.0. Reporting it verbatim would
    # also push `to_json` outside the FIRST CVSS JSON Schema, which
    # constrains every score field to 0..10. `CVSS::V3::Score.impact`
    # still returns the raw unclamped value for callers verifying the
    # spec formula itself.
    def impact_subscore : Float64
      {0.0, Score.impact(self)}.max
    end

    # Exploitability subscore.
    def exploitability_subscore : Float64
      Score.exploitability(self)
    end

    def severity : Severity
      severity_for(base_score)
    end

    protected def severity_for(score : Float64) : Severity
      Severity.from_score(score)
    end

    def temporal_severity : Severity
      Severity.from_score(temporal_score)
    end

    def environmental_severity : Severity
      Severity.from_score(environmental_score)
    end

    def to_s(io : IO) : Nil
      io << "CVSS:" << @version
      write_metrics(io, separator_before_first: true)
    end
  end
end
