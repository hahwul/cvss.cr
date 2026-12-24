require "./score"

module CVSS::V4
  # Vector nomenclature classification per CVSS v4.0 specification §6.
  #
  # A v4.0 vector is labelled by which optional metric groups carry
  # meaningful (non-`X`) values:
  #
  # | Code      | Threat (E)  | Environmental (CR/IR/AR/M*) |
  # |-----------|-------------|-----------------------------|
  # | CVSS-B    | unset / X   | unset / X                   |
  # | CVSS-BT   | set         | unset / X                   |
  # | CVSS-BE   | unset / X   | set                         |
  # | CVSS-BTE  | set         | set                         |
  #
  # Supplemental metrics (S, AU, R, V, RE, U) are informational and
  # never change the nomenclature.
  enum Nomenclature
    Base                    # CVSS-B
    BaseThreat              # CVSS-BT
    BaseEnvironmental       # CVSS-BE
    BaseThreatEnvironmental # CVSS-BTE

    # Spec-defined label string ("CVSS-B", "CVSS-BT", …). Overrides the
    # default `Enum#to_s` which would otherwise return the member name.
    def to_s : String
      case self
      in Base                    then "CVSS-B"
      in BaseThreat              then "CVSS-BT"
      in BaseEnvironmental       then "CVSS-BE"
      in BaseThreatEnvironmental then "CVSS-BTE"
      end
    end

    def to_s(io : IO) : Nil
      io << to_s
    end
  end

  # CVSS v4.0 vector.
  #
  # ```
  # vec = CVSS::V4::Vector.parse("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N")
  # vec.base_score # => 9.3
  # vec.severity   # => CVSS::Severity::Critical
  # ```
  class Vector < CVSS::Vector
    # Canonical metric ordering used by `to_s`. Matches the FIRST calculator.
    METRIC_ORDER = %w[
      AV AC AT PR UI VC VI VA SC SI SA
      E
      CR IR AR
      MAV MAC MAT MPR MUI MVC MVI MVA MSC MSI MSA
      S AU R V RE U
    ]

    private METRIC_POSITION = METRIC_ORDER.each_with_index.to_h

    BASE_REQUIRED = %w[AV AC AT PR UI VC VI VA SC SI SA]
    # Resolve these names once. Scoring consults each base metric repeatedly.
    private MODIFIED_NAMES = BASE_REQUIRED.to_h { |key| {key, "M" + key} }

    # Base
    getter av : AttackVector
    getter ac : AttackComplexity
    getter at : AttackRequirements
    getter pr : PrivilegesRequired
    getter ui : UserInteraction
    getter vc : VulnerableImpact
    getter vi : VulnerableImpact
    getter va : VulnerableImpact
    getter sc : SubsequentImpact
    getter si : SubsequentImpact
    getter sa : SubsequentImpact

    # Threat
    getter e : ExploitMaturity?

    # Environmental — Security Requirements
    getter cr : SecurityRequirement?
    getter ir : SecurityRequirement?
    getter ar : SecurityRequirement?

    # Environmental — Modified base
    getter mav : ModifiedAttackVector?
    getter mac : ModifiedAttackComplexity?
    getter mat : ModifiedAttackRequirements?
    getter mpr : ModifiedPrivilegesRequired?
    getter mui : ModifiedUserInteraction?
    getter mvc : ModifiedVulnerableImpact?
    getter mvi : ModifiedVulnerableImpact?
    getter mva : ModifiedVulnerableImpact?
    getter msc : ModifiedSubsequentConfidentiality?
    getter msi : ModifiedSubsequentIntegrity?
    getter msa : ModifiedSubsequentAvailability?

    # Supplemental (informational only)
    getter s : Safety?
    getter au : Automatable?
    getter r : Recovery?
    getter v : ValueDensity?
    getter re : ResponseEffort?
    getter u : ProviderUrgency?

    def version : String
      "4.0"
    end

    def initialize(
      @av : AttackVector,
      @ac : AttackComplexity,
      @at : AttackRequirements,
      @pr : PrivilegesRequired,
      @ui : UserInteraction,
      @vc : VulnerableImpact,
      @vi : VulnerableImpact,
      @va : VulnerableImpact,
      @sc : SubsequentImpact,
      @si : SubsequentImpact,
      @sa : SubsequentImpact,
      @e : ExploitMaturity? = nil,
      @cr : SecurityRequirement? = nil,
      @ir : SecurityRequirement? = nil,
      @ar : SecurityRequirement? = nil,
      @mav : ModifiedAttackVector? = nil,
      @mac : ModifiedAttackComplexity? = nil,
      @mat : ModifiedAttackRequirements? = nil,
      @mpr : ModifiedPrivilegesRequired? = nil,
      @mui : ModifiedUserInteraction? = nil,
      @mvc : ModifiedVulnerableImpact? = nil,
      @mvi : ModifiedVulnerableImpact? = nil,
      @mva : ModifiedVulnerableImpact? = nil,
      @msc : ModifiedSubsequentConfidentiality? = nil,
      @msi : ModifiedSubsequentIntegrity? = nil,
      @msa : ModifiedSubsequentAvailability? = nil,
      @s : Safety? = nil,
      @au : Automatable? = nil,
      @r : Recovery? = nil,
      @v : ValueDensity? = nil,
      @re : ResponseEffort? = nil,
      @u : ProviderUrgency? = nil,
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
      unless VectorString.prefix_version(raw)
        raise ParseError.new("CVSS v4 vector must start with 'CVSS:4.0/'")
      end

      body = VectorString.strip_prefix(raw, {"4.0"})
      raise ParseError.new("missing metrics after prefix") if body.empty?

      pairs = VectorString.split_metrics(body, max_metrics: METRIC_ORDER.size)
      values = Hash(String, String).new(initial_capacity: Math.min(pairs.size, METRIC_ORDER.size))
      previous = -1
      ordered = true
      unknown = nil

      pairs.each do |key, value|
        if values.has_key?(key)
          raise ParseError.new("duplicate metric '#{key}'")
        end
        values[key] = value
        if position = METRIC_POSITION[key]?
          ordered = false if position < previous
          previous = position
        else
          (unknown ||= [] of String) << key
        end
      end

      # Unknown keys are reported first: a typo'd metric is also a missing
      # one, and "missing AV" is a confusing way to say "AW is not a metric".
      # v1/v2/v3 reach the same conclusion by rejecting an unknown key from
      # inside their metric loop; v4 collects its metrics first, so it needs
      # the explicit ordering. The wording still differs — v4 names every
      # unknown key, the others stop at the first.
      if unknown
        raise ParseError.new("unknown CVSS v4 metric(s): #{unknown.join(", ")}")
      end

      unless BASE_REQUIRED.all? { |key| values.has_key?(key) }
        missing = BASE_REQUIRED.reject { |key| values.has_key?(key) }
        raise ParseError.new("missing required base metric(s): #{missing.join(", ")}")
      end

      # Only build the canonical key list for a diagnostic.
      unless ordered
        ordered_keys = METRIC_ORDER.select { |key| values.has_key?(key) }
        raise ParseError.new("CVSS v4 metrics must be in canonical order: #{ordered_keys.join("/")}")
      end

      new(
        av: AttackVector.parse(values["AV"]),
        ac: AttackComplexity.parse(values["AC"]),
        at: AttackRequirements.parse(values["AT"]),
        pr: PrivilegesRequired.parse(values["PR"]),
        ui: UserInteraction.parse(values["UI"]),
        vc: VulnerableImpact.parse(values["VC"]),
        vi: VulnerableImpact.parse(values["VI"]),
        va: VulnerableImpact.parse(values["VA"]),
        sc: SubsequentImpact.parse(values["SC"]),
        si: SubsequentImpact.parse(values["SI"]),
        sa: SubsequentImpact.parse(values["SA"]),
        e: values["E"]?.try { |s| ExploitMaturity.parse(s) },
        cr: values["CR"]?.try { |s| SecurityRequirement.parse(s) },
        ir: values["IR"]?.try { |s| SecurityRequirement.parse(s) },
        ar: values["AR"]?.try { |s| SecurityRequirement.parse(s) },
        mav: values["MAV"]?.try { |s| ModifiedAttackVector.parse(s) },
        mac: values["MAC"]?.try { |s| ModifiedAttackComplexity.parse(s) },
        mat: values["MAT"]?.try { |s| ModifiedAttackRequirements.parse(s) },
        mpr: values["MPR"]?.try { |s| ModifiedPrivilegesRequired.parse(s) },
        mui: values["MUI"]?.try { |s| ModifiedUserInteraction.parse(s) },
        mvc: values["MVC"]?.try { |s| ModifiedVulnerableImpact.parse(s) },
        mvi: values["MVI"]?.try { |s| ModifiedVulnerableImpact.parse(s) },
        mva: values["MVA"]?.try { |s| ModifiedVulnerableImpact.parse(s) },
        msc: values["MSC"]?.try { |s| ModifiedSubsequentConfidentiality.parse(s) },
        msi: values["MSI"]?.try { |s| ModifiedSubsequentIntegrity.parse(s) },
        msa: values["MSA"]?.try { |s| ModifiedSubsequentAvailability.parse(s) },
        s: values["S"]?.try { |s| Safety.parse(s) },
        au: values["AU"]?.try { |s| Automatable.parse(s) },
        r: values["R"]?.try { |s| Recovery.parse(s) },
        v: values["V"]?.try { |s| ValueDensity.parse(s) },
        re: values["RE"]?.try { |s| ResponseEffort.parse(s) },
        u: values["U"]?.try { |s| ProviderUrgency.parse(s) },
      )
    end

    protected def metric_order : Array(String)
      METRIC_ORDER
    end

    protected def not_defined_code : String
      "X"
    end

    # Note that the supplemental metric `U` (Provider Urgency) keeps its
    # full word value ("Clear" / "Green" / "Amber" / "Red") rather than a
    # single letter — that is the spec's own vector syntax for it.
    def metric_code?(name : String) : String?
      case name
      when "AV"  then @av.code
      when "AC"  then @ac.code
      when "AT"  then @at.code
      when "PR"  then @pr.code
      when "UI"  then @ui.code
      when "VC"  then @vc.code
      when "VI"  then @vi.code
      when "VA"  then @va.code
      when "SC"  then @sc.code
      when "SI"  then @si.code
      when "SA"  then @sa.code
      when "E"   then @e.try(&.code)
      when "CR"  then @cr.try(&.code)
      when "IR"  then @ir.try(&.code)
      when "AR"  then @ar.try(&.code)
      when "MAV" then @mav.try(&.code)
      when "MAC" then @mac.try(&.code)
      when "MAT" then @mat.try(&.code)
      when "MPR" then @mpr.try(&.code)
      when "MUI" then @mui.try(&.code)
      when "MVC" then @mvc.try(&.code)
      when "MVI" then @mvi.try(&.code)
      when "MVA" then @mva.try(&.code)
      when "MSC" then @msc.try(&.code)
      when "MSI" then @msi.try(&.code)
      when "MSA" then @msa.try(&.code)
      when "S"   then @s.try(&.code)
      when "AU"  then @au.try(&.code)
      when "R"   then @r.try(&.code)
      when "V"   then @v.try(&.code)
      when "RE"  then @re.try(&.code)
      when "U"   then @u.try(&.code)
      else            raise CVSS::Error.new("unknown CVSS v4 metric '#{name}'")
      end
    end

    # Mirror of the JS `m()` function — applies X-defaults and Modified
    # overrides when the score algorithm asks for an effective metric value.
    def effective_code(name : String) : String
      raw = metric_value(name)

      # Threat & Security Requirement worst-case defaults
      return "A" if name == "E" && raw == "X"
      return "H" if {"CR", "IR", "AR"}.includes?(name) && raw == "X"

      # Modified-overrides: only when "M<name>" is itself a base metric we track.
      if modified_name = MODIFIED_NAMES[name]?
        modified = metric_value(modified_name)
        return modified unless modified == "X"
      end

      raw
    end

    def_equals_and_hash @av, @ac, @at, @pr, @ui,
      @vc, @vi, @va, @sc, @si, @sa,
      @e, @cr, @ir, @ar,
      @mav, @mac, @mat, @mpr, @mui,
      @mvc, @mvi, @mva, @msc, @msi, @msa,
      @s, @au, @r, @v, @re, @u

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
      !@ui.none?
    end

    # Vulnerable system has any non-None impact.
    def impacts_confidentiality? : Bool
      !@vc.none?
    end

    def impacts_integrity? : Bool
      !@vi.none?
    end

    def impacts_availability? : Bool
      !@va.none?
    end

    # Subsequent system has any non-None impact (any of SC/SI/SA != N).
    def impacts_subsequent_system? : Bool
      !@sc.none? || !@si.none? || !@sa.none?
    end

    # Public scoring API

    def base_score : Float64
      Score.score(self)
    end

    # In v4.0 the single score *is* the threat/environmental-aware score
    # (Threat metrics are part of the macro-vector). We expose aliases for
    # API symmetry with the v3 vector class.
    def threat_score : Float64
      base_score
    end

    def environmental_score : Float64
      base_score
    end

    # `temporal_score` is what v2.0 and v3.x call the metric group v4.0
    # renamed to *Threat*, so it is an alias of `threat_score`. Keeping it
    # here is what lets `temporal_score` be called on a `CVSS::Vector` of
    # unknown version — Crystal resolves a method on an abstract type only
    # when *every* subclass answers it.
    def temporal_score : Float64
      threat_score
    end

    def severity : Severity
      severity_for(base_score)
    end

    protected def severity_for(score : Float64) : Severity
      Severity.from_score(score)
    end

    # Threat / environmental severity ratings. Like the score aliases above
    # these collapse onto the single v4.0 rating; they exist so callers can
    # use the same `*_severity` accessors the v2 and v3 vectors expose.
    def threat_severity : Severity
      severity
    end

    def environmental_severity : Severity
      severity
    end

    def temporal_severity : Severity
      threat_severity
    end

    # The 6-character MacroVector this vector falls into. Concatenates
    # `EQ1 EQ2 EQ3 EQ4 EQ5 EQ6` digits as defined in the CVSS v4.0 spec.
    #
    # ```
    # CVSS::V4::Vector.parse("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N").macro_vector
    # # => "000200"
    # ```
    def macro_vector : String
      Score.macro_vector(self)
    end

    # Vector nomenclature per CVSS v4.0 spec §6 — classifies the vector by
    # which optional metric groups are populated (Base only, +Threat,
    # +Environmental, or both).
    #
    # ```
    # vec = CVSS::V4::Vector.parse("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N")
    # vec.nomenclature.to_s  # => "CVSS-B"
    # vec.nomenclature.base? # => true
    # ```
    def nomenclature : Nomenclature
      t = threat_set?
      e = environmental_set?
      if t && e
        Nomenclature::BaseThreatEnvironmental
      elsif t
        Nomenclature::BaseThreat
      elsif e
        Nomenclature::BaseEnvironmental
      else
        Nomenclature::Base
      end
    end

    # True when the Threat metric group has a meaningful value (E set and not X).
    def threat_set? : Bool
      meaningful?(@e)
    end

    # True when any Environmental metric (Security Requirements or Modified base)
    # carries a meaningful (non-X) value.
    def environmental_set? : Bool
      meaningful?(@cr) || meaningful?(@ir) || meaningful?(@ar) ||
        meaningful?(@mav) || meaningful?(@mac) || meaningful?(@mat) ||
        meaningful?(@mpr) || meaningful?(@mui) ||
        meaningful?(@mvc) || meaningful?(@mvi) || meaningful?(@mva) ||
        meaningful?(@msc) || meaningful?(@msi) || meaningful?(@msa)
    end

    private def meaningful?(metric) : Bool
      !metric.nil? && !metric.not_defined?
    end

    # Serialization

    def to_s(io : IO) : Nil
      io << "CVSS:4.0"
      write_metrics(io, separator_before_first: true)
    end
  end
end
