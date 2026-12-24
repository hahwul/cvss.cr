require "json"

# JSON serialization for CVSS vectors.
#
# `Vector#to_json` emits the CVSS object FIRST's JSON schemas define
# (https://www.first.org/cvss/cvss-v2.0.json, -v3.0, -v3.1, -v4.0) — the
# shape of NVD's `cvssData` and of a CVE JSON 5 `cvssV2_0`..`cvssV4_0`.
# Besides the scores, every metric the vector carries is spelled out under
# the schema's property name and enum value (`attackVector: "NETWORK"`).
# A metric is emitted exactly when it appears in `vectorString`: an explicit
# `X` / `ND` becomes `"NOT_DEFINED"`, as NVD does, and an omitted one is
# left out, so the object never claims more than the vector says.
#
# ```json
# {
#   "version": "3.1",
#   "vectorString": "CVSS:3.1/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H",
#   "baseScore": 9.8,
#   "baseSeverity": "CRITICAL",
#   "exploitabilityScore": 3.9,
#   "impactScore": 5.9,
#   "attackVector": "NETWORK",
#   "attackComplexity": "LOW",
#   "privilegesRequired": "NONE",
#   "userInteraction": "NONE",
#   "scope": "UNCHANGED",
#   "confidentialityImpact": "HIGH",
#   "integrityImpact": "HIGH",
#   "availabilityImpact": "HIGH"
# }
# ```
#
# A few fields sit outside the FIRST schemas and are kept as extensions,
# which the v2.0 and v3.x schemas permit (they do not forbid additional
# properties): `baseSeverity`, `temporalSeverity` and
# `environmentalSeverity` on v2.0 (NVD's severity bands — the v2 guide
# defines none, and NVD puts `baseSeverity` beside `cvssData`, not in it),
# and `exploitabilityScore` / `impactScore` on v3.x (NVD carries those
# beside `cvssData` too). FIRST's v4.0 schema sets
# `unevaluatedProperties: false` and, as of Revision 2, defines no threat
# or environmental score, so a v4 object carries the schema's properties
# only — `macro_vector` and `nomenclature` are methods, not JSON fields.
# v1.0 has no FIRST schema; its object keeps the score fields alone.
#
# `CVSS.from_json(input)` accepts:
#   - A bare CVSS JSON object (`{"vectorString": "..."}`),
#   - An NVD-nested payload (`{"cvssData": {"vectorString": "..."}}`), or
#   - Any object or array with a `vectorString` somewhere inside it, which
#     covers a whole NVD API 2.0 response or CVE record unmodified — and a
#     bare list of them.
#
# and returns the parsed Vector. `CVSS.from_json_all(input)` returns every
# vector in the payload instead of just the first — an NVD record commonly
# scores one CVE under v2.0, v3.1 and v4.0 at once.
#
# Other JSON fields (baseScore, baseSeverity, etc.) are recomputed from the
# vectorString — they are never trusted from the input, so a tampered
# payload still produces a correctly-scored vector.
module CVSS
  abstract class Vector
    def to_json(json : ::JSON::Builder) : Nil
      json.object do
        write_json_fields(json)
      end
    end

    # Emits a CVE Record Format CVSS metric object without NVD extensions.
    # CVE JSON has no metric object for CVSS 1.0.
    def to_cve_json : String
      JSON.build { |json| to_cve_json(json) }
    end

    # Writes a metric object directly into an enclosing CVE record.
    def to_cve_json(json : ::JSON::Builder) : Nil
      raise CVSS::Error.new("CVE JSON does not support CVSS 1.0") if version == "1.0"
      json.object { write_json_fields(json, cve: true) }
    end

    # Subclasses extend this to add version-specific fields (sub-scores,
    # temporal/environmental scores, etc.) within the same JSON object.
    protected def write_json_fields(json : ::JSON::Builder, *, cve : Bool = false) : Nil
      json.field "version", version
      json.field "vectorString", to_s
      score = base_score
      json.field "baseScore", score
      json.field "baseSeverity", severity_label(severity_for(score)) unless cve && version == "2.0"
    end

    # Built-in vectors rate the score already computed for this object.
    # Preserve the original hook for custom Vector implementations.
    protected def severity_for(score : Float64) : Severity
      severity
    end

    protected def severity_label(s : Severity) : String
      s.to_s.upcase
    end

    # Writes each `{property, value}` pair whose metric the vector carries,
    # the value spelled as the schema's enum.
    protected def write_metric_fields(json : ::JSON::Builder, metrics : Tuple, *, cve : Bool = false) : Nil
      metrics.each do |name, value|
        json.field name, schema_enum(value, cve: cve) if value
      end
    end

    # The FIRST schema's spelling of a metric value: `AdjacentNetwork` →
    # `"ADJACENT_NETWORK"`, `NotDefined` → `"NOT_DEFINED"`.
    protected def schema_enum(value : Enum, *, cve : Bool = false) : String
      value.to_s.underscore.upcase
    end
  end

  # Read a Vector from a JSON string or IO.
  #
  # Two shapes are treated as the caller pointing straight at a CVSS object:
  # a `vectorString` at the top level, and one under `cvssData` (the
  # NVD/FIRST CVSS object shape). A malformed vector in either is an error —
  # the caller said that is the vector.
  #
  # Anything else is *searched*: the whole document is walked for a
  # `vectorString`, which is what lets a full NVD API 2.0 response or CVE
  # record work unmodified, since those bury the CVSS object several levels
  # down (`vulnerabilities[].cve.metrics.cvssMetricV31[].cvssData
  # .vectorString`). Because that is a search rather than a lookup, entries
  # it cannot use are skipped instead of raised on — a record can carry a
  # placeholder `""` or `null`, or a CVSS version this library does not
  # implement, right beside the vector the caller actually wants. The first
  # usable vector in document order wins.
  #
  # A payload commonly carries several — an NVD record usually scores a CVE
  # under v2.0, v3.1 *and* v4.0. Use `from_json_all` when you need all of
  # them, or want to pick by version yourself.
  # Pass max_bytes to limit raw input before decoding. Streams are left
  # open and consumed at most one byte beyond this limit.
  def self.from_json(input : String | IO, *, max_bytes : Int32? = nil) : Vector
    json = parse_json(input, max_bytes)

    # A scalar or null cannot hold a vector at any depth. Reject it by shape,
    # which says more than "no vectorString field" would.
    unless json.as_h? || json.as_a?
      raise ParseError.new("JSON payload must be a JSON object")
    end

    if vs = explicit_vector_string(json)
      return parse(vs)
    end

    first_error : Error? = nil
    vector : Vector? = nil
    visit_vector_strings(json) do |string|
      vector = parse(string)
      true
    rescue ex : Error
      first_error ||= ex
      false
    end
    result = vector
    return result if result

    # When all candidates fail, report the first one's parse error.
    error = first_error
    raise(error || ParseError.new("no vectorString field in JSON payload"))
  end

  # Every Vector in a JSON payload, in document order.
  #
  # Built for the NVD shapes that score one CVE several times over — an API
  # 2.0 response nests a `cvssData` object per CVSS version — where
  # `from_json` would hand back only the first.
  #
  # ```
  # vectors = CVSS.from_json_all(File.read("nvd_response.json"))
  # vectors.map(&.version)       # => ["4.0", "3.1", "2.0"]
  # vectors.max_by(&.base_score) # worst score across versions
  # ```
  #
  # Unlike `from_json`, a malformed or unsupported `vectorString` raises
  # rather than being skipped: a caller asking for *all* the vectors cannot
  # be handed a quietly short list. Values that are not strings at all are
  # still skipped — those are not vector strings to begin with. Returns an
  # empty array when the payload holds no `vectorString`.
  # Pass max_bytes to limit raw input before decoding. Streams are left
  # open and consumed at most one byte beyond this limit.
  def self.from_json_all(input : String | IO, *, max_bytes : Int32? = nil) : Array(Vector)
    json = parse_json(input, max_bytes)
    vectors = [] of Vector
    visit_vector_strings(json) do |string|
      vectors << parse(string)
      false
    end
    vectors
  end

  # Returns nil if any candidate fails or the JSON is malformed. An empty
  # array means the document decoded successfully and contained no vectors.
  # Invalid limit arguments and stream read errors still propagate.
  def self.from_json_all?(input : String | IO, *, max_bytes : Int32? = nil) : Array(Vector)?
    from_json_all(input, max_bytes: max_bytes)
  rescue Error | ::JSON::ParseException
    nil
  end

  # Non-raising `from_json` — returns nil when the input is not JSON, is
  # JSON of the wrong shape, carries no `vectorString`, or that string is
  # not a vector this library can parse.
  #
  # `from_json` itself lets `JSON::ParseException` through for input that
  # is not JSON at all (it pinpoints the offending line and column, which a
  # `CVSS::ParseError` could not), so a caller feeding it untrusted payloads
  # would otherwise have to rescue two unrelated exception hierarchies.
  #
  # ```
  # CVSS.from_json?(%({"vectorString": "CVSS:3.1/AV:N/…"})).try(&.base_score)
  # CVSS.from_json?("not-json") # => nil
  # ```
  # Pass max_bytes to limit raw input before decoding. Streams are left
  # open and consumed at most one byte beyond this limit.
  def self.from_json?(input : String | IO, *, max_bytes : Int32? = nil) : Vector?
    from_json(input, max_bytes: max_bytes)
  rescue Error | ::JSON::ParseException
    nil
  end

  # `JSON.parse`, with invalid UTF-8 in an `IO` payload reported as a
  # `ParseError`. Reading from an IO, the lexer decodes characters and
  # raises a bare `InvalidByteSequenceError` on a stray byte, which is
  # neither a `CVSS::Error` nor a `JSON::ParseException` and so would
  # escape `from_json?`. (A `String` payload never gets that far: its
  # bytes reach `parse`, which rejects them itself.)
  private def self.parse_json(input : String | IO, max_bytes : Int32?) : ::JSON::Any
    if max_bytes
      raise ArgumentError.new("max_bytes must be non-negative") if max_bytes < 0
      if input.is_a?(IO)
        buffer = IO::Memory.new
        IO.copy(input, buffer, max_bytes)
        if buffer.size == max_bytes && input.read_byte
          raise ParseError.new("JSON payload exceeds #{max_bytes} bytes")
        end
        input = buffer.rewind
      elsif input.bytesize > max_bytes
        raise ParseError.new("JSON payload exceeds #{max_bytes} bytes")
      end
    end
    ::JSON.parse(input)
  rescue ex : InvalidByteSequenceError
    raise ParseError.new("JSON payload is not valid UTF-8: #{ex.message}")
  end

  # The `vectorString` of a payload that *is* a CVSS object — top-level, or
  # wrapped in the `cvssData` key NVD and the FIRST schema use. Returns nil
  # when the payload is neither, leaving the caller to search it instead.
  #
  # A `cvssData` that is not an object is not a CVSS object either, so it
  # falls through to the search rather than aborting it.
  private def self.explicit_vector_string(json : ::JSON::Any) : String?
    # `JSON::Any#[]?` raises a bare `Exception` when the value it wraps is
    # not an object, so the payload is unwrapped with `as_h?` first.
    obj = json.as_h?
    return if obj.nil?

    if vs = obj["vectorString"]?
      return string_field(vs)
    end
    if nested = obj["cvssData"]?.try(&.as_h?)
      if vs = nested["vectorString"]?
        return string_field(vs)
      end
    end
    nil
  end

  # Visits string-valued vectorString fields in document order and stops
  # when the visitor returns true. Placeholder values such as null are skipped.
  private def self.visit_vector_strings(value : ::JSON::Any, &visitor : String -> Bool) : Bool
    if hash = value.as_h?
      hash.any? do |key, child|
        if key == "vectorString" && (string = child.as_s?)
          visitor.call(string)
        else
          visit_vector_strings(child, &visitor)
        end
      end
    elsif array = value.as_a?
      array.any? { |child| visit_vector_strings(child, &visitor) }
    else
      false
    end
  end

  # Coerce a `vectorString` JSON value to a String, raising `ParseError`
  # (never a raw TypeCastError) when it is null or a non-string type.
  private def self.string_field(value : ::JSON::Any) : String
    value.as_s? || raise ParseError.new("vectorString must be a string")
  end
end

module CVSS::V1
  class Vector < CVSS::Vector
    protected def write_json_fields(json : ::JSON::Builder, *, cve : Bool = false) : Nil
      super(json, cve: cve)
      if @e || @rl || @rc
        ts = temporal_score
        json.field "temporalScore", ts
        json.field "temporalSeverity", severity_label(Severity.from_v1_score(ts))
      end
      if @cdp || @td
        es = environmental_score
        json.field "environmentalScore", es
        json.field "environmentalSeverity", severity_label(Severity.from_v1_score(es))
      end
    end
  end
end

module CVSS::V2
  class Vector < CVSS::Vector
    protected def write_json_fields(json : ::JSON::Builder, *, cve : Bool = false) : Nil
      super(json, cve: cve)
      write_metric_fields(json, {
        {"accessVector", @av},
        {"accessComplexity", @ac},
        {"authentication", @au},
        {"confidentialityImpact", @c},
        {"integrityImpact", @i},
        {"availabilityImpact", @a},
        {"exploitability", @e},
        {"remediationLevel", @rl},
        {"reportConfidence", @rc},
        {"collateralDamagePotential", @cdp},
        {"targetDistribution", @td},
        {"confidentialityRequirement", @cr},
        {"integrityRequirement", @ir},
        {"availabilityRequirement", @ar},
      })
      if @e || @rl || @rc
        ts = temporal_score
        json.field "temporalScore", ts
        json.field "temporalSeverity", severity_label(Severity.from_v2_score(ts)) unless cve
      end
      if @cdp || @td || @cr || @ir || @ar
        es = environmental_score
        json.field "environmentalScore", es
        json.field "environmentalSeverity", severity_label(Severity.from_v2_score(es)) unless cve
      end
    end
  end
end

module CVSS::V3
  class Vector < CVSS::Vector
    protected def write_json_fields(json : ::JSON::Builder, *, cve : Bool = false) : Nil
      super(json, cve: cve)
      unless cve
        json.field "exploitabilityScore", CVSS.round1(exploitability_subscore)
        json.field "impactScore", CVSS.round1(impact_subscore)
      end
      write_metric_fields(json, {
        {"attackVector", @av},
        {"attackComplexity", @ac},
        {"privilegesRequired", @pr},
        {"userInteraction", @ui},
        {"scope", @s},
        {"confidentialityImpact", @c},
        {"integrityImpact", @i},
        {"availabilityImpact", @a},
        {"exploitCodeMaturity", @e},
        {"remediationLevel", @rl},
        {"reportConfidence", @rc},
        {"confidentialityRequirement", @cr},
        {"integrityRequirement", @ir},
        {"availabilityRequirement", @ar},
        {"modifiedAttackVector", @mav},
        {"modifiedAttackComplexity", @mac},
        {"modifiedPrivilegesRequired", @mpr},
        {"modifiedUserInteraction", @mui},
        {"modifiedScope", @ms},
        {"modifiedConfidentialityImpact", @mc},
        {"modifiedIntegrityImpact", @mi},
        {"modifiedAvailabilityImpact", @ma},
      })

      if @e || @rl || @rc
        ts = temporal_score
        json.field "temporalScore", ts
        json.field "temporalSeverity", severity_label(Severity.from_score(ts))
      end

      if any_environmental_metric?
        es = environmental_score
        json.field "environmentalScore", es
        json.field "environmentalSeverity", severity_label(Severity.from_score(es))
      end
    end

    private def any_environmental_metric? : Bool
      !(@cr.nil? && @ir.nil? && @ar.nil? &&
        @mav.nil? && @mac.nil? && @mpr.nil? && @mui.nil? && @ms.nil? &&
        @mc.nil? && @mi.nil? && @ma.nil?)
    end
  end
end

module CVSS::V4
  class Vector < CVSS::Vector
    protected def write_json_fields(json : ::JSON::Builder, *, cve : Bool = false) : Nil
      super(json, cve: cve)
      write_metric_fields(json, {
        {"attackVector", @av},
        {"attackComplexity", @ac},
        {"attackRequirements", @at},
        {"privilegesRequired", @pr},
        {"userInteraction", @ui},
        {"vulnConfidentialityImpact", @vc},
        {"vulnIntegrityImpact", @vi},
        {"vulnAvailabilityImpact", @va},
        {"subConfidentialityImpact", @sc},
        {"subIntegrityImpact", @si},
        {"subAvailabilityImpact", @sa},
        {"exploitMaturity", @e},
        {"confidentialityRequirement", @cr},
        {"integrityRequirement", @ir},
        {"availabilityRequirement", @ar},
        {"modifiedAttackVector", @mav},
        {"modifiedAttackComplexity", @mac},
        {"modifiedAttackRequirements", @mat},
        {"modifiedPrivilegesRequired", @mpr},
        {"modifiedUserInteraction", @mui},
        {"modifiedVulnConfidentialityImpact", @mvc},
        {"modifiedVulnIntegrityImpact", @mvi},
        {"modifiedVulnAvailabilityImpact", @mva},
        {"modifiedSubConfidentialityImpact", @msc},
        {"modifiedSubIntegrityImpact", @msi},
        {"modifiedSubAvailabilityImpact", @msa},
        {"Safety", @s},
        {"Automatable", @au},
        {"Recovery", @r},
        {"valueDensity", @v},
        {"vulnerabilityResponseEffort", @re},
        {"providerUrgency", @u},
      }, cve: cve)
    end

    # v4.0 spells three values differently from the generic mapping: `AV:A`
    # is `ADJACENT` (not v3's `ADJACENT_NETWORK`), `E:P` is
    # `PROOF_OF_CONCEPT`, and `N` on the modified subsequent-system metrics
    # is `NEGLIGIBLE` (spec §4.2; schema `modifiedSubCType` /
    # `modifiedSubIaType`), while unmodified `SC/SI/SA:N` stay `NONE`.
    protected def schema_enum(value : Enum, *, cve : Bool = false) : String
      case value
      when AttackVector::AdjacentNetwork, ModifiedAttackVector::AdjacentNetwork
        "ADJACENT"
      when ExploitMaturity::POC
        "PROOF_OF_CONCEPT"
      when ModifiedSubsequentConfidentiality::None,
           ModifiedSubsequentIntegrity::None,
           ModifiedSubsequentAvailability::None
        # The CVE Record Format uses NONE for these three properties.
        cve ? "NONE" : "NEGLIGIBLE"
      else
        super(value, cve: cve)
      end
    end
  end
end
