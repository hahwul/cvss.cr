require "../src/cvss"

# Change one metric at a time so a renamed enum value or missing mapping
# fails the schema check even when it is absent from a typical base vector.
private def examples(base : String, metrics : Array(String), combined : String)
  inputs = Set{base, combined}
  metrics.each do |metric|
    name, codes = metric.split(':')
    codes.split(',').each do |code|
      parts = base.split('/')
      token = "#{name}:#{code}"
      if index = parts.index(&.starts_with?("#{name}:"))
        parts[index] = token
      else
        parts << token
      end
      inputs << parts.join('/')
    end
  end

  inputs.each_with_index do |input, i|
    vector = CVSS.parse(input)
    File.write(File.join(ARGV.first, "#{vector.version}-#{i}.json"), vector.to_cve_json)
  end
end

examples("AV:N/AC:L/Au:N/C:P/I:P/A:P", %w[
  AV:N,A,L AC:L,M,H Au:M,S,N C:N,P,C I:N,P,C A:N,P,C
  E:U,POC,F,H,ND RL:OF,TF,W,U,ND RC:UC,UR,C,ND CDP:N,L,LM,MH,H,ND TD:N,L,M,H,ND
  CR:L,M,H,ND IR:L,M,H,ND AR:L,M,H,ND
], "AV:N/AC:L/Au:N/C:C/I:C/A:C/E:F/RL:OF/RC:C/CDP:LM/TD:H/CR:H/IR:M/AR:L")

%w[3.0 3.1].each do |version|
  base = "CVSS:#{version}/AV:N/AC:L/PR:N/UI:N/S:U/C:H/I:H/A:H"
  examples(base, %w[
    AV:N,A,L,P AC:L,H PR:N,L,H UI:N,R S:U,C C:N,L,H I:N,L,H A:N,L,H
    E:X,U,P,F,H RL:X,O,T,W,U RC:X,U,R,C CR:X,L,M,H IR:X,L,M,H AR:X,L,M,H
    MAV:X,N,A,L,P MAC:X,L,H MPR:X,N,L,H MUI:X,N,R MS:X,U,C MC:X,N,L,H MI:X,N,L,H MA:X,N,L,H
  ], "#{base}/E:F/CR:H")
end

examples("CVSS:4.0/AV:N/AC:L/AT:N/PR:N/UI:N/VC:H/VI:H/VA:H/SC:N/SI:N/SA:N", %w[
  AV:N,A,L,P AC:L,H AT:N,P PR:N,L,H UI:N,P,A VC:H,L,N VI:H,L,N VA:H,L,N SC:H,L,N SI:H,L,N SA:H,L,N
  E:X,A,P,U CR:X,H,M,L IR:X,H,M,L AR:X,H,M,L MAV:X,N,A,L,P MAC:X,L,H MAT:X,N,P MPR:X,N,L,H MUI:X,N,P,A
  MVC:X,N,L,H MVI:X,N,L,H MVA:X,N,L,H MSC:X,N,L,H MSI:X,N,L,H,S MSA:X,N,L,H,S
  S:X,N,P AU:X,N,Y R:X,A,U,I V:X,D,C RE:X,L,M,H U:X,Clear,Green,Amber,Red
], "CVSS:4.0/AV:A/AC:L/AT:P/PR:N/UI:P/VC:H/VI:L/VA:N/SC:N/SI:N/SA:L/E:P/CR:X/MAV:A/MSC:N/MSI:S/MSA:N/S:P/AU:Y/R:I/V:C/RE:M/U:Amber")
