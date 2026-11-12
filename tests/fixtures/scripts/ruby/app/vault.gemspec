# The fixture as a gem: `gem build vault.gemspec` (ruby:3.3) writes vault-1.0.0.gem, the
# independent check that a .gem's sources are read (dossier 0034).
Gem::Specification.new do |s|
  s.name = "vault"
  s.version = "1.0.0"
  s.summary = "Execution-truth fixture for the scanner's Ruby rules"
  s.authors = ["QClairVoyance"]
  s.files = ["lib/vault.rb"]
  s.license = "Nonstandard"
end
