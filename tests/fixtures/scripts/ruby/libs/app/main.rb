# Execution-truth fixture for the Ruby library rules (dossier 0034, milestone 5): every call runs
# under ../truth_hook.rb, which records the arguments each library really receives
# (../truth.json). The scanner must report those values and no others
# (tests/_internal/scripts/test_ruby_library_truth.py).
require "jwt"
require "bcrypt"
require "rbnacl"

SECRET = "k" * 64
COST = 4 + 6

module Libs
  def self.tokens
    JWT.encode({ "sub" => "u" }, SECRET, "HS384")
    JWT.encode({ "sub" => "u" }, SECRET)
  end

  def self.passwords
    BCrypt::Password.create("pw", cost: COST)
    BCrypt::Engine.generate_salt(5)
    salt = RbNaCl::Random.random_bytes(RbNaCl::PasswordHash::SCrypt::SALTBYTES)
    RbNaCl::PasswordHash.scrypt("pw", salt, 2**19, 2**24, 32)
    salt16 = RbNaCl::Random.random_bytes(16)
    RbNaCl::PasswordHash.argon2id("pw", salt16, 3, 2**16 * 1024, 48)
    RbNaCl::PasswordHash.argon2i("pw", salt16, 4, 2**25, 32)
  end

  def self.boxes
    RbNaCl::SecretBox.new(RbNaCl::Random.random_bytes(32))
    RbNaCl::Box.new(RbNaCl::PrivateKey.generate.public_key, RbNaCl::PrivateKey.generate)
    RbNaCl::SigningKey.generate
  end
end

Libs.tokens
Libs.passwords
Libs.boxes
