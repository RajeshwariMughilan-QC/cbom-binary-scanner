# Execution-truth fixture for the Ruby rules (dossier 0034): every crypto call here runs under
# truth_hook.rb, which records the arguments Ruby really passes (truth.json). The scanner must
# report those values and no others (tests/_internal/scripts/test_ruby_truth.py).
require "openssl"
require "digest"

module Vault
  KEY_BITS = 1024 * 3
  CIPHER = "aes-256-" + "gcm"

  def self.keys
    OpenSSL::PKey::RSA.new(KEY_BITS)
    OpenSSL::PKey::RSA.generate(2048)
    OpenSSL::PKey::EC.generate("prime256v1")
  end

  def self.symmetric
    cipher = OpenSSL::Cipher.new(CIPHER)
    cipher.encrypt
    cipher.key = OpenSSL::Random.random_bytes(32)
    cipher.iv_len = 12
    OpenSSL::Digest.new("SHA384").digest("data")
    OpenSSL::Digest::SHA512.hexdigest("data")
    Digest::SHA256.hexdigest("data")
    OpenSSL::HMAC.hexdigest("SHA256", "key", "data")
  end

  def self.kdf
    OpenSSL::KDF.pbkdf2_hmac("pw", salt: "saltsaltsaltsalt", iterations: 600_000, length: 32, hash: "sha256")
    OpenSSL::KDF.scrypt("pw", salt: "saltsaltsaltsalt", N: 2**14, r: 8, p: 2, length: 64)
    OpenSSL::KDF.hkdf("ikm", salt: "salt", info: "info", length: 48, hash: "SHA384")
    OpenSSL::PKCS5.pbkdf2_hmac("pw", "saltsaltsaltsalt", 210_000, 64, "sha512")
  end

  def self.rsa
    key = OpenSSL::PKey::RSA.generate(2048)
    sealed = key.public_encrypt("secret", OpenSSL::PKey::RSA::PKCS1_OAEP_PADDING)
    key.private_decrypt(sealed, OpenSSL::PKey::RSA::PKCS1_OAEP_PADDING)
    key.sign(OpenSSL::Digest.new("SHA256"), "message")
    key.sign_pss("SHA384", "message", salt_length: :digest, mgf1_hash: "SHA384")
  end

  def self.tls
    ctx = OpenSSL::SSL::SSLContext.new
    ctx.min_version = :TLS1_2
    ctx.max_version = OpenSSL::SSL::TLS1_3_VERSION
    ctx.ciphers = "ECDHE-RSA-AES128-GCM-SHA256"
  end
end

if $PROGRAM_NAME == __FILE__ || ENV["VAULT_RUN"]
  Vault.keys
  Vault.symmetric
  Vault.kdf
  Vault.rsa
  Vault.tls
end
