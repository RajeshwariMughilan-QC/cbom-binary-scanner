# Records the arguments each watched crypto call really receives, with its caller's line, into
# truth.json: `ruby truth_hook.rb` (the official ruby:3.3 image). A module prepended to each
# watched class records the arguments and calls the original. Not loaded by the scanner.
require "openssl"
require "digest"
require "json"

TRUTH = []
FIXTURE = File.expand_path("app/lib/vault.rb", __dir__)

def plain(value)
  case value
  when String then value.valid_encoding? && value.ascii_only? ? value : nil
  when Integer, true, false, nil then value
  when Symbol then { "symbol" => value.to_s }
  when Hash then value.transform_keys(&:to_s).transform_values { |v| plain(v) }
  when OpenSSL::Digest then { "digest" => value.name }
  end
end

def record(api, args, kwargs = {})
  at = caller_locations.find { |l| l.absolute_path == FIXTURE }
  return unless at
  TRUTH << { "api" => api, "file" => "vault.rb", "line" => at.lineno,
             "args" => args.map { |a| plain(a) },
             "kwargs" => kwargs.transform_keys(&:to_s).transform_values { |v| plain(v) } }
end

def watch(owner, methods, label, singleton: false)
  target = singleton ? owner.singleton_class : owner
  hook = Module.new do
    methods.each do |name|
      define_method(name) do |*args, **kwargs, &block|
        record("#{label}#{name}", args, kwargs)
        kwargs.empty? ? super(*args, &block) : super(*args, **kwargs, &block)
      end
    end
  end
  target.prepend(hook)
end

watch(OpenSSL::PKey::RSA, %i[new generate], "OpenSSL::PKey::RSA.", singleton: true)
watch(OpenSSL::PKey::EC, %i[generate], "OpenSSL::PKey::EC.", singleton: true)
watch(OpenSSL::Cipher, %i[new], "OpenSSL::Cipher.", singleton: true)
watch(OpenSSL::Cipher, %i[iv_len= auth_tag_len=], "OpenSSL::Cipher.new#")
watch(OpenSSL::Digest, %i[new], "OpenSSL::Digest.", singleton: true)
watch(OpenSSL::Digest::SHA512, %i[hexdigest], "OpenSSL::Digest::SHA512.", singleton: true)
watch(Digest::SHA256, %i[hexdigest], "Digest::SHA256.", singleton: true)
watch(OpenSSL::HMAC, %i[hexdigest], "OpenSSL::HMAC.", singleton: true)
watch(OpenSSL::KDF, %i[pbkdf2_hmac scrypt hkdf], "OpenSSL::KDF.", singleton: true)
watch(OpenSSL::PKCS5, %i[pbkdf2_hmac], "OpenSSL::PKCS5.", singleton: true)
watch(OpenSSL::PKey::RSA, %i[public_encrypt private_decrypt sign sign_pss], "OpenSSL::PKey::RSA#")
watch(OpenSSL::SSL::SSLContext, %i[min_version= max_version= ciphers=], "OpenSSL::SSL::SSLContext.new#")

at_exit { File.write(File.join(__dir__, "truth.json"), JSON.pretty_generate(TRUTH) + "\n") }
ENV["VAULT_RUN"] = "1"
require FIXTURE
