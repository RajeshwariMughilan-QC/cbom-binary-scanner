# Records the arguments each watched library call really receives, with its caller's line, into
# truth.json: `bundle exec ruby truth_hook.rb` (ruby:3.3, the gems in app/Gemfile.lock). A
# module prepended to each watched singleton class records the call when its direct caller is
# the fixture (a library calling itself is not recorded). Not loaded by the scanner.
require "json"
FIXTURE = File.expand_path("app/main.rb", __dir__)
TRUTH = []
$LOAD_PATH.unshift(File.dirname(FIXTURE))
require "jwt"
require "bcrypt"
require "rbnacl"

def plain(value)
  case value
  when String then value.valid_encoding? && value.ascii_only? ? value : nil
  when Integer, true, false, nil then value
  when Hash then value.transform_keys(&:to_s).transform_values { |v| plain(v) }
  end
end

def watch(owner, methods, label)
  hook = Module.new do
    methods.each do |name|
      define_method(name) do |*args, **kwargs, &block|
        at = caller_locations(1, 1).first
        if at&.absolute_path == FIXTURE
          TRUTH << { "api" => "#{label}.#{name}", "line" => at.lineno,
                     "args" => args.map { |a| plain(a) },
                     "kwargs" => kwargs.transform_keys(&:to_s).transform_values { |v| plain(v) } }
        end
        kwargs.empty? ? super(*args, &block) : super(*args, **kwargs, &block)
      end
    end
  end
  owner.singleton_class.prepend(hook)
end

watch(JWT, %i[encode], "JWT")
watch(BCrypt::Password, %i[create], "BCrypt::Password")
watch(BCrypt::Engine, %i[generate_salt], "BCrypt::Engine")
watch(RbNaCl::PasswordHash, %i[scrypt argon2id argon2i], "RbNaCl::PasswordHash")
watch(RbNaCl::SecretBox, %i[new], "RbNaCl::SecretBox")
watch(RbNaCl::Box, %i[new], "RbNaCl::Box")
watch(RbNaCl::SigningKey, %i[generate], "RbNaCl::SigningKey")
at_exit { File.write(File.join(__dir__, "truth.json"), JSON.pretty_generate(TRUTH) + "\n") }
load FIXTURE
