require 'rbnacl'
require 'base64'

class EncryptionKeyGenerator
  # Constants matching mobile app's crypto parameters
  OPSLIMIT = RbNaCl::PasswordHash::Argon2::OPSLIMIT_INTERACTIVE
  MEMLIMIT = RbNaCl::PasswordHash::Argon2::MEMLIMIT_INTERACTIVE
  ALG = RbNaCl::PasswordHash::Argon2::ALG_ARGON2ID13
  VERSION = 1

  def self.generate(password)
    new(password).generate
  end

  def initialize(password)
    @password = password
  end

  def generate
    # Generate a new key pair
    private_key = RbNaCl::PrivateKey.generate
    public_key = private_key.public_key

    # Generate salt for KDF
    kdf_salt = RbNaCl::Random.random_bytes(RbNaCl::PasswordHash::Argon2::SALTBYTES)

    # Derive encryption key from password using Argon2
    derived_key = RbNaCl::PasswordHash.argon2(
      @password,
      kdf_salt,
      OPSLIMIT,
      MEMLIMIT,
      RbNaCl::SecretBox.key_bytes
    )

    # Generate nonce for encryption
    nonce = RbNaCl::Random.random_bytes(RbNaCl::SecretBox.nonce_bytes)

    # Encrypt the private key with the derived key
    secret_box = RbNaCl::SecretBox.new(derived_key)
    encrypted_private_key = secret_box.encrypt(nonce, private_key.to_bytes)

    {
      public_key_b64: Base64.strict_encode64(public_key.to_bytes),
      enc_private_key_b64: Base64.strict_encode64(encrypted_private_key),
      enc_nonce_b64: Base64.strict_encode64(nonce),
      kdf_salt_b64: Base64.strict_encode64(kdf_salt),
      kdf_params: {
        opslimit: OPSLIMIT,
        memlimit: MEMLIMIT,
        alg: ALG
      },
      version: VERSION
    }
  end
end
