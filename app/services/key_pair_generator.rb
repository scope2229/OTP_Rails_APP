class KeyPairGenerator
  require "rbnacl"
  require "base64"

  # Use URL-safe, no-padding base64 consistently
  VARIANT = :urlsafe_nopadding

  class KeyGenerationError < StandardError; end

  def self.to_b64(data)
    Base64.urlsafe_encode64(data, padding: false)
  end

  def self.from_b64(data)
    Base64.urlsafe_decode64(data)
  end

  def self.create_key_bundle(password)
    # Generate key pair
    key_pair = RbNaCl::PrivateKey.generate
    public_key = key_pair.public_key
    private_key = key_pair

    # Derive KEK with Argon2id
    kdf_salt = RbNaCl::Random.random_bytes(RbNaCl::PasswordHash::Argon2::SALTBYTES)

    kdf_params = {
      opslimit: RbNaCl::PasswordHash::Argon2::OPSLIMIT_MODERATE,
      memlimit: RbNaCl::PasswordHash::Argon2::MEMLIMIT_MODERATE,
      alg: RbNaCl::PasswordHash::Argon2::ARGON2ID13
    }

    kek = RbNaCl::PasswordHash.argon2id(
      password: password,
      salt: kdf_salt,
      opslimit: kdf_params[:opslimit],
      memlimit: kdf_params[:memlimit],
      digest_size: 32
    )

    # Encrypt private key with KEK (XChaCha20-Poly1305)
    enc_nonce = RbNaCl::Random.random_bytes(RbNaCl::AEAD::XChaCha20Poly1305IETF.nonce_bytes)
    box = RbNaCl::AEAD::XChaCha20Poly1305IETF.new(kek)
    enc_private_key = box.encrypt(enc_nonce, private_key.to_bytes, "")

    # Generate recovery key and encrypt private key with it
    recovery_key = RbNaCl::Random.random_bytes(32)
    recovery_nonce = RbNaCl::Random.random_bytes(RbNaCl::AEAD::XChaCha20Poly1305IETF.nonce_bytes)
    recovery_box = RbNaCl::AEAD::XChaCha20Poly1305IETF.new(recovery_key)
    recovery_cipher = recovery_box.encrypt(recovery_nonce, private_key.to_bytes, "")

    # Convert recovery key to numeric code (you'll need to implement this)
    recovery_code = convert_key_to_numeric_code(recovery_key)

    bundle = {
      version: 1,
      public_key_b64: to_b64(public_key),
      enc_private_key_b64: to_b64(enc_private_key),
      enc_nonce_b64: to_b64(enc_nonce),
      kdf_salt_b64: to_b64(kdf_salt),
      kdf_params: kdf_params,
      recovery_cipher_b64: to_b64(recovery_cipher),
      recovery_nonce_b64: to_b64(recovery_nonce)
    }

    {
      bundle: bundle,
      recovery_key_b64: to_b64(recovery_key),
      recovery_code: recovery_code
    }
  rescue => e
    raise KeyGenerationError, "Failed to generate key bundle: #{e.message}"
  end

  def self.unlock_private_key_with_password(bundle, password)
    kek = RbNaCl::PasswordHash.argon2id(
      password: password,
      salt: from_b64(bundle[:kdf_salt_b64]),
      opslimit: bundle[:kdf_params][:opslimit],
      memlimit: bundle[:kdf_params][:memlimit],
      digest_size: 32
    )

    box = RbNaCl::AEAD::XChaCha20Poly1305IETF.new(kek)
    private_key_bytes = box.decrypt(
      from_b64(bundle[:enc_nonce_b64]),
      from_b64(bundle[:enc_private_key_b64]),
      ""
    )

    to_b64(private_key_bytes)
  rescue RbNaCl::CryptoError
    raise KeyGenerationError, "Invalid password or corrupted key bundle"
  end

  def self.verify_key_bundle_password(bundle, password)
    unlock_private_key_with_password(bundle, password)
    true
  rescue KeyGenerationError
    false
  end

  private

  # You'll need to implement this based on your mobile app's implementation
  def self.convert_key_to_numeric_code(key)
    # This should match your JavaScript implementation
    # For now, returning a simple hex representation
    key.unpack1("H*")
  end

  def self.convert_numeric_code_to_key(code)
    # Inverse of the above
    [code].pack("H*")
  end
end
