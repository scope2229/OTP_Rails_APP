require "test_helper"

class EncryptionKeyGeneratorTest < ActiveSupport::TestCase
  def setup
    @password = "secure_encryption_password_123"
    @generator = EncryptionKeyGenerator.new(@password)
  end

  test "generates encryption key data with all required fields" do
    result = EncryptionKeyGenerator.generate(@password)

    assert_not_nil result[:public_key_b64]
    assert_not_nil result[:enc_private_key_b64]
    assert_not_nil result[:enc_nonce_b64]
    assert_not_nil result[:kdf_salt_b64]
    assert_not_nil result[:kdf_params]
    assert_equal 1, result[:version]
  end

  test "generates valid base64 encoded public key" do
    result = EncryptionKeyGenerator.generate(@password)

    assert_match(/\A[A-Za-z0-9_\-]+=*\z/, result[:public_key_b64])
    decoded = Base64.urlsafe_decode64(result[:public_key_b64])
    assert_equal RbNaCl::PublicKey::BYTES, decoded.bytesize
  end

  test "generates valid base64 encoded encrypted private key" do
    result = EncryptionKeyGenerator.generate(@password)

    assert_match(/\A[A-Za-z0-9_\-]+=*\z/, result[:enc_private_key_b64])
    decoded = Base64.urlsafe_decode64(result[:enc_private_key_b64])
    # Encrypted private key should be larger than the raw private key size
    assert_operator decoded.bytesize, :>, RbNaCl::PrivateKey::BYTES
  end

  test "generates valid base64 encoded nonce" do
    result = EncryptionKeyGenerator.generate(@password)

    assert_match(/\A[A-Za-z0-9_\-]+=*\z/, result[:enc_nonce_b64])
    decoded = Base64.urlsafe_decode64(result[:enc_nonce_b64])
    assert_equal RbNaCl::SecretBox.nonce_bytes, decoded.bytesize
  end

  test "generates valid base64 encoded KDF salt" do
    result = EncryptionKeyGenerator.generate(@password)

    assert_match(/\A[A-Za-z0-9_\-]+=*\z/, result[:kdf_salt_b64])
    decoded = Base64.urlsafe_decode64(result[:kdf_salt_b64])
    assert_equal RbNaCl::PasswordHash::Argon2::SALTBYTES, decoded.bytesize
  end

  test "includes correct KDF parameters" do
    result = EncryptionKeyGenerator.generate(@password)

    assert_equal RbNaCl::PasswordHash::Argon2::OPSLIMIT_INTERACTIVE, result[:kdf_params][:opslimit]
    assert_equal RbNaCl::PasswordHash::Argon2::MEMLIMIT_INTERACTIVE, result[:kdf_params][:memlimit]
    assert_equal RbNaCl::PasswordHash::Argon2::ALG_ARGON2ID13, result[:kdf_params][:alg]
  end

  test "generates different keys for different passwords" do
    result1 = EncryptionKeyGenerator.generate("password1")
    result2 = EncryptionKeyGenerator.generate("password2")

    assert_not_equal result1[:public_key_b64], result2[:public_key_b64]
    assert_not_equal result1[:enc_private_key_b64], result2[:enc_private_key_b64]
  end

  test "generates different keys for same password (due to random salt)" do
    result1 = EncryptionKeyGenerator.generate(@password)
    result2 = EncryptionKeyGenerator.generate(@password)

    # Public keys should be different because keypairs are randomly generated
    assert_not_equal result1[:public_key_b64], result2[:public_key_b64]
    # Salts should be different
    assert_not_equal result1[:kdf_salt_b64], result2[:kdf_salt_b64]
  end

  test "can decrypt private key with correct password" do
    result = EncryptionKeyGenerator.generate(@password)

    # Derive the key from password
    kdf_salt = Base64.urlsafe_decode64(result[:kdf_salt_b64])
    derived_key = RbNaCl::PasswordHash.argon2(
      @password,
      kdf_salt,
      result[:kdf_params][:opslimit],
      result[:kdf_params][:memlimit],
      RbNaCl::SecretBox.key_bytes
    )

    # Decrypt the private key
    nonce = Base64.urlsafe_decode64(result[:enc_nonce_b64])
    encrypted_private_key = Base64.urlsafe_decode64(result[:enc_private_key_b64])
    secret_box = RbNaCl::SecretBox.new(derived_key)

    # Should not raise an error
    assert_nothing_raised do
      decrypted = secret_box.decrypt(nonce, encrypted_private_key)
      assert_equal RbNaCl::PrivateKey::BYTES, decrypted.bytesize
    end
  end

  test "cannot decrypt private key with wrong password" do
    result = EncryptionKeyGenerator.generate(@password)
    wrong_password = "wrong_password"

    kdf_salt = Base64.urlsafe_decode64(result[:kdf_salt_b64])
    wrong_derived_key = RbNaCl::PasswordHash.argon2(
      wrong_password,
      kdf_salt,
      result[:kdf_params][:opslimit],
      result[:kdf_params][:memlimit],
      RbNaCl::SecretBox.key_bytes
    )

    nonce = Base64.urlsafe_decode64(result[:enc_nonce_b64])
    encrypted_private_key = Base64.urlsafe_decode64(result[:enc_private_key_b64])
    secret_box = RbNaCl::SecretBox.new(wrong_derived_key)

    # Should raise a CryptoError when trying to decrypt with wrong password
    assert_raises(RbNaCl::CryptoError) do
      secret_box.decrypt(nonce, encrypted_private_key)
    end
  end

  test "class method generate delegates to instance" do
    result = EncryptionKeyGenerator.generate(@password)

    assert_instance_of Hash, result
    assert result.key?(:public_key_b64)
  end
end
