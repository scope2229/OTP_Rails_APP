require "test_helper"

class EncryptionKeyTest < ActiveSupport::TestCase
  def setup
    @account = accounts(:one)
    @valid_v1_key = {
      public_key_b64: Base64.urlsafe_encode64(SecureRandom.random_bytes(32), padding: false),
      enc_private_key_b64: Base64.urlsafe_encode64(SecureRandom.random_bytes(48), padding: false),
      enc_nonce_b64: Base64.urlsafe_encode64(SecureRandom.random_bytes(24), padding: false),
      kdf_salt_b64: Base64.urlsafe_encode64(SecureRandom.random_bytes(16), padding: false),
      kdf_params: { "opslimit" => 3, "memlimit" => 67108864, "alg" => 2 },
      version: 1
    }

    @valid_v2_key = @valid_v1_key.merge(
      pq_public_key_b64: Base64.urlsafe_encode64(SecureRandom.random_bytes(1568), padding: false),
      pq_enc_private_key_b64: Base64.urlsafe_encode64(SecureRandom.random_bytes(64), padding: false),
      pq_enc_nonce_b64: Base64.urlsafe_encode64(SecureRandom.random_bytes(24), padding: false),
      version: 2
    )
  end

  test "valid v1 encryption key" do
    key = @account.build_personal_key(@valid_v1_key)
    assert key.valid?, key.errors.full_messages.join(", ")
    assert key.classical_key?
    refute key.hybrid_key?
  end

  test "valid v2 encryption key" do
    key = @account.build_personal_key(@valid_v2_key)
    assert key.valid?, key.errors.full_messages.join(", ")
    assert key.hybrid_key?
    refute key.classical_key?
  end

  test "requires public key" do
    key = @account.build_personal_key(@valid_v1_key.except(:public_key_b64))
    refute key.valid?
    assert_includes key.errors[:public_key_b64], "can't be blank"
  end

  test "validates public key is 32 bytes" do
    key = @account.build_personal_key(@valid_v1_key.merge(
      public_key_b64: Base64.urlsafe_encode64(SecureRandom.random_bytes(31), padding: false)
    ))
    refute key.valid?
    assert_includes key.errors[:public_key_b64], "must be 32 bytes (got 31)"
  end

  test "validates pq public key is 1568 bytes for v2" do
    key = @account.build_personal_key(@valid_v2_key.merge(
      pq_public_key_b64: Base64.urlsafe_encode64(SecureRandom.random_bytes(100), padding: false)
    ))
    refute key.valid?
    assert_includes key.errors[:pq_public_key_b64], "must be 1568 bytes for Kyber-1024 (got 100)"
  end

  test "validates nonce is 24 bytes" do
    key = @account.build_personal_key(@valid_v1_key.merge(
      enc_nonce_b64: Base64.urlsafe_encode64(SecureRandom.random_bytes(20), padding: false)
    ))
    refute key.valid?
    assert_includes key.errors[:enc_nonce_b64], "must be 24 bytes (got 20)"
  end

  test "validates kdf salt is 16 bytes" do
    key = @account.build_personal_key(@valid_v1_key.merge(
      kdf_salt_b64: Base64.urlsafe_encode64(SecureRandom.random_bytes(12), padding: false)
    ))
    refute key.valid?
    assert_includes key.errors[:kdf_salt_b64], "must be 16 bytes (got 12)"
  end

  test "validates kdf_params structure" do
    key = @account.build_personal_key(@valid_v1_key.merge(
      kdf_params: { "opslimit" => 3 }
    ))
    refute key.valid?
    assert_includes key.errors[:kdf_params], "must include opslimit, memlimit, alg"
  end

  test "validates kdf_params ranges" do
    key = @account.build_personal_key(@valid_v1_key.merge(
      kdf_params: { "opslimit" => 0, "memlimit" => 67108864, "alg" => 2 }
    ))
    refute key.valid?
    assert_includes key.errors[:kdf_params], "opslimit must be between 1 and 100"
  end

  test "validates version is 1 or 2" do
    key = @account.build_personal_key(@valid_v1_key.merge(version: 3))
    refute key.valid?
    assert_includes key.errors[:version], "is not included in the list"
  end

  test "v2 key requires pq fields" do
    key = @account.build_personal_key(@valid_v1_key.merge(version: 2))
    refute key.valid?
    assert_includes key.errors[:base], "Version 2 (hybrid) keys require post-quantum key fields"
  end

  test "v1 key should not have pq fields" do
    key = @account.build_personal_key(@valid_v2_key.merge(version: 1))
    refute key.valid?
    assert_includes key.errors[:base], "Version 1 (classical) keys should not have post-quantum key fields"
  end

  test "to_bundle_hash returns correct structure for v1" do
    key = @account.create_personal_key!(@valid_v1_key)
    bundle = key.to_bundle_hash

    assert_equal 1, bundle[:version]
    assert_equal @valid_v1_key[:public_key_b64], bundle[:publicKeyB64]
    assert_equal @valid_v1_key[:enc_private_key_b64], bundle[:encPrivateKeyB64]
    assert_equal @valid_v1_key[:enc_nonce_b64], bundle[:encNonceB64]
    assert_equal @valid_v1_key[:kdf_salt_b64], bundle[:kdfSaltB64]
    assert bundle[:kdfParams].present?
    assert_nil bundle[:pqPublicKeyB64]
  end

  test "to_bundle_hash returns correct structure for v2" do
    key = @account.create_personal_key!(@valid_v2_key)
    bundle = key.to_bundle_hash

    assert_equal 2, bundle[:version]
    assert_equal @valid_v2_key[:public_key_b64], bundle[:publicKeyB64]
    assert_equal @valid_v2_key[:pq_public_key_b64], bundle[:pqPublicKeyB64]
    assert_equal @valid_v2_key[:pq_enc_private_key_b64], bundle[:pqEncPrivateKeyB64]
    assert_equal @valid_v2_key[:pq_enc_nonce_b64], bundle[:pqEncNonceB64]
  end

  test "has recovery bundle association" do
    key = @account.create_personal_key!(@valid_v1_key)
    assert_respond_to key, :recovery_bundle
  end
end
