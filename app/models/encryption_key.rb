class EncryptionKey < ApplicationRecord
  belongs_to :account
  has_one :recovery_bundle, dependent: :destroy

  BASE64_RE = /\A[A-Za-z0-9_\-]+={0,2}\z/

  validates :public_key_b64, presence: true, format: {with: BASE64_RE}, uniqueness: true
  validates :enc_private_key_b64, presence: true, format: {with: BASE64_RE}, uniqueness: true
  validates :enc_nonce_b64, presence: true, format: {with: BASE64_RE}
  validates :kdf_salt_b64, presence: true, format: {with: BASE64_RE}
  validates :kdf_params, presence: true
  validates :version, presence: true, inclusion: { in: [1, 2] }
  validates :account_id, presence: true

  # Post-quantum fields required for v2
  validates :pq_public_key_b64, presence: true, format: {with: BASE64_RE}, if: :hybrid_key?
  validates :pq_enc_private_key_b64, presence: true, format: {with: BASE64_RE}, if: :hybrid_key?
  validates :pq_enc_nonce_b64, presence: true, format: {with: BASE64_RE}, if: :hybrid_key?

  validate :kdf_params_schema
  validate :validate_key_sizes
  validate :validate_kdf_param_ranges
  validate :validate_version_consistency

  def to_bundle_hash
    base = {
      version: version,
      publicKeyB64: public_key_b64,
      encPrivateKeyB64: enc_private_key_b64,
      encNonceB64: enc_nonce_b64,
      kdfSaltB64: kdf_salt_b64,
      kdfParams: {
        opslimit: kdf_params["opslimit"],
        memlimit: kdf_params["memlimit"],
        alg: kdf_params["alg"]
      }
    }

    # Add post-quantum fields for v2 hybrid keys
    if hybrid_key?
      base.merge!({
        pqPublicKeyB64: pq_public_key_b64,
        pqEncPrivateKeyB64: pq_enc_private_key_b64,
        pqEncNonceB64: pq_enc_nonce_b64
      })
    end

    base
  end

  def hybrid_key?
    version == 2
  end

  def classical_key?
    version == 1
  end

  private

  def kdf_params_schema
    unless kdf_params.is_a?(Hash) &&
        kdf_params.key?("opslimit") &&
        kdf_params.key?("memlimit") &&
        kdf_params.key?("alg")
      errors.add(:kdf_params, "must include opslimit, memlimit, alg")
      return
    end

    %w[opslimit memlimit alg].each do |k|
      v = kdf_params[k]
      unless v.is_a?(Integer) && v >= 0
        errors.add(:kdf_params, "#{k} must be a non-negative integer")
      end
    end
  end

  def validate_key_sizes
    # NaCl/libsodium uses specific key sizes
    # crypto_box public key: 32 bytes
    # crypto_box private key: 32 bytes (encrypted, so will be larger with MAC)
    # nonce: 24 bytes for crypto_secretbox
    # salt: 16 bytes for crypto_pwhash
    # Kyber-1024 public key: 1568 bytes

    if public_key_b64.present?
      begin
        decoded = Base64.urlsafe_decode64(public_key_b64)
        unless decoded.length == 32
          errors.add(:public_key_b64, "must be 32 bytes (got #{decoded.length})")
        end
      rescue ArgumentError
        errors.add(:public_key_b64, "is not valid base64")
      end
    end

    if enc_nonce_b64.present?
      begin
        decoded = Base64.urlsafe_decode64(enc_nonce_b64)
        unless decoded.length == 24
          errors.add(:enc_nonce_b64, "must be 24 bytes (got #{decoded.length})")
        end
      rescue ArgumentError
        errors.add(:enc_nonce_b64, "is not valid base64")
      end
    end

    if kdf_salt_b64.present?
      begin
        decoded = Base64.urlsafe_decode64(kdf_salt_b64)
        unless decoded.length == 16
          errors.add(:kdf_salt_b64, "must be 16 bytes (got #{decoded.length})")
        end
      rescue ArgumentError
        errors.add(:kdf_salt_b64, "is not valid base64")
      end
    end

    # Validate post-quantum key sizes for v2
    if hybrid_key?
      if pq_public_key_b64.present?
        begin
          decoded = Base64.urlsafe_decode64(pq_public_key_b64)
          unless decoded.length == 1568
            errors.add(:pq_public_key_b64, "must be 1568 bytes for Kyber-1024 (got #{decoded.length})")
          end
        rescue ArgumentError
          errors.add(:pq_public_key_b64, "is not valid base64")
        end
      end

      if pq_enc_nonce_b64.present?
        begin
          decoded = Base64.urlsafe_decode64(pq_enc_nonce_b64)
          unless decoded.length == 24
            errors.add(:pq_enc_nonce_b64, "must be 24 bytes (got #{decoded.length})")
          end
        rescue ArgumentError
          errors.add(:pq_enc_nonce_b64, "is not valid base64")
        end
      end
    end
  end

  def validate_version_consistency
    if version == 2 && (pq_public_key_b64.blank? || pq_enc_private_key_b64.blank? || pq_enc_nonce_b64.blank?)
      errors.add(:base, "Version 2 (hybrid) keys require post-quantum key fields")
    end

    if version == 1 && (pq_public_key_b64.present? || pq_enc_private_key_b64.present? || pq_enc_nonce_b64.present?)
      errors.add(:base, "Version 1 (classical) keys should not have post-quantum key fields")
    end
  end

  def validate_kdf_param_ranges
    return unless kdf_params.is_a?(Hash)

    opslimit = kdf_params["opslimit"]
    memlimit = kdf_params["memlimit"]
    alg = kdf_params["alg"]

    # opslimit should be reasonable (1-10 for interactive, 3-4 for moderate)
    if opslimit && (opslimit < 1 || opslimit > 100)
      errors.add(:kdf_params, "opslimit must be between 1 and 100")
    end

    # memlimit in bytes - should be reasonable (8MB - 1GB)
    if memlimit && (memlimit < 8_388_608 || memlimit > 1_073_741_824)
      errors.add(:kdf_params, "memlimit must be between 8MB and 1GB")
    end

    # alg should be 2 (Argon2id13)
    if alg && alg != 2
      errors.add(:kdf_params, "alg must be 2 (Argon2id13)")
    end
  end
end
