class EncryptionKey < ApplicationRecord
  belongs_to :account

  BASE64_RE = /\A[A-Za-z0-9_\-]+={0,2}\z/

  validates :public_key_b64, presence: true, format: {with: BASE64_RE}, uniqueness: true
  validates :enc_private_key_b64, presence: true, format: {with: BASE64_RE}, uniqueness: true
  validates :enc_nonce_b64, presence: true, format: {with: BASE64_RE}
  validates :kdf_salt_b64, presence: true, format: {with: BASE64_RE}
  validates :kdf_params, presence: true
  validates :version, presence: true
  validates :account_id, presence: true

  validate :kdf_params_schema
  validate :validate_key_sizes
  validate :validate_kdf_param_ranges

  def to_bundle_hash
    {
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
