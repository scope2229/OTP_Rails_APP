class EncryptedOtpItem < ApplicationRecord
  belongs_to :account
  belongs_to :encryption_key

  BASE64_RE = /\A[A-Za-z0-9_\-]+={0,2}\z/

  validates :ciphertext_b64, presence: true, format: { with: BASE64_RE }
  validates :nonce_b64, presence: true, format: { with: BASE64_RE }
  validates :external_id, presence: true, uniqueness: { scope: [:account_id, :deleted_at] }
  validates :item_type, presence: true, inclusion: { in: %w[otp_item folder] }
  validates :version, presence: true, inclusion: { in: [1, 2] }

  # V1 requires sealed_file_key_b64
  validates :sealed_file_key_b64, presence: true, format: { with: BASE64_RE }, if: :classical_encryption?

  # V2 requires ephemeral_public_key_b64 and pq_ciphertext_b64
  validates :ephemeral_public_key_b64, presence: true, format: { with: BASE64_RE }, if: :hybrid_encryption?
  validates :pq_ciphertext_b64, presence: true, format: { with: BASE64_RE }, if: :hybrid_encryption?

  validate :encryption_version_consistency

  # Scopes
  scope :active, -> { where(deleted_at: nil) }
  scope :deleted, -> { where.not(deleted_at: nil) }
  scope :otp_items, -> { where(item_type: 'otp_item') }
  scope :folders, -> { where(item_type: 'folder') }
  scope :modified_since, ->(timestamp) { where('updated_at > ?', timestamp) }

  # Soft delete
  def soft_delete
    update(deleted_at: Time.current)
  end

  def restore
    update(deleted_at: nil)
  end

  def deleted?
    deleted_at.present?
  end

  # Encryption version helpers
  def classical_encryption?
    version == 1
  end

  def hybrid_encryption?
    version == 2
  end

  # Convert to JSON format for API response
  def to_package_hash
    base = {
      id: id,
      external_id: external_id,
      version: version,
      ciphertext_b64: ciphertext_b64,
      nonce_b64: nonce_b64,
      item_type: item_type,
      updated_at: updated_at.iso8601
    }

    if classical_encryption?
      base.merge!(
        sealed_file_key_b64: sealed_file_key_b64,
        recipient_pub_key_b64: encryption_key.public_key_b64
      )
    elsif hybrid_encryption?
      base.merge!(
        ephemeral_public_key_b64: ephemeral_public_key_b64,
        pq_ciphertext_b64: pq_ciphertext_b64,
        recipient_pub_key_b64: encryption_key.public_key_b64,
        recipient_pq_pub_key_b64: encryption_key.pq_public_key_b64
      )
    end

    base
  end

  private

  def encryption_version_consistency
    if version == 1
      if sealed_file_key_b64.blank?
        errors.add(:base, "Version 1 (classical) encryption requires sealed_file_key_b64")
      end
      if ephemeral_public_key_b64.present? || pq_ciphertext_b64.present?
        errors.add(:base, "Version 1 (classical) encryption should not have hybrid encryption fields")
      end
    elsif version == 2
      if ephemeral_public_key_b64.blank? || pq_ciphertext_b64.blank?
        errors.add(:base, "Version 2 (hybrid) encryption requires ephemeral_public_key_b64 and pq_ciphertext_b64")
      end
      if sealed_file_key_b64.present?
        errors.add(:base, "Version 2 (hybrid) encryption should not have sealed_file_key_b64")
      end
    end
  end
end
