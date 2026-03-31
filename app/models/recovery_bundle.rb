class RecoveryBundle < ApplicationRecord
  belongs_to :encryption_key

  validates :encrypted_data_b64, presence: true
  validates :nonce_b64, presence: true
  validates :version, presence: true, numericality: { only_integer: true, greater_than: 0 }
  validates :encryption_key_id, uniqueness: true

  # Validate base64 format
  validates :encrypted_data_b64, format: {
    with: /\A[A-Za-z0-9_\-]+=*\z/,
    message: "must be valid URL-safe base64"
  }

  validates :nonce_b64, format: {
    with: /\A[A-Za-z0-9_\-]+=*\z/,
    message: "must be valid URL-safe base64"
  }
end
