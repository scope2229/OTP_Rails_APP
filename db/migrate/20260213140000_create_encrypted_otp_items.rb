class CreateEncryptedOtpItems < ActiveRecord::Migration[8.0]
  def change
    create_table :encrypted_otp_items do |t|
      t.references :account, null: false, foreign_key: true
      t.references :encryption_key, null: false, foreign_key: true

      # Encrypted OTP data (JsonEncPackage or HybridEncPackage)
      t.text :ciphertext_b64, null: false
      t.string :nonce_b64, null: false
      t.text :sealed_file_key_b64 # Only for v1 classical encryption

      # Hybrid encryption fields (v2 only)
      t.text :ephemeral_public_key_b64 # For v2 hybrid
      t.text :pq_ciphertext_b64 # For v2 hybrid

      # Metadata
      t.string :item_type, null: false # 'otp_item' | 'folder'
      t.string :external_id, null: false # Client-side UUID
      t.integer :version, default: 1, null: false # Encryption version (1 or 2)
      t.datetime :deleted_at

      t.timestamps

      # Indexes for performance
      t.index [:account_id, :external_id], unique: true, where: 'deleted_at IS NULL',
              name: 'index_encrypted_otp_items_on_account_and_external_id'
      t.index [:account_id, :deleted_at], name: 'index_encrypted_otp_items_on_account_and_deleted'
      t.index [:account_id, :item_type], name: 'index_encrypted_otp_items_on_account_and_type'
      t.index :version
    end
  end
end
