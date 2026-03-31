class AddPqKeysToEncryptionKeys < ActiveRecord::Migration[8.0]
  def change
    add_column :encryption_keys, :pq_public_key_b64, :text
    add_column :encryption_keys, :pq_enc_private_key_b64, :text
    add_column :encryption_keys, :pq_enc_nonce_b64, :string

    # Add index for version to optimize queries
    add_index :encryption_keys, :version unless index_exists?(:encryption_keys, :version)
  end
end
