class CreateEncryptionKeys < ActiveRecord::Migration[8.0]
  def change
    create_table :encryption_keys do |t|
      t.text :public_key_b64, null: false
      t.text :enc_private_key_b64, null: false
      t.string :enc_nonce_b64, null: false
      t.string :kdf_salt_b64, null: false
      t.jsonb :kdf_params, null: false, default: {}
      t.integer :version, null: false, default: 1

      t.references :account, null: false, foreign_key: true

      t.timestamps
    end

    add_index :encryption_keys, :public_key_b64, unique: true
  end
end
