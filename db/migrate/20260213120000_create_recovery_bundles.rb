class CreateRecoveryBundles < ActiveRecord::Migration[8.0]
  def change
    create_table :recovery_bundles do |t|
      t.references :encryption_key, null: false, foreign_key: true, index: { unique: true }
      t.text :encrypted_data_b64, null: false
      t.string :nonce_b64, null: false
      t.integer :version, default: 1, null: false

      t.timestamps
    end
  end
end
