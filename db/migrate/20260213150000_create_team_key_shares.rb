class CreateTeamKeyShares < ActiveRecord::Migration[8.0]
  def change
    # Add team OTP encryption flag to accounts
    add_column :accounts, :team_otp_encryption_enabled, :boolean, default: false, null: false
    add_index :accounts, :team_otp_encryption_enabled

    # Create team_key_shares table
    create_table :team_key_shares do |t|
      t.references :account, null: false, foreign_key: true
      t.references :user, null: false, foreign_key: true
      t.references :encryption_key, null: false, foreign_key: true

      # User's copy of team admin key, encrypted with their personal key
      t.text :encrypted_team_key_b64, null: false
      t.string :nonce_b64, null: false

      # Access control
      t.string :role, null: false, default: 'viewer' # 'owner' | 'admin' | 'viewer'
      t.datetime :revoked_at
      t.datetime :last_accessed_at

      t.timestamps

      # Indexes for performance and uniqueness
      t.index [:account_id, :user_id], unique: true, where: 'revoked_at IS NULL',
              name: 'index_team_key_shares_on_account_and_user_active'
      t.index [:account_id, :role], name: 'index_team_key_shares_on_account_and_role'
      t.index :revoked_at
    end
  end
end
