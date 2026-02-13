class AddAdminPubKeyToAccounts < ActiveRecord::Migration[8.0]
  def change
    add_column :accounts, :admin_pub_key, :string
    add_column :accounts, :admin_enc_priv_key, :string
    add_column :accounts, :pub_key, :string
    add_column :accounts, :enc_priv_key, :string
  end
end
