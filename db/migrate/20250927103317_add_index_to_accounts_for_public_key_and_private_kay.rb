class AddIndexToAccountsForPublicKeyAndPrivateKay < ActiveRecord::Migration[8.0]
  def change
    add_reference :accounts, :personal_key, foreign_key: {to_table: :encryption_keys}
    add_reference :accounts, :admin_key, foreign_key: {to_table: :encryption_keys}
  end
end
