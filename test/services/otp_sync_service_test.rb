require "test_helper"

class OtpSyncServiceTest < ActiveSupport::TestCase
  def setup
    @account = accounts(:one)
    @encryption_key = encryption_keys(:personal_key)
    @account.update!(personal_key: @encryption_key)

    @client_item1 = {
      external_id: SecureRandom.uuid,
      ciphertext_b64: Base64.urlsafe_encode64(SecureRandom.random_bytes(64), padding: false),
      nonce_b64: Base64.urlsafe_encode64(SecureRandom.random_bytes(24), padding: false),
      sealed_file_key_b64: Base64.urlsafe_encode64(SecureRandom.random_bytes(48), padding: false),
      item_type: 'otp_item',
      version: 1
    }

    @client_item2 = {
      external_id: SecureRandom.uuid,
      ciphertext_b64: Base64.urlsafe_encode64(SecureRandom.random_bytes(64), padding: false),
      nonce_b64: Base64.urlsafe_encode64(SecureRandom.random_bytes(24), padding: false),
      sealed_file_key_b64: Base64.urlsafe_encode64(SecureRandom.random_bytes(48), padding: false),
      item_type: 'folder',
      version: 1
    }
  end

  test "sync with empty client items" do
    result = OtpSyncService.sync(
      account: @account,
      client_items: [],
      deleted_ids: [],
      last_sync_at: nil
    )

    assert_equal 0, result[:items].size
    assert_equal 0, result[:deleted_ids].size
    assert result[:last_sync_at].present?
    assert_equal 0, result[:stats][:uploaded]
    assert_equal 0, result[:stats][:downloaded]
  end

  test "sync uploads client items to server" do
    result = OtpSyncService.sync(
      account: @account,
      client_items: [@client_item1, @client_item2],
      deleted_ids: [],
      last_sync_at: nil
    )

    assert_equal 2, @account.encrypted_otp_items.active.count
    assert_equal 2, result[:stats][:uploaded]

    # Verify items are stored correctly
    item1 = @account.encrypted_otp_items.find_by(external_id: @client_item1[:external_id])
    assert item1.present?
    assert_equal @client_item1[:ciphertext_b64], item1.ciphertext_b64
    assert_equal 'otp_item', item1.item_type

    item2 = @account.encrypted_otp_items.find_by(external_id: @client_item2[:external_id])
    assert item2.present?
    assert_equal 'folder', item2.item_type
  end

  test "sync processes deletions" do
    # Create server items
    item1 = @account.encrypted_otp_items.create!(
      external_id: SecureRandom.uuid,
      encryption_key: @encryption_key,
      ciphertext_b64: Base64.urlsafe_encode64(SecureRandom.random_bytes(64), padding: false),
      nonce_b64: Base64.urlsafe_encode64(SecureRandom.random_bytes(24), padding: false),
      sealed_file_key_b64: Base64.urlsafe_encode64(SecureRandom.random_bytes(48), padding: false),
      item_type: 'otp_item',
      version: 1
    )

    item2 = @account.encrypted_otp_items.create!(
      external_id: SecureRandom.uuid,
      encryption_key: @encryption_key,
      ciphertext_b64: Base64.urlsafe_encode64(SecureRandom.random_bytes(64), padding: false),
      nonce_b64: Base64.urlsafe_encode64(SecureRandom.random_bytes(24), padding: false),
      sealed_file_key_b64: Base64.urlsafe_encode64(SecureRandom.random_bytes(48), padding: false),
      item_type: 'otp_item',
      version: 1
    )

    # Sync with deletion
    result = OtpSyncService.sync(
      account: @account,
      client_items: [],
      deleted_ids: [item1.external_id],
      last_sync_at: nil
    )

    # Verify soft deletion
    item1.reload
    assert item1.deleted_at.present?
    assert item1.deleted?

    item2.reload
    assert_nil item2.deleted_at
    refute item2.deleted?

    assert_equal 1, result[:stats][:deleted]
  end

  test "sync returns server items modified since last sync" do
    # Create server items at different times
    old_item = @account.encrypted_otp_items.create!(
      external_id: SecureRandom.uuid,
      encryption_key: @encryption_key,
      ciphertext_b64: Base64.urlsafe_encode64(SecureRandom.random_bytes(64), padding: false),
      nonce_b64: Base64.urlsafe_encode64(SecureRandom.random_bytes(24), padding: false),
      sealed_file_key_b64: Base64.urlsafe_encode64(SecureRandom.random_bytes(48), padding: false),
      item_type: 'otp_item',
      version: 1,
      created_at: 2.days.ago,
      updated_at: 2.days.ago
    )

    last_sync = 1.day.ago

    new_item = @account.encrypted_otp_items.create!(
      external_id: SecureRandom.uuid,
      encryption_key: @encryption_key,
      ciphertext_b64: Base64.urlsafe_encode64(SecureRandom.random_bytes(64), padding: false),
      nonce_b64: Base64.urlsafe_encode64(SecureRandom.random_bytes(24), padding: false),
      sealed_file_key_b64: Base64.urlsafe_encode64(SecureRandom.random_bytes(48), padding: false),
      item_type: 'otp_item',
      version: 1
    )

    result = OtpSyncService.sync(
      account: @account,
      client_items: [],
      deleted_ids: [],
      last_sync_at: last_sync.iso8601
    )

    # Should only return items modified after last_sync
    assert_equal 1, result[:items].size
    assert_equal new_item.external_id, result[:items].first[:external_id]
  end

  test "sync updates existing items" do
    # Create initial item
    item = @account.encrypted_otp_items.create!(
      external_id: @client_item1[:external_id],
      encryption_key: @encryption_key,
      ciphertext_b64: "old_ciphertext",
      nonce_b64: @client_item1[:nonce_b64],
      sealed_file_key_b64: @client_item1[:sealed_file_key_b64],
      item_type: 'otp_item',
      version: 1
    )

    # Sync with updated item
    result = OtpSyncService.sync(
      account: @account,
      client_items: [@client_item1],
      deleted_ids: [],
      last_sync_at: nil
    )

    # Verify item was updated
    item.reload
    assert_equal @client_item1[:ciphertext_b64], item.ciphertext_b64
    assert_equal 1, result[:stats][:uploaded]
  end

  test "sync handles hybrid encryption (v2)" do
    hybrid_item = {
      external_id: SecureRandom.uuid,
      ciphertext_b64: Base64.urlsafe_encode64(SecureRandom.random_bytes(64), padding: false),
      nonce_b64: Base64.urlsafe_encode64(SecureRandom.random_bytes(24), padding: false),
      ephemeral_public_key_b64: Base64.urlsafe_encode64(SecureRandom.random_bytes(32), padding: false),
      pq_ciphertext_b64: Base64.urlsafe_encode64(SecureRandom.random_bytes(1568), padding: false),
      item_type: 'otp_item',
      version: 2
    }

    result = OtpSyncService.sync(
      account: @account,
      client_items: [hybrid_item],
      deleted_ids: [],
      last_sync_at: nil
    )

    # Verify v2 item was stored correctly
    item = @account.encrypted_otp_items.find_by(external_id: hybrid_item[:external_id])
    assert item.present?
    assert_equal 2, item.version
    assert_equal hybrid_item[:ephemeral_public_key_b64], item.ephemeral_public_key_b64
    assert_equal hybrid_item[:pq_ciphertext_b64], item.pq_ciphertext_b64
    assert_nil item.sealed_file_key_b64
  end

  test "sync returns deleted_ids since last sync" do
    # Create and delete an item
    item = @account.encrypted_otp_items.create!(
      external_id: SecureRandom.uuid,
      encryption_key: @encryption_key,
      ciphertext_b64: Base64.urlsafe_encode64(SecureRandom.random_bytes(64), padding: false),
      nonce_b64: Base64.urlsafe_encode64(SecureRandom.random_bytes(24), padding: false),
      sealed_file_key_b64: Base64.urlsafe_encode64(SecureRandom.random_bytes(48), padding: false),
      item_type: 'otp_item',
      version: 1
    )

    last_sync = item.created_at

    item.update!(deleted_at: Time.current)

    result = OtpSyncService.sync(
      account: @account,
      client_items: [],
      deleted_ids: [],
      last_sync_at: last_sync.iso8601
    )

    # Should return deleted item's external_id
    assert_includes result[:deleted_ids], item.external_id
  end

  test "sync is transactional" do
    # Invalid item (missing required field)
    invalid_item = @client_item1.except(:ciphertext_b64)

    assert_raises(OtpSyncService::SyncError) do
      OtpSyncService.sync(
        account: @account,
        client_items: [@client_item1, invalid_item],
        deleted_ids: [],
        last_sync_at: nil
      )
    end

    # Verify nothing was saved (transaction rolled back)
    assert_equal 0, @account.encrypted_otp_items.count
  end
end
