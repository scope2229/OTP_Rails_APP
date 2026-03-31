class OtpSyncService
  # Sync OTP items between client and server
  # Implements bidirectional sync with conflict resolution (last-write-wins)
  #
  # @param account [Account] The account to sync
  # @param client_items [Array<Hash>] OTP items from client
  # @param deleted_ids [Array<String>] External IDs of deleted items
  # @param last_sync_at [String, nil] ISO8601 timestamp of last sync
  # @return [Hash] Sync result with server items and new sync timestamp
  def self.sync(account:, client_items:, deleted_ids:, last_sync_at:)
    new(account, client_items, deleted_ids, last_sync_at).sync
  end

  def initialize(account, client_items, deleted_ids, last_sync_at)
    @account = account
    @client_items = client_items || []
    @deleted_ids = deleted_ids || []
    @last_sync_at = parse_timestamp(last_sync_at)
    @encryption_key = account.personal_key # Use personal key for OTP encryption
  end

  def sync
    ActiveRecord::Base.transaction do
      # Step 1: Process deletions from client
      process_deletions

      # Step 2: Upsert client items to server
      upsert_client_items

      # Step 3: Get server items modified since last sync
      server_items = fetch_server_items

      # Step 4: Return sync result
      {
        items: server_items.map(&:to_package_hash),
        deleted_ids: fetch_deleted_ids,
        last_sync_at: Time.current.iso8601,
        stats: {
          uploaded: @client_items.size,
          downloaded: server_items.size,
          deleted: @deleted_ids.size
        }
      }
    end
  rescue ActiveRecord::RecordInvalid => e
    Rails.logger.error "OTP Sync failed for account #{@account.id}: #{e.message}"
    raise SyncError, "Sync failed: #{e.message}"
  end

  class SyncError < StandardError; end

  private

  def process_deletions
    return if @deleted_ids.empty?

    @account.encrypted_otp_items
            .active
            .where(external_id: @deleted_ids)
            .update_all(deleted_at: Time.current)

    Rails.logger.info "Soft deleted #{@deleted_ids.size} items for account #{@account.id}"
  end

  def upsert_client_items
    return if @client_items.empty?

    @client_items.each do |item_params|
      external_id = item_params[:external_id] || item_params['external_id']

      unless external_id
        Rails.logger.warn "Skipping item without external_id: #{item_params.inspect}"
        next
      end

      # Find existing or create new
      encrypted_item = @account.encrypted_otp_items.find_or_initialize_by(
        external_id: external_id
      )

      # Update attributes
      encrypted_item.assign_attributes(
        encryption_key: @encryption_key,
        ciphertext_b64: item_params[:ciphertext_b64] || item_params['ciphertext_b64'],
        nonce_b64: item_params[:nonce_b64] || item_params['nonce_b64'],
        item_type: item_params[:item_type] || item_params['item_type'] || 'otp_item',
        version: item_params[:version] || item_params['version'] || 1,
        deleted_at: nil # Restore if previously deleted
      )

      # Version-specific fields
      version = encrypted_item.version
      if version == 1
        encrypted_item.sealed_file_key_b64 = item_params[:sealed_file_key_b64] || item_params['sealed_file_key_b64']
      elsif version == 2
        encrypted_item.ephemeral_public_key_b64 = item_params[:ephemeral_public_key_b64] || item_params['ephemeral_public_key_b64']
        encrypted_item.pq_ciphertext_b64 = item_params[:pq_ciphertext_b64] || item_params['pq_ciphertext_b64']
      end

      encrypted_item.save!
    end

    Rails.logger.info "Upserted #{@client_items.size} items for account #{@account.id}"
  end

  def fetch_server_items
    # Return all active items modified since last sync
    # If no last_sync_at, return all active items
    query = @account.encrypted_otp_items.active.order(:updated_at)

    if @last_sync_at
      query = query.where('updated_at > ?', @last_sync_at)
    end

    query.to_a
  end

  def fetch_deleted_ids
    # Return external_ids of items deleted since last sync
    return [] unless @last_sync_at

    @account.encrypted_otp_items
            .deleted
            .where('deleted_at > ?', @last_sync_at)
            .pluck(:external_id)
  end

  def parse_timestamp(timestamp)
    return nil if timestamp.blank?

    Time.zone.parse(timestamp)
  rescue ArgumentError, TypeError
    Rails.logger.warn "Invalid timestamp format: #{timestamp}"
    nil
  end
end
