class Api::V1::OtpItemsController < Api::BaseController
  before_action :set_account
  before_action :require_paid_account!

  # POST /api/v1/accounts/:account_id/otp_items/sync
  # Sync OTP items between client and server
  #
  # Request body:
  # {
  #   items: [{ external_id, ciphertext_b64, nonce_b64, sealed_file_key_b64, item_type, version }],
  #   deleted_ids: ["uuid1", "uuid2"],
  #   last_sync_at: "2025-01-15T10:30:00Z"
  # }
  #
  # Response:
  # {
  #   items: [{ id, external_id, ciphertext_b64, ... }],
  #   deleted_ids: ["uuid3"],
  #   last_sync_at: "2025-01-15T10:35:00Z",
  #   stats: { uploaded: 5, downloaded: 3, deleted: 2 }
  # }
  def sync
    result = OtpSyncService.sync(
      account: @account,
      client_items: sync_params[:items] || [],
      deleted_ids: sync_params[:deleted_ids] || [],
      last_sync_at: sync_params[:last_sync_at]
    )

    render json: result, status: :ok
  rescue OtpSyncService::SyncError => e
    render json: { error: e.message }, status: :unprocessable_entity
  rescue StandardError => e
    Rails.logger.error "Unexpected error during sync: #{e.message}\n#{e.backtrace.join("\n")}"
    render json: { error: "Sync failed due to server error" }, status: :internal_server_error
  end

  # GET /api/v1/accounts/:account_id/otp_items
  # Fetch all active OTP items for account
  def index
    items = @account.encrypted_otp_items.active.order(created_at: :desc)

    render json: {
      items: items.map(&:to_package_hash),
      count: items.size
    }
  end

  # GET /api/v1/accounts/:account_id/otp_items/:id
  # Fetch single OTP item
  def show
    item = @account.encrypted_otp_items.active.find(params[:id])

    render json: { item: item.to_package_hash }
  rescue ActiveRecord::RecordNotFound
    render json: { error: "Item not found" }, status: :not_found
  end

  # POST /api/v1/accounts/:account_id/otp_items
  # Create single OTP item (alternative to sync)
  def create
    encryption_key = @account.personal_key

    unless encryption_key
      return render json: { error: "No encryption key found for account" }, status: :unprocessable_entity
    end

    item = @account.encrypted_otp_items.build(item_params.merge(encryption_key: encryption_key))

    if item.save
      render json: { item: item.to_package_hash }, status: :created
    else
      render json: { errors: item.errors.full_messages }, status: :unprocessable_entity
    end
  end

  # PATCH /api/v1/accounts/:account_id/otp_items/:id
  # Update single OTP item
  def update
    item = @account.encrypted_otp_items.active.find(params[:id])

    if item.update(item_params)
      render json: { item: item.to_package_hash }
    else
      render json: { errors: item.errors.full_messages }, status: :unprocessable_entity
    end
  rescue ActiveRecord::RecordNotFound
    render json: { error: "Item not found" }, status: :not_found
  end

  # DELETE /api/v1/accounts/:account_id/otp_items/:id
  # Soft delete OTP item
  def destroy
    item = @account.encrypted_otp_items.active.find(params[:id])

    if item.soft_delete
      render json: { message: "Item deleted successfully" }
    else
      render json: { error: "Failed to delete item" }, status: :unprocessable_entity
    end
  rescue ActiveRecord::RecordNotFound
    render json: { error: "Item not found" }, status: :not_found
  end

  private

  def set_account
    @account = current_user.accounts.find(params[:account_id])
  rescue ActiveRecord::RecordNotFound
    render json: { error: "Account not found" }, status: :not_found
  end

  def sync_params
    params.permit(
      :last_sync_at,
      items: [
        :external_id, :ciphertext_b64, :nonce_b64, :sealed_file_key_b64,
        :ephemeral_public_key_b64, :pq_ciphertext_b64,
        :item_type, :version
      ],
      deleted_ids: []
    )
  end

  def item_params
    params.require(:item).permit(
      :external_id, :ciphertext_b64, :nonce_b64, :sealed_file_key_b64,
      :ephemeral_public_key_b64, :pq_ciphertext_b64,
      :item_type, :version
    )
  end
end
