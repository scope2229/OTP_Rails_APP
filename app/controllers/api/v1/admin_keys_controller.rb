class Api::V1::AdminKeysController < Api::BaseController
  before_action :set_account
  before_action :require_paid_account!

  # POST /api/v1/accounts/:account_id/admin_key
  # Create admin key for account with recovery bundle
  def create
    # Check if admin key already exists
    if @account.admin_key.present?
      return render json: {
        error: "Admin key already exists for this account"
      }, status: :unprocessable_entity
    end

    # Build admin key from request params
    admin_key = @account.build_admin_key(admin_key_params)

    if admin_key.save
      # Create recovery bundle if provided
      if params[:recovery_bundle].present?
        begin
          RecoveryBundleService.create_bundle(
            admin_key: admin_key,
            encrypted_data: recovery_bundle_params
          )
        rescue ArgumentError => e
          admin_key.destroy
          return render json: { error: e.message }, status: :unprocessable_entity
        end
      end

      render json: {
        admin_key: admin_key.to_bundle_hash,
        message: "Admin key created successfully"
      }, status: :created
    else
      render json: { errors: admin_key.errors.full_messages }, status: :unprocessable_entity
    end
  end

  # GET /api/v1/accounts/:account_id/admin_key
  # Retrieve admin key for account
  def show
    admin_key = @account.admin_key

    if admin_key
      render json: {
        admin_key: admin_key.to_bundle_hash,
        has_recovery_bundle: RecoveryBundleService.exists?(admin_key)
      }
    else
      render json: { error: "Admin key not found" }, status: :not_found
    end
  end

  # POST /api/v1/accounts/:account_id/admin_key/download
  # Download encrypted recovery bundle for offline backup
  def download
    admin_key = @account.admin_key

    unless admin_key
      return render json: { error: "Admin key not found" }, status: :not_found
    end

    begin
      bundle = RecoveryBundleService.get_bundle(admin_key)

      render json: {
        bundle: bundle,
        format: "encrypted_json",
        instructions: "Store this file securely. You will need your admin password to decrypt it."
      }
    rescue ActiveRecord::RecordNotFound => e
      render json: { error: e.message }, status: :not_found
    end
  end

  # DELETE /api/v1/accounts/:account_id/admin_key
  # Delete admin key and recovery bundle (dangerous operation)
  def destroy
    admin_key = @account.admin_key

    unless admin_key
      return render json: { error: "Admin key not found" }, status: :not_found
    end

    if admin_key.destroy
      render json: { message: "Admin key deleted successfully" }
    else
      render json: { errors: admin_key.errors.full_messages }, status: :unprocessable_entity
    end
  end

  private

  def set_account
    @account = current_user.accounts.find(params[:account_id])
  rescue ActiveRecord::RecordNotFound
    render json: { error: "Account not found" }, status: :not_found
  end

  def admin_key_params
    params.require(:admin_key).permit(
      :public_key_b64,
      :enc_private_key_b64,
      :enc_nonce_b64,
      :kdf_salt_b64,
      :version,
      # Post-quantum fields (v2 only)
      :pq_public_key_b64,
      :pq_enc_private_key_b64,
      :pq_enc_nonce_b64,
      kdf_params: [:opslimit, :memlimit, :alg]
    )
  end

  def recovery_bundle_params
    params.require(:recovery_bundle).permit(
      :ciphertext_b64,
      :nonce_b64,
      :version
    ).to_h.symbolize_keys
  end
end
