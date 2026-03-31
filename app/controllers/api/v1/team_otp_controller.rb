class Api::V1::TeamOtpController < Api::BaseController
  before_action :set_account
  before_action :require_paid_account!
  before_action :require_admin, only: [:enable, :grant, :revoke]

  # POST /api/v1/accounts/:account_id/team_otp/enable
  # Enable team OTP encryption for account
  #
  # Request body:
  # {
  #   admin_key: { public_key_b64, enc_private_key_b64, ... },
  #   recovery_bundle: { ciphertext_b64, nonce_b64, version }
  # }
  def enable
    if @account.team_otp_encryption_enabled?
      return render json: { error: "Team OTP encryption already enabled" }, status: :unprocessable_entity
    end

    if @account.admin_key.present?
      return render json: { error: "Admin key already exists" }, status: :unprocessable_entity
    end

    # Create admin key for team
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

      # Create team key share for owner (current user)
      owner_personal_key = current_user.accounts.personal.first&.personal_key

      unless owner_personal_key
        admin_key.destroy
        return render json: { error: "Owner must have a personal key" }, status: :unprocessable_entity
      end

      # Encrypt team key for owner
      encrypted_share = TeamKeyGrantService.encrypt_for_user(
        team_key: admin_key,
        member_public_key_b64: owner_personal_key.public_key_b64,
        role: 'owner'
      )

      team_key_share = TeamKeyShare.create!(
        account: @account,
        user: current_user,
        encryption_key: admin_key,
        encrypted_team_key_b64: encrypted_share[:encrypted_team_key_b64],
        nonce_b64: encrypted_share[:nonce_b64],
        role: 'owner'
      )

      # Enable team OTP encryption
      @account.update!(team_otp_encryption_enabled: true)

      render json: {
        message: "Team OTP encryption enabled successfully",
        admin_key: admin_key.to_bundle_hash,
        team_key_share: team_key_share.to_share_hash
      }, status: :created
    else
      render json: { errors: admin_key.errors.full_messages }, status: :unprocessable_entity
    end
  end

  # POST /api/v1/accounts/:account_id/team_otp/grant
  # Grant team OTP access to a member
  #
  # Request body:
  # {
  #   user_id: 123,
  #   role: "viewer" | "admin"
  # }
  def grant
    unless @account.team_otp_encryption_enabled?
      return render json: { error: "Team OTP encryption not enabled" }, status: :unprocessable_entity
    end

    target_user_id = params[:user_id]
    role = params[:role] || 'viewer'

    # Validate role
    unless TeamKeyShare::ROLES.include?(role)
      return render json: { error: "Invalid role" }, status: :unprocessable_entity
    end

    # Prevent granting owner role (only one owner allowed)
    if role == 'owner'
      return render json: { error: "Cannot grant owner role" }, status: :unprocessable_entity
    end

    # Find target user
    target_user = @account.users.find_by(id: target_user_id)
    unless target_user
      return render json: { error: "User not found in team" }, status: :not_found
    end

    # Check if user already has access
    existing_share = TeamKeyShare.active.find_by(account: @account, user: target_user)
    if existing_share
      return render json: { error: "User already has team OTP access" }, status: :unprocessable_entity
    end

    # Get target user's personal key
    target_personal_key = target_user.accounts.personal.first&.personal_key
    unless target_personal_key
      return render json: { error: "User must have a personal key" }, status: :unprocessable_entity
    end

    # Encrypt team key for target user
    team_admin_key = @account.admin_key
    encrypted_share = TeamKeyGrantService.encrypt_for_user(
      team_key: team_admin_key,
      member_public_key_b64: target_personal_key.public_key_b64,
      role: role
    )

    team_key_share = TeamKeyShare.create!(
      account: @account,
      user: target_user,
      encryption_key: team_admin_key,
      encrypted_team_key_b64: encrypted_share[:encrypted_team_key_b64],
      nonce_b64: encrypted_share[:nonce_b64],
      role: role
    )

    render json: {
      message: "Team OTP access granted successfully",
      team_key_share: team_key_share.to_share_hash
    }, status: :created
  end

  # DELETE /api/v1/accounts/:account_id/team_otp/revoke/:user_id
  # Revoke team OTP access from a member
  def revoke
    unless @account.team_otp_encryption_enabled?
      return render json: { error: "Team OTP encryption not enabled" }, status: :unprocessable_entity
    end

    target_user_id = params[:user_id]
    target_user = @account.users.find_by(id: target_user_id)

    unless target_user
      return render json: { error: "User not found in team" }, status: :not_found
    end

    team_key_share = TeamKeyShare.active.find_by(account: @account, user: target_user)
    unless team_key_share
      return render json: { error: "User does not have team OTP access" }, status: :not_found
    end

    # Prevent revoking owner's access
    if team_key_share.owner?
      return render json: { error: "Cannot revoke owner's access" }, status: :unprocessable_entity
    end

    # Prevent non-owners from revoking admin access
    current_share = TeamKeyShare.active.find_by(account: @account, user: current_user)
    if team_key_share.admin? && !current_share&.owner?
      return render json: { error: "Only owner can revoke admin access" }, status: :forbidden
    end

    team_key_share.revoke!

    render json: { message: "Team OTP access revoked successfully" }
  end

  # GET /api/v1/accounts/:account_id/team_otp/members
  # List team members with their OTP access status
  def members
    unless @account.team_otp_encryption_enabled?
      return render json: { error: "Team OTP encryption not enabled" }, status: :unprocessable_entity
    end

    team_key_shares = TeamKeyShare.active.where(account: @account).includes(:user)

    render json: {
      members: team_key_shares.map(&:to_share_hash),
      team_otp_enabled: @account.team_otp_encryption_enabled
    }
  end

  # GET /api/v1/accounts/:account_id/team_otp/items
  # Fetch team OTP items for current user
  def items
    unless @account.team_otp_encryption_enabled?
      return render json: { error: "Team OTP encryption not enabled" }, status: :unprocessable_entity
    end

    # Check if user has access
    team_key_share = TeamKeyShare.active.find_by(account: @account, user: current_user)
    unless team_key_share
      return render json: { error: "Access denied" }, status: :forbidden
    end

    # Update last accessed timestamp
    team_key_share.touch_last_accessed!

    # Get team OTP items (encrypted with team admin key)
    team_admin_key = @account.admin_key
    team_items = @account.encrypted_otp_items.active.where(encryption_key: team_admin_key)

    render json: {
      items: team_items.map(&:to_package_hash),
      team_key_share: team_key_share.to_share_hash,
      admin_key: team_admin_key.to_bundle_hash
    }
  end

  private

  def set_account
    @account = current_user.accounts.find(params[:account_id])
  rescue ActiveRecord::RecordNotFound
    render json: { error: "Account not found" }, status: :not_found
  end

  def require_admin
    account_user = @account.account_users.find_by(user: current_user)
    unless account_user&.admin?
      render json: { error: "Admin privileges required" }, status: :forbidden
    end
  end

  def admin_key_params
    params.require(:admin_key).permit(
      :public_key_b64,
      :enc_private_key_b64,
      :enc_nonce_b64,
      :kdf_salt_b64,
      :version,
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
