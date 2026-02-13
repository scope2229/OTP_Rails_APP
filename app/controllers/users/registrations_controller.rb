class Users::RegistrationsController < Devise::RegistrationsController
  invisible_captcha only: :create
  before_action :configure_sign_up_params, only: [:create]

  protected

  def configure_sign_up_params
    devise_parameter_sanitizer.permit(:sign_up, keys: [:encryption_password, :encryption_password_confirmation])
  end

  def build_resource(hash = {})
    self.resource = resource_class.new_with_session(hash, session)

    # Registering to accept an invitation should display the invitation on sign up
    if params[:invite] && (invite = AccountInvitation.find_by(token: params[:invite]))
      @account_invitation = invite
      resource.skip_default_account = true

    # Build and display account fields in registration form if needed
    elsif Jumpstart.config.register_with_account?
      account = resource.owned_accounts.first || resource.owned_accounts.new
      account.account_users.new(user: resource, admin: true)
    end
  end

  def update_resource(resource, params)
    # Jumpstart: Allow user to edit their profile without password
    resource.update_without_password(params)
  end

  def sign_up(resource_name, resource)
    # Generate encryption keys if encryption password provided
    if params[:user][:encryption_password].present?
      generate_encryption_keys_for_account(resource, params[:user][:encryption_password])
    end

    super

    refer(resource) if defined? Refer

    # If user registered through an invitation, automatically accept it after signing in
    if @account_invitation
      @account_invitation.accept!(current_user)

      # Clear redirect to account invitation since it's already been accepted
      stored_location_for(:user)
    end
  end

  private

  def generate_encryption_keys_for_account(user, encryption_password)
    account = user.personal_account

    return unless account

    # Generate encryption key pair using the provided password
    # This matches the same logic used in the mobile app
    key_data = EncryptionKeyGenerator.generate(encryption_password)

    account.build_personal_key(
      public_key_b64: key_data[:public_key_b64],
      enc_private_key_b64: key_data[:enc_private_key_b64],
      enc_nonce_b64: key_data[:enc_nonce_b64],
      kdf_salt_b64: key_data[:kdf_salt_b64],
      kdf_params: key_data[:kdf_params],
      version: key_data[:version]
    )

    account.personal_key.save!
  rescue => e
    Rails.logger.error "Failed to generate encryption keys: #{e.message}"
    Rails.logger.error e.backtrace.join("\n")
    # Optionally add error to user
    user.errors.add(:base, "Failed to generate encryption keys")
  end
end
