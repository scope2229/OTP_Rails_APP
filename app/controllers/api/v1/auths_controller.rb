class Api::V1::AuthsController < Api::BaseController
  skip_before_action :require_api_authentication
  before_action :authenticate, only: [:create]

  def create
    if hotwire_native_app?
      user.remember_me = true
      sign_in user
      render json: {}
    else
      render json: {
        user: {
          email: user.email,
          token: user.api_tokens.find_or_create_by(name: ApiToken::DEFAULT_NAME).token
        },
        accounts: user.accounts.map { |account|
          {
            id: account.id,
            name: account.name,
            personal: account.personal?,
            owner: account.owner?(user),
            subscription: subscription_info(account)
          }
        }
      }
    end
  end

  # Hotwire Native sign out
  def destroy
    current_user.notification_tokens.find_by(token: params[:notification_token])&.destroy
    sign_out(current_user)
    render json: {}
  end

  private

  def subscription_info(account)
    return {status: "not_eligible", plan: nil} if account.personal?

    processor = account.payment_processor
    subscription = processor&.subscription

    if subscription&.active?
      {status: "active", plan: subscription.plan&.name}
    elsif subscription&.on_grace_period?
      {status: "grace_period", plan: subscription.plan&.name, ends_at: subscription.ends_at&.iso8601}
    else
      {status: "inactive", plan: nil}
    end
  end

  # Authenticates email and password
  # Then if OTP require but not present, sends 422 response
  def authenticate
    if !user&.valid_password?(params[:password])
      keys = User.authentication_keys.join(I18n.translate(:"support.array.words_connector"))
      render json: {error: I18n.t("devise.failure.invalid", authentication_keys: keys)}, status: :unauthorized
    elsif !user.otp_required_for_login?
      true
    elsif params[:otp_attempt].blank?
      render json: {error: :otp_attempt_required}, status: :unprocessable_entity
    elsif user.verify_and_consume_otp!(params[:otp_attempt])
      true
    else
      render json: {error: t("users.sessions.create.incorrect_verification_code")}, status: :unauthorized
    end
  end

  def user
    @user ||= User.find_by(email: params[:email])
  end
end
