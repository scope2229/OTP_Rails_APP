class Api::V1::UsersController < Api::BaseController
  skip_before_action :require_api_authentication, only: [:create]
  before_action :configure_permitted_parameters, only: [:create]

  def create
    user = User.new(devise_parameter_sanitizer.sanitize(:sign_up))
    user.terms_of_service = true

    ActiveRecord::Base.transaction do
      if user.save
        # If registering with an account, add the AccountUser with admin role
        account = user.personal_account || user.owned_accounts.first

        unless account
          user.create_default_account
          user.reload
          user.personal_account
        end

        personal_key = account.build_personal_key(personal_key_params)

        unless personal_key.save
          personal_key.errors.full_messages.each { |msg| user.errors.add(:base, msg) }
          raise ActiveRecord::Rollback
        end

        # Send email confirmation code for verification
        user.send_confirmation_instructions if email_confirmed?(user)

        if hotwire_native_app?
          user.remember_me = true
          sign_in user
          render json: {
            token: user.api_tokens.first_or_create(name: ApiToken::APP_NAME).token,
            account: {
              id: account.id,
              name: account.name,
              personal: account.personal?
            },
            personal_key: {
              id: personal_key.id,
              public_key_b64: personal_key.public_key_b64,
              enc_private_key_b64: personal_key.enc_private_key_b64,
              enc_nonce_b64: personal_key.enc_nonce_b64,
              kdf_salt_b64: personal_key.kdf_salt_b64,
              kdf_params: personal_key.kdf_params,
              version: personal_key.version
            }
          }
        else
          api_token = user.api_tokens.first_or_create(name: ApiToken::DEFAULT_NAME)
          render json: {
            data: {
              user: {
                id: user.id,
                email: user.email,
                name: user.name,
                api_tokens: [{
                  id: api_token.id,
                  name: api_token.name,
                  token: api_token.token
                }]
              },
              account: {
                id: account.id,
                name: account.name,
                personal: account.personal?
              },
              personal_key: {
                id: personal_key.id,
                public_key_b64: personal_key.public_key_b64,
                enc_private_key_b64: personal_key.enc_private_key_b64,
                enc_nonce_b64: personal_key.enc_nonce_b64,
                kdf_salt_b64: personal_key.kdf_salt_b64,
                kdf_params: personal_key.kdf_params,
                version: personal_key.version
              }
            }
          }
        end
      else
        render json: {
          errors: user.errors,
          error: user.errors.full_messages.to_sentence
        }, status: :unprocessable_entity
      end
    end
  end

  private

  def devise_parameter_sanitizer
    @devise_parameter_sanitizer ||= Devise::ParameterSanitizer.new(User, :user, params)
    @devise_parameter_sanitizer.permit(:sign_up, keys: [:password_confirmation, :first_name, :last_name])
    @devise_parameter_sanitizer
  end

  def personal_key_params
    params.require(:personal_key_attributes)
      .permit(
        :public_key_b64,
        :enc_private_key_b64,
        :enc_nonce_b64,
        :kdf_salt_b64,
        :version,
        kdf_params: [
          :opslimit,
          :memlimit,
          :alg
        ]
      )
  end

  def email_confirmed?(user)
    user.respond_to?(:unconfirmed_email) && user.unconfirmed_email.present?
  end
end
