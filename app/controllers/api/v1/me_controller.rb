class Api::V1::MeController < Api::BaseController
  def show
    # Find or create the default API token
    api_token = current_user.api_tokens.find_or_create_by(name: ApiToken::DEFAULT_NAME)

    render json: {
      user: {
        email: current_user.email,
        token: api_token.token
      },
      accounts: current_user.accounts
    }
  end

  def destroy
    current_user.destroy
    render json: {}
  end
end
