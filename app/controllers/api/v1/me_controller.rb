class Api::V1::MeController < Api::BaseController
  def show
    api_token = current_user.api_tokens.find_or_create_by(name: ApiToken::DEFAULT_NAME)

    render json: {
      user: {
        email: current_user.email,
        token: api_token.token
      },
      accounts: current_user.accounts.map { |account|
        {
          id: account.id,
          name: account.name,
          personal: account.personal?,
          owner: account.owner?(current_user),
          subscription: subscription_info(account)
        }
      }
    }
  end

  def destroy
    current_user.destroy
    render json: {}
  end

  private

  def subscription_info(account)
    return {status: "not_eligible", plan: nil} if account.personal?

    processor = account.payment_processor
    subscription = processor&.subscription

    if subscription&.active?
      {
        status: "active",
        plan: subscription.plan&.name,
        current_period_end: subscription.current_period_end&.iso8601,
        on_trial: subscription.on_trial?
      }
    elsif subscription&.on_grace_period?
      {
        status: "grace_period",
        plan: subscription.plan&.name,
        ends_at: subscription.ends_at&.iso8601
      }
    else
      {status: "inactive", plan: nil}
    end
  end
end
