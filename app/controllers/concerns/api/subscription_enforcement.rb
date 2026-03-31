module Api
  module SubscriptionEnforcement
    extend ActiveSupport::Concern

    private

    # Use as: before_action :require_paid_account!
    # Blocks personal accounts (403) and unsubscribed team accounts (402).
    # Must run AFTER set_account so @account is available.
    def require_paid_account!
      account = @account || current_account

      if account.personal?
        render json: {
          error: "Online sync requires a team account with an active subscription.",
          code: "personal_account_not_eligible"
        }, status: :forbidden
        return
      end

      unless account.payment_processor&.subscribed?
        render json: {
          error: "An active subscription is required for this feature.",
          code: "subscription_required"
        }, status: :payment_required
      end
    end
  end
end
